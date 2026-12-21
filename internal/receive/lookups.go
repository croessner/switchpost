package receive

import (
	"cmp"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"syscall"
	"time"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/lookup"
	"github.com/croessner/switchpost/internal/luahost"
	"github.com/croessner/switchpost/internal/luareg"
	"github.com/croessner/switchpost/internal/nauthilus"
	"github.com/croessner/switchpost/internal/receive/policysvc"
)

// lookups are the instance's external lookup clients and the maps that
// name their data sets, all behind one limiter (lookup.max_parallel).
type lookups struct {
	maps    map[string]lookup.Map           // maps with a connection
	senders map[string]lookup.SenderChecker // maps with lookup.service: sender
	// policies are the policy.services clients; they share the
	// generation's lifetime but not the lookup limiter.
	policies map[string]*policysvc.Client
	// nauthilus are the nauthilus.policies clients.
	nauthilus map[string]*nauthilus.Policy
	// milters are the compiled milter.filters; dialogues are per session.
	milters map[string]*milterFilter
	// hooks are the hooks.registrations; their clients close with the
	// generation and delete the registrations.
	hooks map[string]*hookReg
	// lua is the instance's Lua worker pool and bindings, or nil.
	lua *luahost.Runtime
	// dns answers the DNS checks; nil without smtpd.dns_profile_ref.
	dns      dnsChecker
	instance string
	closers  []func()
}

func openLookups(instance string, ic config.Instance, tlsProfiles map[string]config.TLSProfile) (*lookups, error) {
	l := &lookups{maps: map[string]lookup.Map{}, senders: map[string]lookup.SenderChecker{}, milters: compileMilters(ic)}
	lim := lookup.NewLimiter(int(ic.LookupParallel), int(ic.LookupWaiting), time.Duration(ic.LookupWait))
	sockets, grpcs := map[string]*lookup.Socketmap{}, map[string]*lookup.GRPC{}

	for name, c := range ic.Connections {
		switch c.Type {
		case "socketmap":
			s := lookup.NewSocketmap(socketmapConfig(c))
			sockets[name] = s
			l.closers = append(l.closers, s.Close)
		case "grpc":
			g, err := grpcClient(instance, c)
			if err != nil {
				l.close()

				return nil, fmt.Errorf("lookup connection %s: %w", name, err)
			}

			grpcs[name] = g
			l.closers = append(l.closers, g.Close)
		default:
			l.close()

			return nil, fmt.Errorf("lookup connection %s: type %q is not implemented", name, c.Type)
		}
	}

	for name, m := range ic.Maps {
		if m.ConnectionRef == "" {
			continue
		}

		budget := time.Duration(ic.Connections[m.ConnectionRef].LookupTimeout)

		switch {
		case sockets[m.ConnectionRef] != nil:
			l.maps[name] = lookup.WithTimeout(lim.Wrap(sockets[m.ConnectionRef].Map(m.Name)), budget)
		case grpcs[m.ConnectionRef] != nil && m.Service == "sender":
			l.senders[name] = lim.LimitSender(grpcs[m.ConnectionRef].Sender(m.Name), budget)
		case grpcs[m.ConnectionRef] != nil && m.Service == "access":
			l.maps[name] = lookup.WithTimeout(lim.Wrap(grpcs[m.ConnectionRef].Access(m.Name)), budget)
		case grpcs[m.ConnectionRef] != nil:
			l.maps[name] = lookup.WithTimeout(lim.Wrap(grpcs[m.ConnectionRef].Map(m.Name)), budget)
		default:
			l.close()

			return nil, fmt.Errorf("lookup map %s: unknown connection %s", name, m.ConnectionRef)
		}
	}

	var closers []func()

	l.policies, closers = openPolicyServices(ic)
	l.closers = append(l.closers, closers...)

	l.instance = instance

	np, closers, err := openNauthilusPolicies(ic, tlsProfiles)
	if err != nil {
		l.close()

		return nil, err
	}

	l.nauthilus = np
	l.closers = append(l.closers, closers...)

	if err := l.openScripts(instance, ic, tlsProfiles); err != nil {
		l.close()

		return nil, err
	}

	return l, nil
}

// openScripts registers the MTA hooks and starts the Lua workers; both
// close with the generation.
func (l *lookups) openScripts(instance string, ic config.Instance, tlsProfiles map[string]config.TLSProfile) error {
	hk, closers, err := openHooks(instance, ic, tlsProfiles)
	if err != nil {
		return err
	}

	l.hooks = hk
	l.closers = append(l.closers, closers...)

	rt, err := luahost.Open(instance, ic, luareg.RoleReceive)
	if err != nil {
		return err
	}

	l.lua = rt
	l.closers = append(l.closers, rt.Close)

	return nil
}

func socketmapConfig(c config.LookupConnection) lookup.SocketmapConfig {
	network, address := endpoint(c.Endpoint)

	return lookup.SocketmapConfig{
		Network: network, Address: address, Control: dialGuard(c.Network),
		MaxQuery: int(c.MaxQueryBytes), MaxReply: int(c.MaxReplyBytes), MaxDigits: int(c.MaxLengthDigits),
		ConnectTimeout: time.Duration(c.ConnectTimeout), WriteTimeout: time.Duration(c.WriteTimeout),
		ReadTimeout: time.Duration(c.ReadTimeout), LookupTimeout: time.Duration(c.LookupTimeout),
		IdleTimeout: time.Duration(c.IdleTimeout), MaxAge: time.Duration(c.MaxAge),
	}
}

// grpcClient reads the connection's mutual TLS material at start.
func grpcClient(instance string, c config.LookupConnection) (*lookup.GRPC, error) {
	ca, err := readPEM(c.MTLS.CAFile)
	if err != nil {
		return nil, fmt.Errorf("CA file: %w", err)
	}

	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca) {
		return nil, errors.New("CA file: no certificate")
	}

	chain, err := readPEM(c.MTLS.Chain.FilePath())
	if err != nil {
		return nil, fmt.Errorf("client certificate chain: %w", err)
	}

	key, err := readPEM(c.MTLS.PrivateKey.FilePath())
	if err != nil {
		return nil, fmt.Errorf("client certificate key: %w", err)
	}

	pair, err := tls.X509KeyPair(chain, key)
	if err != nil {
		return nil, errors.New("client certificate: chain and key do not form a key pair")
	}

	return lookup.NewGRPC(lookup.GRPCConfig{
		Endpoint: c.Endpoint, Instance: instance,
		TLS:      &tls.Config{RootCAs: pool, ServerName: c.MTLS.ServerName, Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12},
		MaxQuery: int(c.MaxQueryBytes), MaxReply: int(c.MaxReplyBytes),
		ConnectTimeout: time.Duration(c.ConnectTimeout), LookupTimeout: time.Duration(c.LookupTimeout),
	})
}

func (l *lookups) close() {
	for _, c := range l.closers {
		c()
	}
}

// endpoint splits "unix:/path" and "host:port".
// dialGuard checks the address of every TCP connection to an endpoint
// whose protocol does not authenticate the peer: loopback, and with
// network "private" also a private address, after any name lookup.
func dialGuard(network string) func(string, string, syscall.RawConn) error {
	return func(nw, address string, _ syscall.RawConn) error {
		if !strings.HasPrefix(nw, "tcp") {
			return nil
		}

		ap, err := netip.ParseAddrPort(address)
		if err != nil {
			return fmt.Errorf("endpoint address %q: %w", address, err)
		}

		if a := ap.Addr().Unmap(); a.IsLoopback() || network == config.NetworkPrivate && a.IsPrivate() {
			return nil
		}

		return fmt.Errorf("endpoint address %s is outside the allowed network (%s)", ap.Addr(), cmp.Or(network, "loopback"))
	}
}

func endpoint(e string) (network, address string) {
	if p, ok := strings.CutPrefix(e, "unix:"); ok {
		return "unix", p
	}

	return "tcp", e
}
