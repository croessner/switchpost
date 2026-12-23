// Package lookupconn opens the lookup clients of an instance's
// lookup.connections for the maps behind them. Receive and deliver share
// it, so both dial with the same network guard and limits.
package lookupconn

import (
	"cmp"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/credfile"
	"github.com/croessner/switchpost/internal/lookup"
	"github.com/croessner/switchpost/internal/timing"
)

// Set holds the clients of the maps Open was asked for. Close ends their
// connections.
type Set struct {
	Maps    map[string]lookup.Map           // maps with a connection or a file
	Senders map[string]lookup.SenderChecker // maps with lookup.service: sender
	// Recipients are the maps with lookup.service: recipient (M17.2).
	Recipients map[string]lookup.RecipientResolver
	closers    []func()
	instance   string
}

// Close closes every connection of the set; a nil set has none.
func (s *Set) Close() {
	if s == nil {
		return
	}

	for _, c := range s.closers {
		c()
	}
}

// Open opens the connections that the maps for which want reports true
// use, with the instance's shared lookup limiter. Without want it opens
// every connection and every map behind one.
func Open(instance string, ic config.Instance, files *lookup.Files, want func(name string) bool) (*Set, error) {
	s := &Set{instance: instance, Maps: map[string]lookup.Map{}, Senders: map[string]lookup.SenderChecker{}, Recipients: map[string]lookup.RecipientResolver{}}

	// Without want every connection opens, also one no map uses yet.
	all := want == nil
	if all {
		want = func(string) bool { return true }
	}

	used := map[string]bool{}

	for name, m := range ic.Maps {
		if m.ConnectionRef != "" && want(name) {
			used[m.ConnectionRef] = true
		}
	}

	d, err := s.dial(instance, ic, func(name string) bool { return all || used[name] })
	if err != nil {
		s.Close()

		return nil, err
	}

	if err := s.local(ic, files, want); err != nil {
		s.Close()

		return nil, err
	}

	if err := s.bind(ic, want, d.sockets, d.grpcs, d.srs); err != nil {
		s.Close()

		return nil, err
	}

	return s, nil
}

// local opens the map files; one that is missing or damaged fails the
// generation. A local read takes no slot of the limiter.
func (s *Set) local(ic config.Instance, files *lookup.Files, want func(string) bool) error {
	for name, m := range ic.Maps {
		if !m.File() || !want(name) {
			continue
		}

		f, err := files.Open(m.Type, m.Path)
		if err != nil {
			return fmt.Errorf("lookup map %s: %w", name, err)
		}

		s.closers = append(s.closers, f.Close)
		s.Maps[name] = timed{name: name, m: f}
	}

	return nil
}

// slots are the lookups under way by instance, across the configurations of this
// process that overlap during a reload.
var slots sync.Map

func slotsOf(instance string) *lookup.Slots {
	v, _ := slots.LoadOrStore(instance, &lookup.Slots{})

	return v.(*lookup.Slots) //nolint:forcetypeassert // the only type stored
}

// bind wraps the map clients behind the opened connections in the
// instance's shared limiter and each connection's lookup budget.
func (s *Set) bind(ic config.Instance, want func(string) bool, sockets map[string]*lookup.Socketmap, grpcs map[string]*lookup.GRPC, srs map[string]*lookup.SRSMail) error {
	lim := lookup.NewSharedLimiter(slotsOf(s.instance), int(ic.LookupParallel), int(ic.LookupWaiting), time.Duration(ic.LookupWait))

	for name, m := range ic.Maps {
		if m.ConnectionRef == "" || !want(name) {
			continue
		}

		budget := time.Duration(ic.Connections[m.ConnectionRef].LookupTimeout)

		switch {
		case sockets[m.ConnectionRef] != nil:
			s.Maps[name] = lookup.WithTimeout(lim.Wrap(sockets[m.ConnectionRef].Map(m.Name)), budget)
		case srs[m.ConnectionRef] != nil:
			s.Maps[name] = lookup.WithTimeout(lim.Wrap(srs[m.ConnectionRef].Map(m.Name)), budget)
		case grpcs[m.ConnectionRef] != nil && m.Service == "sender":
			s.Senders[name] = timedSender{name: name, c: lim.LimitSender(grpcs[m.ConnectionRef].Sender(m.Name), budget)}
		case grpcs[m.ConnectionRef] != nil && m.Service == "recipient":
			s.Recipients[name] = timedRecipient{name: name, c: lim.LimitRecipient(grpcs[m.ConnectionRef].Recipient(m.Name), budget)}
		case grpcs[m.ConnectionRef] != nil && m.Service == "access":
			s.Maps[name] = lookup.WithTimeout(lim.Wrap(grpcs[m.ConnectionRef].Access(m.Name)), budget)
		case grpcs[m.ConnectionRef] != nil:
			s.Maps[name] = lookup.WithTimeout(lim.Wrap(grpcs[m.ConnectionRef].Map(m.Name)), budget)
		default:
			return fmt.Errorf("lookup map %s: unknown connection %s", name, m.ConnectionRef)
		}

		if served := s.Maps[name]; served != nil {
			s.Maps[name] = timed{name: name, m: served}
		}
	}

	return nil
}

// timed records every lookup of a served map, the wait for a slot
// included; a local map answers without one.
type timed struct {
	name string
	m    lookup.Map
}

func (t timed) Lookup(ctx context.Context, key string) lookup.Result {
	ctx, op := timing.Start(ctx, timing.Lookup, t.name)
	res := t.m.Lookup(ctx, key)
	op.End(res.Kind.String())

	return res
}

// timedSender and timedRecipient do the same for the services with an answer of
// their own.
type timedSender struct {
	name string
	c    lookup.SenderChecker
}

func (t timedSender) CheckSender(ctx context.Context, account, sender string) (lookup.SenderVerdict, lookup.Result) {
	ctx, op := timing.Start(ctx, timing.Lookup, t.name)
	v, res := t.c.CheckSender(ctx, account, sender)
	op.End(res.Kind.String())

	return v, res
}

type timedRecipient struct {
	name string
	c    lookup.RecipientResolver
}

func (t timedRecipient) ResolveRecipient(ctx context.Context, address string) (lookup.Recipient, lookup.Result) {
	ctx, op := timing.Start(ctx, timing.Lookup, t.name)
	r, res := t.c.ResolveRecipient(ctx, address)
	op.End(res.Kind.String())

	return r, res
}

// clients are the opened clients by connection name.
type clients struct {
	sockets map[string]*lookup.Socketmap
	grpcs   map[string]*lookup.GRPC
	srs     map[string]*lookup.SRSMail
}

// dial opens the clients of the connections open selects; their
// closers join the set.
func (s *Set) dial(instance string, ic config.Instance, open func(string) bool) (clients, error) {
	d := clients{sockets: map[string]*lookup.Socketmap{}, grpcs: map[string]*lookup.GRPC{}, srs: map[string]*lookup.SRSMail{}}

	for name, c := range ic.Connections {
		if !open(name) {
			continue
		}

		switch c.Type {
		case "socketmap":
			sm := lookup.NewSocketmap(SocketmapConfig(c))
			d.sockets[name] = sm
			s.closers = append(s.closers, sm.Close)
		case "grpc":
			g, err := GRPCClient(instance, c)
			if err != nil {
				return clients{}, fmt.Errorf("lookup connection %s: %w", name, err)
			}

			d.grpcs[name] = g
			s.closers = append(s.closers, g.Close)
		case "srsmail":
			token, err := credfile.ReadSecret(c.Token, "lookup.token")
			if err != nil {
				return clients{}, fmt.Errorf("lookup connection %s: %w", name, err)
			}

			d.srs[name] = lookup.NewSRSMail(lookup.SRSMailConfig{Socket: strings.TrimPrefix(c.Endpoint, "unix:"), Token: token,
				MaxReply: int(c.MaxReplyBytes), LookupTimeout: time.Duration(c.LookupTimeout)})
		default:
			return clients{}, fmt.Errorf("lookup connection %s: type %q is not implemented", name, c.Type)
		}
	}

	return d, nil
}

// SocketmapConfig is the client configuration of a socketmap connection.
func SocketmapConfig(c config.LookupConnection) lookup.SocketmapConfig {
	network, address := Endpoint(c.Endpoint)

	return lookup.SocketmapConfig{
		Network: network, Address: address, Control: DialGuard(c.Network),
		MaxQuery: int(c.MaxQueryBytes), MaxReply: int(c.MaxReplyBytes), MaxDigits: int(c.MaxLengthDigits),
		ConnectTimeout: time.Duration(c.ConnectTimeout), WriteTimeout: time.Duration(c.WriteTimeout),
		ReadTimeout: time.Duration(c.ReadTimeout), LookupTimeout: time.Duration(c.LookupTimeout),
		IdleTimeout: time.Duration(c.IdleTimeout), MaxAge: time.Duration(c.MaxAge),
	}
}

// GRPCClient reads the connection's mutual TLS material at start.
func GRPCClient(instance string, c config.LookupConnection) (*lookup.GRPC, error) {
	ca, err := credfile.ReadPEM(c.MTLS.CAFile)
	if err != nil {
		return nil, fmt.Errorf("CA file: %w", err)
	}

	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca) {
		return nil, errors.New("CA file: no certificate")
	}

	chain, err := credfile.ReadPEM(c.MTLS.Chain.FilePath())
	if err != nil {
		return nil, fmt.Errorf("client certificate chain: %w", err)
	}

	key, err := credfile.ReadPEM(c.MTLS.PrivateKey.FilePath())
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

// DialGuard checks the address of every TCP connection to an endpoint
// whose protocol does not authenticate the peer: loopback, and with
// network "private" also a private address, after any name lookup.
func DialGuard(network string) func(string, string, syscall.RawConn) error {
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

// Endpoint splits "unix:/path" and "host:port".
func Endpoint(e string) (network, address string) {
	if p, ok := strings.CutPrefix(e, "unix:"); ok {
		return "unix", p
	}

	return "tcp", e
}

// Query asks the map name of ic for key as it stands, for an operator (M16.1): the
// members of a list in order, a static or regexp map by its entries. live reports
// that another service answered. ok is false for a name ic does not have.
func (s *Set) Query(ctx context.Context, ic config.Instance, name, key string) (res lookup.Result, live, ok bool) {
	m, ok := ic.Maps[name]
	if !ok {
		return res, false, false
	}

	if m.List() {
		for _, ref := range m.MapsRef {
			var l bool

			res, l, _ = s.Query(ctx, ic, ref, key)
			if live = live || l; res.Kind != lookup.Miss {
				break
			}
		}

		return res, live, true
	}

	if c, open := s.Maps[name]; open {
		return c.Lookup(ctx, key), m.ConnectionRef != "", true
	}

	return Local(m).Lookup(ctx, key), false, true
}

// Local is a map held in the configuration, whose keys and patterns the compiler
// has checked.
func Local(m config.LookupMap) lookup.Map {
	if m.Type != "regexp" {
		return lookup.Static(m.Entries)
	}

	ps := make([]lookup.Pattern, 0, len(m.Patterns))
	for _, p := range m.Patterns {
		ps = append(ps, lookup.Pattern{Expr: p.Expr, Values: p.Values})
	}

	r, err := lookup.NewRegexp(ps)
	if err != nil {
		return failed{}
	}

	return r
}

type failed struct{}

func (failed) Lookup(context.Context, string) lookup.Result {
	return lookup.Result{Kind: lookup.Config, Detail: "unusable patterns"}
}
