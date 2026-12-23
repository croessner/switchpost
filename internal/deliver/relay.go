package deliver

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/croessner/switchpost/internal/clientcreds"
	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/credfile"
	"github.com/croessner/switchpost/internal/ipc/queuewire"
	"github.com/croessner/switchpost/internal/luahost"
	"github.com/croessner/switchpost/internal/relay"
	"github.com/croessner/switchpost/internal/relay/relayv1"
	"github.com/croessner/switchpost/internal/timing"
	"github.com/croessner/switchpost/smtp"
)

// Relay is the relay host of a grpc route (M8.1): one channel per route and
// generation, shared by the delivery slots.
type Relay struct {
	*relay.Client

	// Destination is the instance behind the endpoint, Service the login's
	// identity there.
	Destination, Service string
	token                *clientcreds.Source
}

// Close ends the channel once no attempt uses the generation.
func (r *Relay) Close() {
	if r == nil {
		return
	}

	r.Client.Close()

	if r.token != nil {
		r.token.Close()
	}
}

func closeRelays(routes map[string]Route) {
	for _, r := range routes {
		r.Relay.Close()
	}
}

// openRelay reads a route's credentials again at every activation, so a
// reload switches to a rotated key; nothing connects yet.
func openRelay(r config.Route, profiles map[string]config.TLSProfile, name string, gate *relayGate) (*Relay, error) {
	host, _, err := net.SplitHostPort(r.GRPCEndpoint)
	if err != nil {
		return nil, errors.New("grpc.endpoint: not host:port")
	}

	tc, err := credfile.ClientTLS(profiles[string(r.GRPCTLSProfile)], host)
	if err != nil {
		return nil, err
	}

	// The login's certificate alone identifies the service: one of the
	// verification profile is not sent.
	tc.GetClientCertificate = nil

	a := r.GRPCAuth
	c := relay.ClientConfig{
		Endpoint: r.GRPCEndpoint, TLS: tc, Method: a.Method, Service: a.ServiceID, Timeout: r.GRPCTimeout.Std(), Idle: r.GRPCIdle.Std(),
		PingEvery: r.GRPCKeepalive.Interval.Std(), PingTimeout: r.GRPCKeepalive.Timeout.Std(), PingIdle: r.GRPCKeepalive.Idle,
		Window: r.GRPCWindow.Std(), MaxCalls: int(r.GRPCMaxCalls), Calls: gate.calls(name),
	}

	if gate != nil {
		c.Dial = func(ctx context.Context, address string) (net.Conn, error) {
			return gate.own.Load().dial(ctx, "tcp", address)
		}
	}

	out := &Relay{Destination: r.GRPCDestination, Service: a.ServiceID}

	switch a.Method {
	case relay.MethodSecret:
		if c.Secret, err = credfile.ReadSecret(a.Secret, "grpc.secret"); err != nil {
			return nil, err
		}

		if len(c.Secret) < relay.MinSecret {
			return nil, fmt.Errorf("grpc.secret: at least %d octets", relay.MinSecret)
		}
	case relay.MethodMTLS:
		cert, err := credfile.ClientTLS(profiles[string(a.TLSProfile)], host)
		if err != nil {
			return nil, err
		}

		tc.GetClientCertificate = cert.GetClientCertificate
	case relay.MethodOAuth2:
		if out.token, err = relayToken(a, profiles); err != nil {
			return nil, err
		}

		c.Token = out.token.Get
	}

	if out.Client, err = relay.NewClient(c); err != nil {
		return nil, err
	}

	return out, nil
}

func relayToken(a config.GRPCAuth, profiles map[string]config.TLSProfile) (*clientcreds.Source, error) {
	u, err := url.Parse(a.TokenURL)
	if err != nil {
		return nil, errors.New("grpc.token_url: invalid")
	}

	tc, err := credfile.ClientTLS(profiles[string(a.TokenTLSProfile)], u.Hostname())
	if err != nil {
		return nil, err
	}

	secret, err := credfile.ReadSecret(a.ClientSecret, "grpc.client_secret")
	if err != nil {
		return nil, err
	}

	return clientcreds.New(clientcreds.Config{TokenURL: a.TokenURL, TLS: tc, ClientID: a.ClientID, ClientSecret: secret, Scopes: a.Scopes})
}

// relayGate bounds a process's running handoffs, in total and per
// destination instance whatever route names it, over every channel and generation. A few more may wait briefly; the
// others stay in the queue (ARCHITECTURE "Concurrency and overload").
type relayGate struct {
	total, perHost, waiting int
	wait                    time.Duration
	// windows are the started calls by route; every generation's client of
	// the route counts in the same one.
	windows map[string]*relay.Calls
	own     atomic.Pointer[own]

	mu     sync.Mutex
	active int
	hosts  map[string]int
	queued int
	freed  chan struct{} // closed and replaced when a slot is freed
}

func newRelayGate(ic config.Instance) *relayGate {
	g := &relayGate{
		total: int(ic.GRPCMaxActive), perHost: int(ic.GRPCMaxPerEgress), waiting: int(ic.GRPCMaxWaiting), wait: ic.GRPCWait.Std(),
		windows: map[string]*relay.Calls{},
		hosts:   map[string]int{}, freed: make(chan struct{}),
	}

	inputs := ownEndpoints(ic)
	g.own.Store(&inputs)

	return g
}

// calls is the call window of a route, shared by all generations.
func (g *relayGate) calls(route string) *relay.Calls {
	if g == nil {
		return nil
	}

	g.mu.Lock()
	defer g.mu.Unlock()

	if g.windows[route] == nil {
		g.windows[route] = &relay.Calls{}
	}

	return g.windows[route]
}

// acquire takes a slot for host and returns its release, or false when none
// became free in time.
func (g *relayGate) acquire(ctx context.Context, host string) (func(), bool) {
	if g == nil {
		return func() {}, true
	}

	g.mu.Lock()
	defer g.mu.Unlock()

	if g.fits(host) {
		return g.take(host), true
	}

	if g.queued >= g.waiting {
		return nil, false
	}

	g.queued++

	defer func() { g.queued-- }()

	t := time.NewTimer(g.wait)
	defer t.Stop()

	for {
		freed := g.freed

		g.mu.Unlock()

		var over bool

		select {
		case <-freed:
		case <-t.C:
			over = true
		case <-ctx.Done():
			over = true
		}

		g.mu.Lock()

		if over {
			return nil, false
		}

		if g.fits(host) {
			return g.take(host), true
		}
	}
}

func (g *relayGate) fits(host string) bool {
	return g.active < g.total && g.hosts[host] < g.perHost
}

func (g *relayGate) take(host string) func() {
	g.active++
	g.hosts[host]++

	return sync.OnceFunc(func() {
		g.mu.Lock()
		defer g.mu.Unlock()

		g.active--

		if g.hosts[host]--; g.hosts[host] == 0 {
			delete(g.hosts, host)
		}

		close(g.freed)
		g.freed = make(chan struct{})
	})
}

// Reasons of a handoff that was not started; neither is an attempt.
const (
	reasonRelayCalls = "relay.call_limit"
	reasonRelayBusy  = "relay.busy"
	reasonRelayLogin = "relay.login"
	reasonRelayError = "relay.refused"
)

// viaRelay hands the message to the relay host. The result maps like an
// SMTP transaction's, the uncertain handoff included.
func (a *run) viaRelay(ctx context.Context, route Route, env smtp.Envelope, sendIdx []int, data *queueConn, results []queuewire.Result) []queuewire.Result {
	if a.luaHandoff(ctx, route, sendIdx) {
		return luaDeferFill(results, sendIdx)
	}

	if a.s.own.Load().named(route.NextHop) {
		a.s.cfg.Log.Error("the route leads back to this instance", "route", a.l.Route, "next_hop", route.NextHop)

		return a.fill(results, sendIdx, queuewire.OutcomeDeferred, reasonOwnEndpoint)
	}

	release, ok := a.s.cfg.RelayGate.acquire(ctx, route.Relay.Destination)
	if !ok {
		return a.fill(results, sendIdx, queuewire.OutcomeDeferred, reasonRelayBusy)
	}
	defer release()

	stopData := context.AfterFunc(ctx, func() { _ = data.c.SetDeadline(time.Unix(1, 0)) })
	defer stopData()

	start := time.Now()
	res, qid := route.Relay.Handoff(ctx, a.handoff(route, env, sendIdx), a.copyContent(data), func(admitted []int) error { return a.risk(sendIdx, admitted) })

	timing.Record(ctx, timing.Transport, time.Since(start), "grpc", "handoff", relayClass(res))

	var full *relay.ErrCallLimit
	if errors.As(res.Err, &full) {
		for _, k := range sendIdx {
			results[k] = queuewire.Result{Recipient: results[k].Recipient, Outcome: queuewire.OutcomeDeferred, Reason: reasonRelayCalls, NotBefore: full.Next}
		}

		return results
	}

	res.DSN = true // the host took the parameters with the recipients

	a.collect(ctx, res, route, sendIdx, results)

	log := a.s.cfg.Log.With("route", a.l.Route, "queue_id", a.l.QueueID, "destination", route.Relay.Destination)

	switch {
	case errors.Is(res.Err, relay.ErrLogin):
		log.Warn("relay login unavailable", "error", res.Err)
		a.reason(res, sendIdx, results, reasonRelayLogin)
	case relay.Permanent(res.Err):
		log.Error("relay host refused the handoff", "error", res.Err)
		a.reason(res, sendIdx, results, reasonRelayError)
	case qid != "":
		log.Info("handed over", "destination_queue_id", qid)
	}

	return results
}

// reason names a failed handoff's cause where no peer reply decided.
func (a *run) reason(res smtp.Result, sendIdx []int, results []queuewire.Result, reason string) {
	for i, r := range res.Recipients {
		if r.Outcome == smtp.OutcomeTemporary && r.Reply.Code == 0 {
			results[sendIdx[i]].Reason = reason
		}
	}
}

func relayClass(res smtp.Result) string {
	for _, r := range res.Recipients {
		if r.Phase == smtp.PhaseFinal {
			return timing.ReplyClass(r.Reply.Code)
		}
	}

	return "none"
}

func unixMs(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}

	return t.UnixMilli()
}

// handoff is the contract's envelope of this attempt.
func (a *run) handoff(route Route, env smtp.Envelope, sendIdx []int) *relayv1.Begin {
	origin, kind := "external", "mail"
	if a.l.Report != "" {
		origin, kind = "system", "report"
	}

	accepted := &queuewire.Accepted{}
	if p, _ := queuewire.DecodeProvenance(a.l.Provenance); p.Accepted != nil {
		accepted = p.Accepted
		origin, kind = cmp.Or(accepted.Origin, origin), cmp.Or(accepted.Kind, kind)
	}

	b := &relayv1.Begin{
		HandoffId: a.l.QueueID + ":" + a.l.Route, AttemptId: a.l.QueueID + ":" + strconv.FormatInt(time.Now().UnixNano(), 36),
		SourceInstance: a.s.cfg.Instance, DestinationInstance: route.Relay.Destination, QueueId: a.l.QueueID,
		Provenance:  &relayv1.Provenance{Origin: origin, MessageKind: kind, ReportOf: a.l.Report, Session: accepted.Session, Ingress: accepted.Ingress, AcceptedAtMs: unixMs(a.l.Accepted)},
		ReversePath: envelopePath(env.From), Ret: env.Ret, Envid: env.EnvID, EightBit: env.EightBit, Smtputf8: env.SMTPUTF8 || env.UTF8Header, RequireTls: env.RequireTLS, TlsOptional: a.l.TLSOptional,
		Size: uint64(max(env.Size, 0)),
	}

	dsn := a.dsn(sendIdx)

	for i, to := range env.To {
		l := a.l.Recipients[sendIdx[i]]
		r := &relayv1.Recipient{Id: "r" + strconv.Itoa(l.Index), Address: envelopePath(to), Notify: dsn[i].Notify, Orcpt: dsn[i].ORCPT}

		if r.Hidden = l.Hidden; !l.Hidden {
			r.Original = l.Original
		}

		if !l.Expires.IsZero() {
			r.RemainingMs = max(time.Until(l.Expires).Milliseconds(), 0)
		}

		if r.GetNotify() != "" || r.GetOrcpt() != "" || b.GetRet() != "" || b.GetEnvid() != "" {
			b.Required = appendOnce(b.GetRequired(), relay.FeatureDSN)
		}

		b.Recipients = append(b.Recipients, r)
	}

	if b.GetRequireTls() {
		b.Required = appendOnce(b.GetRequired(), relay.FeatureRequireTLS)
	}

	if b.GetSmtputf8() {
		b.Required = appendOnce(b.GetRequired(), relay.FeatureUTF8)
	}

	return b
}

func appendOnce(list []string, v string) []string {
	for _, x := range list {
		if x == v {
			return list
		}
	}

	return append(list, v)
}

// envelopePath is a path without its brackets, empty for the null path.
func envelopePath(p smtp.Path) string {
	if p.Null {
		return ""
	}

	return p.Local + "@" + p.Domain
}

// luaHandoff runs outbound.handoff before a handoff; true defers its
// recipients. Automatic copies are not shown.
func (a *run) luaHandoff(ctx context.Context, route Route, sendIdx []int) bool {
	l := a.g.lua
	if !l.has("outbound.handoff") || a.hiddenLease() {
		return false
	}

	list := make([]any, 0, len(sendIdx))
	for _, k := range sendIdx {
		r := a.l.Recipients[k]
		list = append(list, map[string]any{"id": strconv.Itoa(r.Index), "address": luahost.UTF8(r.Address)})
	}

	deferred, _ := l.plan(ctx, "outbound.handoff", a.l.QueueID, map[string]any{
		"service_id": route.Relay.Service, "route": luaRoute(a.l.Route, route), "binding": luaBinding(a.l.Route, route, a.localName(route)),
		"recipients": list, "message_bytes": a.l.Length,
	}, &a.lb)

	return deferred
}
