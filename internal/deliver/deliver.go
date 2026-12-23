// Package deliver is the deliver role: each of smtp.max_parallel slots
// reserves one lease bundle from the queue, streams the content from the
// queue into an SMTP or LMTP client transaction to the route's next hop
// and reports one outcome per recipient. It records the handoff risk
// before the terminator and never sends the terminator for content the
// queue did not confirm in full.
package deliver

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/generation"
	"github.com/croessner/switchpost/internal/hookhost"
	"github.com/croessner/switchpost/internal/ipc"
	"github.com/croessner/switchpost/internal/ipc/queuewire"
	"github.com/croessner/switchpost/internal/lookup"
	"github.com/croessner/switchpost/internal/lookupconn"
	"github.com/croessner/switchpost/internal/manage"
	"github.com/croessner/switchpost/internal/timing"
	"github.com/croessner/switchpost/internal/worker"
	"github.com/croessner/switchpost/smtp"
)

// Lease timing (design r2 §7).
const (
	renewDefault  = 20 * time.Second
	resultReserve = time.Duration(config.ResultReserve)
	connectTime   = 30 * time.Second
	idleDefault   = time.Second
	errorBackoff  = time.Second
	// finalAllowance is the least time for the final replies that must
	// remain before the fixed end when the terminator is sent.
	finalAllowance = time.Minute
)

// Route is a resolved route of the deliver view.
type Route struct {
	LMTP bool
	// Discard reports each recipient delivered without a connection
	// (M5.3, routing.transport discard).
	Discard       bool
	NextHop       string // host:port, [v6]:port or unix:/path
	FinalDelivery bool
	// Headers are the fields added to the outbound copy (M4.1 WP-1).
	Headers config.DeliveryHeaders
	// MaxRecipients caps the recipients of one transaction (M5); 0 sets
	// no cap.
	MaxRecipients int
	// Archive marks a route dedicated to archive copies (M4.3 WP-2):
	// route selection never moves a visible recipient onto it.
	Archive bool
	// TLS is the STARTTLS policy; nil sends in cleartext. For an mx
	// route its ServerName is set per exchanger.
	TLS *smtp.ClientTLS
	// PolicyMap names the map that chooses the TLS policy per next hop, and
	// TLSName the smtp.tls_profiles entry it chose (M12.2).
	PolicyMap, TLSName string
	// TLSVersion changes with the content of the policy in force.
	TLSVersion string
	// MX resolves the recipient domain's mail exchangers (NextHop "mx").
	MX bool
	// DANEOnly delivers only to exchangers that usable TLSA records
	// authenticate (smtp.tls_policy dane_only).
	DANEOnly bool
	// LocalName is the route's EHLO name; empty takes Config.LocalName.
	// Source binds its TCP connections (M3.4 WP-6).
	LocalName string
	Source    Source
	// Binding is the route's egress identity (config.EgressIdentity); a
	// recipient bound to another one is deferred (M3.4 WP-6b).
	Binding string
	// DestinationLimits are the profiles of listed recipient domains
	// (lower case), DefaultLimits those of the others (M3.4 WP-8).
	DestinationLimits map[string][]Limit
	DefaultLimits     []Limit
	// LimitMap names a destination map that is asked at each attempt, a
	// lookup service, LMDB, regexp or list map (M10.5); its hit names one
	// of LimitProfiles.
	LimitMap      string
	LimitProfiles map[string][]Limit
	// Chunking allows BDAT, Reuse further transactions on a connection
	// (M11).
	Chunking bool
	Reuse    config.ConnectionReuse
	// Networks are the only ones a fixed next hop may be in; empty allows
	// every one (M12.1).
	Networks []netip.Prefix
	// Provenance passes the origin of messages to the next hop (M11.3).
	Provenance config.RouteProvenance
	// Auth is the service login of a fixed relay host (M4.4 WP-3b); nil
	// never sends AUTH. The configuration allows it only with a fixed TCP
	// next hop and verify.
	Auth *smtp.ClientAuth
	// Temporary turns matching permanent replies of the next hop into
	// temporary ones (smtp.temporary_replies, M5).
	Temporary []*regexp.Regexp
	// SRSMail hands relayed redirects to srsmail instead of a next hop
	// (routing.transport srsmail, M6.1).
	SRSMail *SRSMail
	// Relay hands the message to the queue of another instance instead of a
	// next hop (routing.transport grpc, M8.1).
	Relay *Relay
	// Hop replaces the recipient domain of an exchanger route, and Unpublished
	// leaves out what the destination publishes about TLS: a scanner chose both
	// for the recipients (M14.3).
	Hop         *chosenHop
	Unpublished bool
}

// Config configures the deliver service.
type Config struct {
	Instance   string
	Generation string
	// Revision is config.Generation.Revision, recorded with each attempt.
	Revision string
	// Active is the instance's configuration at the start.
	Active      config.Instance
	QueueSocket string
	// QueueUID is the user that must serve QueueSocket.
	QueueUID  uint32
	LocalName string
	// Timeouts bound the steps of a session; a zero one keeps its default.
	Timeouts config.SMTPTimeouts
	// RenewInterval is queue.renew_interval of queue.lease; 0 is 20 s.
	RenewInterval time.Duration
	Parallel      int
	Routes        map[string]Route
	// Selection is smtp.route_selection in order (M3.4 WP-9a).
	Selection []Choice
	// Senders are smtp.sender_routes with their groups (M12.1).
	Senders senderPlan
	// SelectionMaps holds the lookup clients of Selection's transport
	// maps behind a connection (M5); they close with the generation.
	SelectionMaps *lookupconn.Set
	// LimitMaps are the maps Route.LimitMap names.
	LimitMaps map[string]lookup.Map
	// PolicyMaps are the maps Route.PolicyMap names, TLSProfiles what they
	// may choose (M12.2).
	PolicyMaps  map[string]lookup.Map
	TLSProfiles map[string]tlsProfile
	// Dial opens a connection to a next hop; default net.Dialer.
	Dial func(ctx context.Context, network, address string) (net.Conn, error)
	// DialFrom opens a TCP connection from a bound source address, and
	// LookupHost resolves a fixed next hop of a bound route; defaults
	// net.Dialer with LocalAddr and the system resolver (M3.4 WP-6).
	DialFrom   func(ctx context.Context, local netip.Addr, network, address string) (net.Conn, error)
	LookupHost func(ctx context.Context, host string) ([]netip.Addr, error)
	// Own are the instance's own inputs, never a target.
	Own own
	// RelayGate bounds the running handoffs to relay hosts; nil sets no
	// bound (M8.1).
	RelayGate *relayGate
	// OnError receives slot-level errors; never content or tokens.
	OnError func(component string, err error)
	// Client adjusts the client configuration (tests shorten timeouts).
	Client func(*smtp.ClientConfig)
	// Hooks are the outbound MTA Hooks registrations, in order
	// (smtp.outbound_hooks); Log receives their decisions and failures.
	Hooks []*hookhost.Reg
	// Lua are the outbound Lua call sites of the start generation.
	Lua *luaStages
	Log *slog.Logger
	// MX configures mx routes.
	MX MXConfig
	// SourceLimits are the totals per source address and Budgets their
	// durable counters (M3.4 WP-8); nil Budgets defers limited sends.
	SourceLimits map[netip.Addr][]Limit
	Budgets      *Budgets
	// DKIM2 signs the leases the queue marks (M3.5 WP-7c2); nil defers
	// them.
	DKIM2 *DKIM2
	// Telemetry counts attempts, results and egress use (M4.5 WP-4b);
	// nil counts nothing.
	Telemetry *Telemetry
}

// Service runs the slots.
type Service struct {
	cfg   Config
	gens  *generation.Set[gen]
	links *links // connections kept between transactions (M11.2)
	hosts *exchangers
	slots slots
	// own are the inputs of the active configuration: a new one is no target
	// from the next connection on, for older attempts too.
	own atomic.Pointer[own]
	// closed is a test hook called when a generation closed.
	closed func(id uint64)
}

// gen is the part of the role's configuration that a reload may change
// (M3.6 WP-1): routes, route selection, outbound hook registrations and
// the EHLO name. An attempt pins the generation of its start; a replaced
// generation closes its hook clients after its last attempt.
type gen struct {
	routes    map[string]Route
	selection []Choice
	senders   senderPlan
	hooks     []*hookhost.Reg
	local     string
	timeouts  config.SMTPTimeouts
	lua       *luaStages // outbound Lua call sites (M4.4 WP-3); nil without
	maps      *lookupconn.Set
	limits    map[string]lookup.Map
	// policies are the TLS policy maps, tlsProfiles what they name (M12.2).
	policies    map[string]lookup.Map
	tlsProfiles map[string]tlsProfile
	// revision names the configuration in each attempt's record (M16.1).
	revision string
	instance config.Instance // whose maps an operator may ask
	self     Self            // who this instance is on an exchanger route; the start's is in Config.MX
}

// Update is a reload's part for the deliver service.
type Update struct {
	ID        uint64
	Routes    map[string]Route
	Selection []Choice
	Senders   senderPlan
	Maps      *lookupconn.Set
	LimitMaps map[string]lookup.Map
	Policies  map[string]lookup.Map
	Profiles  map[string]tlsProfile
	Hooks     []*hookhost.Reg
	LocalName string
	Timeouts  config.SMTPTimeouts
	Lua       *luaStages
	Revision  string
	Instance  config.Instance
	Parallel  int // smtp.max_parallel; 0 keeps the slots
}

// Activate makes u the generation of new attempts.
func (s *Service) Activate(u Update) {
	defer s.slots.resize(u.Parallel)
	defer s.links.resize(u.Parallel)

	inputs := ownEndpoints(u.Instance)
	s.own.Store(&inputs)

	if g := s.cfg.RelayGate; g != nil {
		g.own.Store(&inputs)
	}

	s.gens.Swap(u.ID, gen{routes: u.Routes, selection: u.Selection, senders: u.Senders, maps: u.Maps, limits: u.LimitMaps, policies: u.Policies, tlsProfiles: u.Profiles, hooks: u.Hooks, local: u.LocalName, timeouts: u.Timeouts, lua: u.Lua, revision: u.Revision, instance: u.Instance, self: selfOf(u.Instance)})
}

// askMap answers an operator's question to a map of the active generation.
func (s *Service) askMap(ctx context.Context, name, key string) (manage.MapAnswer, bool) {
	pin := s.gens.Acquire()
	defer s.gens.Release(pin)

	g := pin.Value

	res, live, ok := g.maps.Query(ctx, g.instance, name, key)

	return manage.Answered(res, live), ok
}

// Generation is the id of the active generation.
func (s *Service) Generation() uint64 {
	id, _ := s.gens.Current()

	return id
}

// Close closes the active generation's hook clients once its attempts
// ended.
func (s *Service) Close() { s.gens.Shutdown() }

func closeHooks(_ uint64, g gen) {
	for _, r := range g.hooks {
		r.Close()
	}

	closeRelays(g.routes)
	g.lua.close()
	g.maps.Close()
}

// connectTimed records an outbound connection attempt.
func connectTimed(ctx context.Context, network string, dial func(context.Context) (net.Conn, error)) (net.Conn, error) {
	ctx, op := timing.Start(ctx, timing.Connect, network)
	c, err := dial(ctx)
	op.End(timing.Result(err))

	return c, err
}

// New returns a service.
func New(cfg Config) *Service {
	s := &Service{}
	s.own.Store(&cfg.Own)

	if cfg.Dial == nil {
		cfg.Dial = func(ctx context.Context, network, address string) (net.Conn, error) {
			return s.own.Load().dialer(netip.Addr{}).DialContext(ctx, network, address)
		}
	}

	if cfg.OnError == nil {
		cfg.OnError = func(string, error) {}
	}

	if cfg.DialFrom == nil {
		cfg.DialFrom = func(ctx context.Context, local netip.Addr, network, address string) (net.Conn, error) {
			return s.own.Load().dialer(local).DialContext(ctx, network, address)
		}
	}

	dial, from := cfg.Dial, cfg.DialFrom
	cfg.Dial = func(ctx context.Context, network, address string) (net.Conn, error) {
		ctx, cancel := connectLimit(ctx)
		defer cancel()

		return connectTimed(ctx, network, func(ctx context.Context) (net.Conn, error) { return dial(ctx, network, address) })
	}
	cfg.DialFrom = func(ctx context.Context, local netip.Addr, network, address string) (net.Conn, error) {
		ctx, cancel := connectLimit(ctx)
		defer cancel()

		return connectTimed(ctx, network, func(ctx context.Context) (net.Conn, error) { return from(ctx, local, network, address) })
	}

	if cfg.LookupHost == nil {
		cfg.LookupHost = lookupHost
	}

	if cfg.MX.Port == 0 {
		cfg.MX.Port = 25
	}

	if cfg.MX.Budget == 0 {
		cfg.MX.Budget = 5 * time.Second
	}

	if cfg.MX.MaxAddresses == 0 {
		cfg.MX.MaxAddresses, cfg.MX.MaxSessions = 10, 5
	}

	if cfg.Log == nil {
		cfg.Log = slog.New(slog.DiscardHandler)
	}

	if cfg.MX.Log == nil {
		cfg.MX.Log = cfg.Log
	}

	s.cfg, s.links, s.hosts = cfg, newLinks(cfg.Parallel), newExchangers()
	s.gens = generation.New(1, gen{routes: cfg.Routes, selection: cfg.Selection, senders: cfg.Senders, maps: cfg.SelectionMaps, limits: cfg.LimitMaps, policies: cfg.PolicyMaps, tlsProfiles: cfg.TLSProfiles, hooks: cfg.Hooks, local: cfg.LocalName, timeouts: cfg.Timeouts, lua: cfg.Lua, revision: cfg.Revision, instance: cfg.Active}, func(id uint64, g gen) {
		closeHooks(id, g)

		if s.closed != nil {
			s.closed(id)
		}
	})

	return s
}

// Run reserves work until ctx ends. Attempts in progress run on until
// they finish or hard ends (the shutdown budget): before the terminator
// that aborts the attempt, after it the outcome is uncertain. hard must
// end no earlier than ctx.
func (s *Service) Run(ctx, hard context.Context) error {
	s.slots.run(s.cfg.Parallel, func(goOn func() bool) { s.slot(ctx, hard, goOn) })
	s.links.shut()

	return nil
}

// slot reserves and runs one attempt at a time until ctx ends or fewer slots are
// wanted.
func (s *Service) slot(ctx, hard context.Context, goOn func() bool) {
	var q *queueConn

	h := &hand{links: s.links}
	defer h.release()

	defer func() {
		if q != nil {
			q.close()
		}
	}()

	for ctx.Err() == nil && goOn() {
		if q == nil {
			c, err := s.dialQueue(ctx)
			if err != nil {
				s.cfg.OnError("queue", err)
				sleep(ctx, errorBackoff)

				continue
			}

			q = c
		}

		wait, err := s.once(hard, q, h)
		if err != nil {
			s.cfg.OnError("slot", err)
			q.close()
			q = nil
			wait = errorBackoff
		}

		if wait > 0 {
			sleep(ctx, wait)
		}
	}
}

func sleep(ctx context.Context, d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()

	select {
	case <-ctx.Done():
	case <-t.C:
	}
}

// reserveRequest asks for the paused routes where a route group may avoid
// them.
func (s *Service) reserveRequest() queuewire.Reserve {
	_, g := s.gens.Current()

	return queuewire.Reserve{Paused: len(g.senders.groups) > 0}
}

// once reserves one lease and runs it. It returns how long to wait before
// the next reservation.
func (s *Service) once(hard context.Context, q *queueConn, h *hand) (time.Duration, error) {
	m, err := q.call(queuewire.OpReserve, s.reserveRequest(), time.Now().Add(connectTime))
	if err != nil || m.Op != queuewire.OpLease {
		// No work is ready at once for the last connection.
		h.release()
	}

	if err != nil {
		return 0, err
	}

	switch m.Op {
	case queuewire.OpIdle:
		var idle queuewire.Idle

		_ = ipc.DecodeBody(m, &idle)
		if idle.RetryAfter <= 0 {
			idle.RetryAfter = idleDefault
		}

		return idle.RetryAfter, nil
	case queuewire.OpLease:
		var l queuewire.Lease
		if err := ipc.DecodeBody(m, &l); err != nil {
			return 0, err
		}

		// A panic ends this attempt only; its lease expires and the queue
		// decides from the recorded risk.
		return 0, worker.Protect("deliver", "attempt", func() error { return s.attempt(hard, l, h) })
	case queuewire.OpError:
		return errorBackoff, nil
	default:
		return 0, ipc.ErrMalformed
	}
}

// queueConn is one connection to the queue's deliver socket.
type queueConn struct {
	mu sync.Mutex
	c  *ipc.Conn
}

func (s *Service) dialQueue(ctx context.Context) (*queueConn, error) {
	c, err := ipc.Dial(ctx, s.cfg.QueueSocket, connectTime, s.cfg.QueueUID)
	if err != nil {
		return nil, err
	}

	if _, err := ipc.ClientHandshake(c, time.Now(), connectTime, ipc.Hello{Role: queuewire.RoleDeliver, Instance: s.cfg.Instance, Generation: s.cfg.Generation}); err != nil {
		_ = c.Close()

		return nil, err
	}

	return &queueConn{c: c}, nil
}

func (q *queueConn) close() { _ = q.c.Close() }

// call sends one request and reads its reply.
func (q *queueConn) call(op string, body any, deadline time.Time) (ipc.Message, error) {
	q.mu.Lock()
	defer q.mu.Unlock()

	if err := q.c.SetDeadline(deadline); err != nil {
		return ipc.Message{}, err
	}

	if err := q.c.WriteMessage(op, body); err != nil {
		return ipc.Message{}, err
	}

	if err := q.c.Flush(); err != nil {
		return ipc.Message{}, err
	}

	return q.c.ReadMessage()
}

var errQueueRefused = errors.New("deliver: queue refused the request")

// refusal is the queue's error reply with its code.
type refusal struct{ code string }

func (r refusal) Error() string { return errQueueRefused.Error() + ": " + r.code }

func (r refusal) Unwrap() error { return errQueueRefused }

// transient reports a refusal that decided nothing: the store was
// unavailable, stopped, or failed in a way whose effect is unknown. A
// report is repeated after it; a repeat of an applied report is refused
// as stale, so the first result stands.
func transient(err error) bool {
	var r refusal
	if !errors.As(err, &r) {
		return false
	}

	switch r.code {
	case queuewire.CodeUnavail, queuewire.CodeInternal, queuewire.CodeFailed:
		return true
	}

	return false
}

func expectOp(m ipc.Message, err error, op string) error {
	if err != nil {
		return err
	}

	if m.Op != op {
		// The queue's error code is a fixed token; it names why (for
		// example "stale" for a lease that expired).
		var qe queuewire.Error
		if m.Op == queuewire.OpError && ipc.DecodeBody(m, &qe) == nil && qe.Code != "" {
			return refusal{code: qe.Code}
		}

		return errQueueRefused
	}

	return nil
}

// path turns a stored address into an SMTP path.
func path(addr string, reverse bool) (smtp.Path, bool) {
	if addr == "" {
		return smtp.Path{Null: true}, reverse
	}

	i := strings.LastIndexByte(addr, '@')
	if i <= 0 || i == len(addr)-1 {
		return smtp.Path{}, false
	}

	return smtp.Path{Local: addr[:i], Domain: addr[i+1:]}, true
}

func network(hop string) (string, string) {
	if rest, ok := strings.CutPrefix(hop, "unix:"); ok {
		return "unix", rest
	}

	return "tcp", hop
}

// contentReader reads a fetch stream: it returns io.EOF only after the
// queue's end frame, whose values must match the lease. An error frame,
// a foreign frame or a mismatch is an error, so the client never sends
// the terminator for that content.
type contentReader struct {
	cr     *ipc.ContentReader
	length int64
	sum    string
	err    error
	// read counts the octets so far: more than the lease's length is
	// refused at once, before a buffering caller holds them.
	read int64
}

func (r *contentReader) Read(p []byte) (int, error) {
	if r.err != nil {
		return 0, r.err
	}

	n, err := r.cr.Read(p)

	if r.read += int64(n); r.read > r.length {
		r.err = errors.New("deliver: content longer than the lease")

		return 0, r.err
	}

	if err == nil {
		return n, nil
	}

	if !errors.Is(err, io.EOF) {
		r.err = fmt.Errorf("deliver: content stream: %w", err)

		return n, r.err
	}

	last, _ := r.cr.Last()

	var end queuewire.End
	if ipc.DecodeBody(last, &end) != nil || end.Length != r.length || end.SHA256 != r.sum {
		r.err = errors.New("deliver: content does not match the lease")

		return n, r.err
	}

	return n, io.EOF
}
