package receive

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/dnsres"
	"github.com/croessner/switchpost/internal/ipc"
	"github.com/croessner/switchpost/internal/ipc/cleanupwire"
	"github.com/croessner/switchpost/internal/ipc/queuewire"
	"github.com/croessner/switchpost/internal/lookup"
	"github.com/croessner/switchpost/internal/lookupconn"
	"github.com/croessner/switchpost/internal/manage"
	"github.com/croessner/switchpost/smtp"
)

// A simulation runs the session's own code over a transaction somebody describes
// (M16.1; ARCHITECTURE "CLI, HTTP contracts and documentation", "What would
// happen?"). Rules, maps held in the configuration and LMDB files answer as in
// service. Everything outside the process answers only what the description says; a
// question it leaves open makes the step undefined, never a permit. Nothing is
// dialed, queued, counted or reported.

// Scenario describes the client and its transaction.
type Scenario struct {
	Listener string
	// Client is the address after a PROXY header or XCLIENT, Peer the connecting
	// one, empty for the same.
	Client, Peer netip.Addr
	ClientName   string
	Hello        string // empty: no hello was sent
	// TLS: the connection is encrypted. Certificate and PublicKey are the
	// SHA-256 fingerprints of a client certificate and its key, Verified says
	// that it verified.
	TLS, Verified          bool
	Certificate, PublicKey string
	Account                string // of a login that succeeded
	// From and To are the arguments of MAIL FROM and RCPT TO with their
	// parameters, as "<user@example.test> SIZE=1000".
	From    string
	To      []string
	Message []byte // nil ends the simulation after RCPT
	Answers []Answer
}

// Answer is what a service outside the process says of a question.
type Answer struct {
	// Source is map, sender, policy, nauthilus, milter, hook, lua or dns.
	Source string `json:"source"`
	// Name is the entry of the configuration, for dns mx, addr, a or ptr.
	Name string `json:"name"`
	// Key is the key of a map, the name or address of a DNS question, account and
	// sender of a sender map, or the stage of a rule and what it is about; empty
	// stands for every question to Name.
	Key string `json:"key,omitempty"`
	// Result is hit, miss or failed of a map and of dns (also null and implicit
	// for mx), allowed, denied or unlisted of a sender map, or the action of a
	// rule's entry.
	Result string   `json:"result,omitempty"`
	Values []string `json:"values,omitempty"`
}

// Step is one command of the simulation.
type Step struct {
	Command string `json:"command"`
	About   string `json:"about,omitempty"`
	// Result is accepted, replied, or undefined when Undefined names questions
	// without an answer; the reply is the one a failure would give then.
	Result    string            `json:"result"`
	Code      int               `json:"code,omitempty"`
	Enhanced  string            `json:"enhanced,omitempty"`
	Text      string            `json:"text,omitempty"`
	Undefined []Answer          `json:"undefined,omitempty"`
	Decisions []manage.Decision `json:"decisions,omitempty"`
}

// SimulatedRecipient is a recipient the transaction would hand to cleanup.
type SimulatedRecipient struct {
	Original  string `json:"original"`
	Effective string `json:"effective"`
	Route     string `json:"route"`
	Hidden    bool   `json:"hidden,omitempty"` // an automatic copy
	Removed   bool   `json:"removed,omitempty"`
}

// Simulation is the whole answer.
type Simulation struct {
	Instance string `json:"instance"`
	Revision string `json:"revision,omitempty"`
	// Result is accepted, refused or undefined.
	Result     string               `json:"result"`
	Steps      []Step               `json:"steps"`
	Sender     string               `json:"sender"` // effective
	Recipients []SimulatedRecipient `json:"recipients,omitempty"`
	// Held names what would hold the message.
	Held string `json:"held,omitempty"`
}

// Outcomes of a step and of a simulation.
const (
	simAccepted  = "accepted"
	simReplied   = "replied"
	simRefused   = "refused"
	simUndefined = "undefined"
)

// errUndefined answers a question the scenario leaves open.
var errUndefined = errors.New("the simulation has no answer for it")

// simulation gives the answers and collects the questions without one.
type simulation struct {
	ic      config.Instance
	answers []Answer

	mu   sync.Mutex
	open []Answer
}

// ask finds the answer to a question: the exact key first, then one for every key.
func (m *simulation) ask(source, name string, keys ...string) (Answer, bool) {
	for _, k := range append(slices.Clone(keys), "") {
		for _, a := range m.answers {
			if a.Source == source && a.Name == name && a.Key == k {
				return a, true
			}
		}
	}

	m.undefined(source, name, keys[0])

	return Answer{}, false
}

func (m *simulation) undefined(source, name, key string) {
	m.mu.Lock()
	defer m.mu.Unlock()

	q := Answer{Source: source, Name: name, Key: key}
	if !slices.ContainsFunc(m.open, func(a Answer) bool { return a.Source == source && a.Name == name && a.Key == key }) {
		m.open = append(m.open, q)
	}
}

// take returns the questions left open since the last call.
func (m *simulation) take() []Answer {
	m.mu.Lock()
	defer m.mu.Unlock()

	out := m.open
	m.open = nil

	return out
}

// lookups opens the instance's local maps only and binds every other source to the
// scenario.
func (m *simulation) lookups(instance string) (*lookups, error) {
	set, err := lookupconn.Open(instance, m.ic, &lookup.Files{}, func(name string) bool { return m.ic.Maps[name].File() })
	if err != nil {
		return nil, err
	}

	l := &lookups{instance: instance, set: set, maps: set.Maps, senders: set.Senders, sim: m, dns: simDNS{m}, closers: []func(){set.Close}}

	for name, c := range m.ic.Maps {
		switch {
		case c.ConnectionRef == "":
		case c.Service == "sender":
			l.senders[name] = simSender{m, name}
		default:
			l.maps[name] = simMap{m, name}
		}
	}

	return l, nil
}

type simMap struct {
	m    *simulation
	name string
}

func (s simMap) Lookup(_ context.Context, key string) lookup.Result {
	a, ok := s.m.ask("map", s.name, key)

	switch {
	case !ok:
		return lookup.Result{Kind: lookup.Unavailable, Detail: errUndefined.Error()}
	case a.Result == "miss":
		return lookup.Result{Kind: lookup.Miss}
	case a.Result != "hit":
		return lookup.Result{Kind: lookup.Unavailable, Detail: "failed in the scenario"}
	case len(a.Values) == 1:
		return lookup.Result{Kind: lookup.Hit, Value: []byte(a.Values[0])}
	}

	return lookup.Result{Kind: lookup.Hit, List: a.Values}
}

type simSender struct {
	m    *simulation
	name string
}

func (s simSender) CheckSender(_ context.Context, account, sender string) (lookup.SenderVerdict, lookup.Result) {
	a, ok := s.m.ask("sender", s.name, account+" "+sender)
	v := map[string]lookup.SenderVerdict{"allowed": lookup.SenderAllowed, "denied": lookup.SenderDenied, "unlisted": lookup.SenderUnlisted}[a.Result]

	if !ok || v == 0 {
		return 0, lookup.Result{Kind: lookup.Unavailable, Detail: errUndefined.Error()}
	}

	return v, lookup.Result{Kind: lookup.Hit}
}

// simEntry stands for an external entry of a rule list. It runs on the session, so
// that an observed one is over when the step is.
type simEntry struct {
	m            *simulation
	source, name string
	content      bool
}

func (e simEntry) kind() string       { return e.source }
func (e simEntry) needsContent() bool { return e.content }
func (e simEntry) inline() bool       { return true }

func (e simEntry) call(_ context.Context, req extRequest) (extResult, error) {
	about := req.rcpt
	if req.stage == "mail_from" {
		about = req.sender
	}

	if req.observe {
		return extResult{action: "continue"}, nil // its word does not count
	}

	a, ok := e.m.ask(e.source, e.name, strings.TrimSpace(req.stage+" "+about), req.stage)
	if !ok {
		return extResult{}, errUndefined
	}

	switch {
	case a.Result == "failed":
		return extResult{}, errors.New("failed in the scenario")
	case e.source == "nauthilus":
		return extResult{action: "nauthilus." + a.Result}, nil
	}

	return extResult{action: a.Result}, nil
}

// entry replaces the adapter behind e; an entry no adapter would serve stays.
func (m *simulation) entry(source, name string, content bool, e *extEntry) *extEntry {
	if m == nil || e == nil {
		return e
	}

	e.ext = simEntry{m: m, source: source, name: name, content: content}

	return e
}

// luaEntry is a binding's entry, whose script a simulation does not run.
func (m *simulation) luaEntry(ref string) (*extEntry, string) {
	b := m.ic.LuaBindings[ref]

	e := &extEntry{onError: "defer"}
	if b.OnError == "continue" {
		e.onError = "continue"
	}

	return m.entry("lua", ref, b.Stage == "inbound.end_of_message", e), b.Mode
}

// simDNS answers the DNS checks.
type simDNS struct{ m *simulation }

func (d simDNS) MX(_ context.Context, domain string) (dnsres.MX, error) {
	a, ok := d.m.ask("dns", "mx", domain)

	switch {
	case !ok:
		return dnsres.MX{}, errUndefined
	case a.Result == "miss":
		return dnsres.MX{Kind: dnsres.MXNoDomain}, nil
	case a.Result == "null":
		return dnsres.MX{Kind: dnsres.MXNull}, nil
	case a.Result == "implicit":
		return dnsres.MX{Kind: dnsres.MXImplicit, Hosts: []dnsres.MXHost{{Host: domain}}}, nil
	case a.Result != "hit":
		return dnsres.MX{}, dnsres.ErrBogus
	}

	mx := dnsres.MX{Kind: dnsres.MXHosts}

	for i, v := range a.Values {
		pref, host, both := strings.Cut(v, " ")
		if !both {
			pref, host = strconv.Itoa(10*(i+1)), v
		}

		n, err := strconv.ParseUint(pref, 10, 16)
		if err != nil {
			return dnsres.MX{}, fmt.Errorf("mx %s: preference %q", domain, pref)
		}

		mx.Hosts = append(mx.Hosts, dnsres.MXHost{Pref: uint16(n), Host: strings.ToLower(strings.TrimSuffix(host, "."))})
	}

	return mx, nil
}

// addrs are the addresses an answer gives.
func (d simDNS) addrs(name, host string) ([]netip.Addr, error) {
	a, ok := d.m.ask("dns", name, host)

	switch {
	case !ok:
		return nil, errUndefined
	case a.Result == "miss":
		return nil, nil
	case a.Result != "hit":
		return nil, dnsres.ErrBogus
	}

	var out []netip.Addr

	for _, v := range a.Values {
		ip, err := netip.ParseAddr(v)
		if err != nil {
			return nil, err
		}

		out = append(out, ip)
	}

	return out, nil
}

func (d simDNS) Addrs(_ context.Context, host string) (dnsres.Addrs, error) {
	ips, err := d.addrs("addr", host)

	return dnsres.Addrs{IPs: ips, Name: host}, err
}

func (d simDNS) A(_ context.Context, host string) ([]netip.Addr, error) { return d.addrs("a", host) }

func (d simDNS) PTR(_ context.Context, addr netip.Addr) ([]string, error) {
	a, ok := d.m.ask("dns", "ptr", addr.String())

	switch {
	case !ok:
		return nil, errUndefined
	case a.Result == "miss":
		return nil, nil
	case a.Result != "hit":
		return nil, dnsres.ErrBogus
	}

	return a.Values, nil
}

func (d simDNS) HasPTR(ctx context.Context, addr netip.Addr) (bool, error) {
	names, err := d.PTR(ctx, addr)

	return len(names) > 0, err
}

// Simulate runs sc against the configuration of o. It opens local map files and,
// with a message, a private directory it removes again.
func Simulate(ctx context.Context, o RoleOptions, sc Scenario) (Simulation, error) {
	lc, ok := o.Config.Listeners[sc.Listener]
	if !ok {
		return Simulation{}, fmt.Errorf("the instance has no listener %q", sc.Listener)
	}

	o.Log = slog.New(slog.DiscardHandler)
	m := &simulation{ic: o.Config, answers: sc.Answers}

	lk, err := m.lookups(o.Instance)
	if err != nil {
		return Simulation{}, err
	}

	p := policy(o.Instance, o.Config)
	p.OriginalTo, p.Rules = originalTo(o.Routes), compileRules(o.Config, lk, o.Log)

	marker := o.Routes[string(o.Config.RoutingDefaults.RelayHost)].SRSMail.MarkerField

	g := &generation{id: 1, revision: manage.Revision(o.Gen), cfg: o.Config, p: p, lk: lk, redirectMarker: marker, srsModes: srsModes(o.Routes), srsBindings: srsBindings(o.Routes, o.Config), keepOrigin: passesOrigin(o.Routes)}
	defer g.close()

	run := &simRun{m: m, out: Simulation{Instance: o.Instance, Revision: g.revision}}

	if sc.Message != nil {
		dir, err := os.MkdirTemp("", "spsim")
		if err != nil {
			return Simulation{}, err
		}

		defer func() { _ = os.RemoveAll(dir) }()

		p.SpoolDir, p.CleanupSocket, p.CleanupUID = filepath.Join(dir, SpoolDirectory), filepath.Join(dir, CleanupSocket), ipc.ServerUID(-1)

		stop, err := run.cleanup(ctx, p.CleanupSocket, o.Instance)
		if err != nil {
			return Simulation{}, err
		}
		defer stop()
	}

	run.s = simSession(o, g, sc, lc)
	defer run.s.closeCleanup()

	run.transaction(ctx, o.Config, sc)

	return run.finish(), nil
}

// simSession is the session a listener would open for the client.
func simSession(o RoleOptions, g *generation, sc Scenario, lc config.Listener) *session {
	s := newSession(g.p, sc.Client.Unmap().String(), lc.Protocol == "lmtp")
	s.gens = &gens{cur: g}
	s.configure(g, sc.Listener, lc, o.Log)

	s.peer, s.clientName = sc.Peer.Unmap(), sc.ClientName
	if !sc.Peer.IsValid() {
		s.peer = s.clientAddr
	}

	s.proxied = s.peer != s.clientAddr
	s.journal = &journal{}
	s.journal.serve(g)

	s.tlsInfo = &listenerTLS{mandatory: o.TLS[string(lc.TLSProfile)].ClientAuth == "require_and_verify"}

	if sc.TLS {
		s.tls = &cleanupwire.TLS{Version: "TLS 1.3", Cipher: "TLS_AES_128_GCM_SHA256"}
		s.certPresented, s.verified, s.certFP = sc.Certificate != "" || sc.PublicKey != "", sc.Verified, sc.Certificate

		if sc.Verified {
			s.spki = sc.PublicKey
		}
	}

	if sc.Account != "" {
		s.auth = &sessionAuth{svc: &authService{log: o.Log}, listener: sc.Listener, account: sc.Account, mech: smtp.MechPlain}
	}

	return s
}

// simRun is one simulation under way.
type simRun struct {
	m    *simulation
	s    *session
	out  Simulation
	seen int // decisions already given to a step
}

// step records a command's result and reports whether the simulation goes on.
func (r *simRun) step(command, about string, rp smtp.Reply) bool {
	st := Step{Command: command, About: about, Result: simAccepted, Undefined: r.m.take()}

	all := r.s.journal.copy().Decisions
	for _, d := range all[r.seen:] {
		if d.Kind != "reply" {
			st.Decisions = append(st.Decisions, d)
		}
	}

	r.seen = len(all)

	if rp.Code != 0 {
		st.Code, st.Enhanced, st.Text, st.Result = rp.Code, rp.Enhanced.String(), strings.Join(rp.Lines, "\n"), simReplied
		if rp.Code/100 == 2 {
			st.Result = simAccepted
		}
	}

	if len(st.Undefined) > 0 {
		st.Result = simUndefined
	}

	r.out.Steps = append(r.out.Steps, st)

	return st.Result == simAccepted
}

// syntax is the step of a command the SMTP server refuses itself.
func (r *simRun) syntax(command, about string, err error) {
	r.step(command, about, smtp.Reply{Code: 501, Enhanced: smtp.EnhancedCode{Class: 5, Subject: 5, Detail: 4}, Lines: []string{err.Error()}})
}

func (r *simRun) transaction(ctx context.Context, ic config.Instance, sc Scenario) {
	s := r.s

	if !r.step("connect", s.client, s.connected(ctx)) {
		return
	}

	if sc.Hello != "" {
		verb := "EHLO"
		if s.lmtp {
			verb = "LHLO"
		}

		if !r.step("helo", sc.Hello, s.Hello(ctx, smtp.Hello{Verb: verb, Name: sc.Hello})) {
			return
		}
	}

	if !r.mail(ctx, ic, sc) || !r.rcpts(ctx, sc) {
		return
	}

	if sc.Message == nil {
		// What DATA would hand over is known up to the copies, which the
		// list before DATA may still prevent.
		r.recipients(s.rcpts)

		return
	}

	if s.p.Rules != nil && s.account() == "" && !s.prepared && ic.DKIM2.Enabled && ic.DKIM2.Verify {
		r.m.undefined("dkim2", "verification", "")
	}

	if !r.step("data", "", s.DataStart(ctx)) {
		return
	}

	if res := s.Data(ctx, bytes.NewReader(sc.Message)); len(res.Replies) > 0 {
		r.step("end_of_message", "", res.Replies[0])
	} else {
		r.step("end_of_message", "", replyUnavailable)
	}
}

func (r *simRun) mail(ctx context.Context, ic config.Instance, sc Scenario) bool {
	from, err := smtp.ParseMailFrom("FROM:"+sc.From, smtp.MailOptions{SMTPUTF8Offered: offers(ic, "SMTPUTF8")})
	if err != nil {
		r.syntax("mail_from", sc.From, err)

		return false
	}

	var rp smtp.Reply
	if r.s.ingress == "submission" && r.s.account() == "" && !r.s.LoginWaived(ctx) {
		rp = replyLoginRequired
	} else {
		rp = r.s.Mail(ctx, from)
	}

	ok := r.step("mail_from", from.Path.String(), rp)

	r.out.Sender = r.s.from
	if r.s.sender != "" {
		r.out.Sender = r.s.sender
	}

	return ok
}

// rcpts reports whether DATA would follow: some recipient was accepted, and none
// depends on an open question.
func (r *simRun) rcpts(ctx context.Context, sc Scenario) bool {
	accepted, open := false, false

	for _, a := range sc.To {
		to, err := smtp.ParseRcptTo("TO:"+a, smtp.RcptOptions{SMTPUTF8: r.s.smtputf8})
		if err != nil {
			r.syntax("rcpt", a, err)

			continue
		}

		ok := r.step("rcpt", to.Path.String(), r.s.Rcpt(ctx, to))
		accepted = accepted || ok
		open = open || r.out.Steps[len(r.out.Steps)-1].Result == simUndefined
	}

	return accepted && !open
}

func (r *simRun) recipients(all []cleanupwire.Recipient) {
	r.out.Recipients = nil

	for _, x := range all {
		r.out.Recipients = append(r.out.Recipients, SimulatedRecipient{
			Original: x.Original, Effective: x.Effective, Route: x.Route, Hidden: slices.ContainsFunc(x.Via, func(v queuewire.Via) bool { return v.Hidden }), Removed: x.Removed != nil,
		})
	}
}

func (r *simRun) finish() Simulation {
	r.out.Result = simAccepted

	for _, st := range r.out.Steps {
		if st.Result == simUndefined {
			r.out.Result = simUndefined

			return r.out
		}
	}

	if last := r.out.Steps[len(r.out.Steps)-1]; last.Result != simAccepted && last.Command != "rcpt" || len(r.out.Recipients) == 0 && r.s.origins == 0 {
		r.out.Result = simRefused
	}

	return r.out
}

// cleanup stands for the cleanup role: it takes the message, keeps what the
// report shows of it, and publishes nothing.
func (r *simRun) cleanup(ctx context.Context, path, instance string) (func(), error) {
	l, err := ipc.Listen(ipc.ListenConfig{Path: path})
	if err != nil {
		return nil, err
	}

	var done sync.WaitGroup

	done.Go(func() {
		c, _, err := l.Accept()
		if err != nil {
			return
		}

		defer func() { _ = c.Close() }()

		stop := context.AfterFunc(ctx, func() { _ = c.Close() })
		defer stop()

		r.take(c, instance)
	})

	return func() { _ = l.Close(); done.Wait() }, nil
}

// take answers one transaction. The session reads its reply before the report is
// written, so the two never use it at once.
func (r *simRun) take(c *ipc.Conn, instance string) {
	if _, err := ipc.ServerHandshake(c, time.Now(), 5*time.Second, instance, "", cleanupwire.RoleReceive); err != nil {
		return
	}

	var all []cleanupwire.Recipient

	for {
		msg, err := c.ReadMessage()
		if err != nil {
			return
		}

		if msg.Op == cleanupwire.OpRecipients {
			var rb cleanupwire.Recipients
			if ipc.DecodeBody(msg, &rb) != nil {
				return
			}

			all = append(all, rb.Recipients...)

			continue
		}

		var b cleanupwire.Begin
		if msg.Op != cleanupwire.OpBegin || ipc.DecodeBody(msg, &b) != nil {
			return
		}

		all = append(all, b.Recipients...)

		break
	}

	if c.WriteMessage(cleanupwire.OpReady, cleanupwire.Ready{QueueID: "simulated"}) != nil || c.Flush() != nil {
		return
	}

	cr := c.Content(cleanupwire.OpEnd)
	if cr.Drain() != nil {
		return
	}

	last, ok := cr.Last()
	if !ok || last.Op != cleanupwire.OpEnd {
		_ = c.WriteMessage(cleanupwire.OpAborted, nil)
		_ = c.Flush()

		return
	}

	var end cleanupwire.End
	if ipc.DecodeBody(last, &end) != nil {
		return
	}

	r.recipients(all)

	if end.Hold != nil {
		r.out.Held = strings.TrimSpace(end.Hold.Source + " " + end.Hold.Reason)
	}

	_ = c.WriteMessage(cleanupwire.OpReleased, cleanupwire.Released{QueueID: "nothing (simulated)"})
	_ = c.Flush()
}
