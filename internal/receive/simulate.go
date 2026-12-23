package receive

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"net/textproto"
	"os"
	"path/filepath"
	"regexp"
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
	Hello        string // empty: the client sends none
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
	// Source is map, sender, recipient, policy, nauthilus, milter, hook, lua or dns.
	Source string `json:"source"`
	// Name is the entry of the configuration, for dns mx, addr, a or ptr.
	Name string `json:"name"`
	// Key is the key of a map, the name or address of a DNS question, account and
	// sender of a sender map, or the stage of a rule and what it is about; empty
	// stands for every question to Name.
	Key string `json:"key,omitempty"`
	// Result is hit, miss or failed of a map and of dns (also null and implicit
	// for mx), allowed, denied or unlisted of a sender map, valid, unknown,
	// not_served or alias of a recipient service, or the action of a rule's entry.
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

	l := &lookups{instance: instance, set: set, maps: set.Maps, senders: set.Senders, recipients: set.Recipients, sim: m, dns: simDNS{m}, closers: []func(){set.Close}}

	for name, c := range m.ic.Maps {
		switch {
		case c.ConnectionRef == "":
		case c.Service == "sender":
			l.senders[name] = simSender{m, name}
		case c.Service == "recipient":
			l.recipients[name] = simRecipient{m, name}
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

type simRecipient struct {
	m    *simulation
	name string
}

// ResolveRecipient takes valid (with a route as its value), unknown, not_served or
// alias (with the targets as values).
func (s simRecipient) ResolveRecipient(_ context.Context, address string) (lookup.Recipient, lookup.Result) {
	a, ok := s.m.ask("recipient", s.name, address)
	r := lookup.Recipient{Status: map[string]lookup.RecipientStatus{"valid": lookup.ValidRecipient, "unknown": lookup.UnknownRecipient, "not_served": lookup.NotServed, "alias": lookup.AliasRecipient}[a.Result]}

	switch {
	case !ok || r.Status == 0:
		return lookup.Recipient{}, lookup.Result{Kind: lookup.Unavailable, Detail: errUndefined.Error()}
	case r.Status == lookup.AliasRecipient:
		r.Targets = a.Values
	case r.Status == lookup.ValidRecipient && len(a.Values) > 0:
		r.Route = a.Values[0]
	}

	return r, lookup.Result{Kind: lookup.Hit}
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
	p.OriginalTo, p.Onward, p.Rules = originalTo(o.Routes), onward(o.Routes), compileRules(o.Config, lk, o.Log)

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

	if lc.TLSMode == "implicit" && !sc.TLS {
		return Simulation{}, fmt.Errorf("listener %s takes only encrypted connections: say so in the scenario", sc.Listener)
	}

	run.s = simSession(o, g, sc, lc)

	if err := run.converse(ctx, o.Config, lc, sc); err != nil {
		return Simulation{}, err
	}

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
	// accepted counts the recipients the server took.
	accepted int
}

// step records a command's reply and reports whether the simulation goes on.
func (r *simRun) step(command, about string, rp smtp.Reply) bool {
	st := Step{Command: command, About: about, Result: simAccepted, Undefined: r.m.take(), Code: rp.Code, Text: strings.Join(rp.Lines, "\n")}
	if rp.Enhanced != (smtp.EnhancedCode{}) {
		st.Enhanced = rp.Enhanced.String()
	}

	all := r.s.journal.copy().Decisions
	for _, d := range all[r.seen:] {
		if d.Kind != "reply" {
			st.Decisions = append(st.Decisions, d)
		}
	}

	r.seen = len(all)

	if rp.Code >= 400 {
		st.Result = simReplied
	}

	if len(st.Undefined) > 0 {
		st.Result = simUndefined
	}

	r.out.Steps = append(r.out.Steps, st)

	return st.Result == simAccepted
}

// converse holds the scenario's dialogue with the SMTP server of the service, so that
// its checks and its replies are part of the simulation.
func (r *simRun) converse(ctx context.Context, ic config.Instance, lc config.Listener, sc Scenario) error {
	s := r.s
	cfg := s.serverConfig(ic, lc)
	cfg.GreetingDelay, cfg.ErrorDelay, cfg.MinDataRate = 0, 0, 0
	cfg.AuthRequired = cfg.AuthRequired && sc.Account == ""

	switch {
	case sc.TLS:
		cfg.Secured = &tls.ConnectionState{Version: tls.VersionTLS13, HandshakeComplete: true}
	case lc.TLSMode == "starttls_required":
		cfg.TLS, cfg.TLSRequired = &tls.Config{MinVersion: tls.VersionTLS12}, true
	}

	if s.p.Rules != nil {
		cfg.Refuse = s.connected(ctx)
	}

	if !cfgUsable(cfg) {
		return errors.New("the instance has no message size limit")
	}

	near, far := net.Pipe()

	served := make(chan struct{})

	go func() {
		defer close(served)

		_ = cfg.Serve(ctx, far, s)
		_ = far.Close()

		s.releaseTransaction()
		s.closeCleanup()
	}()

	c := &simClient{conn: near, r: bufio.NewReader(near)}
	err := r.dialogue(c, sc)

	_ = near.Close()

	<-served

	return err
}

// cfgUsable reports what smtp.ServerConfig requires.
func cfgUsable(c smtp.ServerConfig) bool { return c.Hostname != "" && c.MaxMessageBytes > 0 }

func (r *simRun) dialogue(c *simClient, sc Scenario) error {
	rp, err := c.reply()
	if err != nil || !r.step("connect", r.s.client, rp) {
		return err
	}

	if sc.Hello != "" {
		verb := "EHLO "
		if r.s.lmtp {
			verb = "LHLO "
		}

		if rp, err = c.command(verb + sc.Hello); err != nil || !r.step("helo", sc.Hello, rp) {
			return err
		}
	}

	if rp, err = c.command("MAIL FROM:" + sc.From); err != nil {
		return err
	}

	on := r.step("mail_from", sc.From, rp)

	if r.out.Sender = r.s.from; r.s.sender != "" {
		r.out.Sender = r.s.sender
	}

	if !on {
		return nil
	}

	if on, err = r.rcpts(c, sc); err != nil || !on {
		return err
	}

	if sc.Message == nil {
		// What DATA would hand over is known up to the copies, which the
		// list before DATA may still prevent.
		r.recipients(r.s.rcpts)

		return nil
	}

	return r.content(c, sc)
}

// rcpts reports whether DATA would follow: some recipient was accepted, and none
// depends on an open question.
func (r *simRun) rcpts(c *simClient, sc Scenario) (bool, error) {
	open := false

	for _, a := range sc.To {
		rp, err := c.command("RCPT TO:" + a)
		if err != nil {
			return false, err
		}

		if r.step("rcpt", a, rp) {
			r.accepted++
		}

		open = open || r.out.Steps[len(r.out.Steps)-1].Result == simUndefined
	}

	return r.accepted > 0 && !open, nil
}

func (r *simRun) content(c *simClient, sc Scenario) error {
	if ic := r.m.ic; r.s.account() == "" && !r.s.prepared && ic.DKIM2.Enabled && ic.DKIM2.Verify {
		r.m.undefined("dkim2", "verification", "")
	}

	rp, err := c.command("DATA")
	if err != nil || !r.step("data", "", rp) {
		return err
	}

	if rp, err = c.message(sc.Message); err != nil {
		return err
	}

	r.step("end_of_message", "", rp)

	return nil
}

// simClient is the client's side of the dialogue.
type simClient struct {
	conn net.Conn
	r    *bufio.Reader
}

func (c *simClient) command(line string) (smtp.Reply, error) {
	if strings.ContainsAny(line, "\r\n") {
		return smtp.Reply{}, errors.New("an address or name of the scenario has a line end")
	}

	if _, err := io.WriteString(c.conn, line+"\r\n"); err != nil {
		return smtp.Reply{}, err
	}

	return c.reply()
}

// message sends content with dot transparency. The server may answer before it has
// read all of it.
func (c *simClient) message(content []byte) (smtp.Reply, error) {
	sent := make(chan struct{})

	go func() {
		defer close(sent)

		w := textproto.NewWriter(bufio.NewWriter(c.conn)).DotWriter()
		_, _ = w.Write(content)
		_ = w.Close()
	}()

	rp, err := c.reply()
	if err != nil || rp.Code >= 400 {
		_ = c.conn.Close() // nothing follows
	}

	<-sent

	return rp, err
}

var enhanced = regexp.MustCompile(`^([245])\.(\d{1,3})\.(\d{1,3}) `)

func (c *simClient) reply() (smtp.Reply, error) {
	var rp smtp.Reply

	for {
		line, err := c.r.ReadString('\n')
		if err != nil || len(line) < 5 {
			// The server closed without a word: an outcome nobody may claim.
			return replyUnavailable, nil //nolint:nilerr // the end of the session is its answer
		}

		text := strings.TrimRight(line[4:], "\r\n")

		if m := enhanced.FindStringSubmatch(text); m != nil {
			var n [3]int
			for i := range n {
				n[i], _ = strconv.Atoi(m[i+1])
			}

			rp.Enhanced, text = smtp.EnhancedCode{Class: n[0], Subject: n[1], Detail: n[2]}, text[len(m[0]):]
		}

		rp.Code, _ = strconv.Atoi(line[:3])
		rp.Lines = append(rp.Lines, text)

		if line[3] == ' ' {
			return rp, nil
		}
	}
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

	if last := r.out.Steps[len(r.out.Steps)-1]; last.Result != simAccepted && last.Command != "rcpt" || r.accepted == 0 {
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
