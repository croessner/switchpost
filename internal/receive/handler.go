// Package receive is the receive role: it serves SMTP and LMTP listeners,
// decides each envelope against the instance's served domains and passes
// accepted messages to cleanup. It never decides acceptance itself: 250
// after DATA is sent only when cleanup reports the durable release, 451
// only for a durable abort, and the connection closes without a reply when
// the outcome is unknown.
package receive

import (
	"cmp"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"hash"
	"io"
	"log/slog"
	"math"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/dkim2"
	"github.com/croessner/switchpost/internal/ipc"
	"github.com/croessner/switchpost/internal/ipc/cleanupwire"
	"github.com/croessner/switchpost/internal/ipc/queuewire"
	"github.com/croessner/switchpost/internal/timing"
	"github.com/croessner/switchpost/smtp"
)

// Replies of the receive role (docs/status.md).
var (
	replyRelayDenied  = smtp.Reply{Code: 550, Enhanced: smtp.EnhancedCode{Class: 5, Subject: 7, Detail: 1}, Lines: []string{"Relaying denied"}}
	replyLookup       = smtp.Reply{Code: 451, Enhanced: smtp.EnhancedCode{Class: 4, Subject: 3, Detail: 0}, Lines: []string{"Recipient lookup unavailable"}}
	replyDiscarded    = smtp.Reply{Code: 250, Enhanced: smtp.EnhancedCode{Class: 2}, Lines: []string{"Message accepted"}}
	replyStorageFull  = smtp.Reply{Code: 452, Enhanced: smtp.EnhancedCode{Class: 4, Subject: 3, Detail: 1}, Lines: []string{"Insufficient system storage"}}
	replyRateLimited  = smtp.Reply{Code: 451, Enhanced: smtp.EnhancedCode{Class: 4, Subject: 7, Detail: 0}, Lines: []string{"Rate limit exceeded, try again later"}}
	replyOverLimit    = smtp.Reply{Code: 550, Enhanced: smtp.EnhancedCode{Class: 5, Subject: 7, Detail: 1}, Lines: []string{"Message exceeds the sender's rate limit"}}
	replyUnavailable  = smtp.Reply{Code: 451, Enhanced: smtp.EnhancedCode{Class: 4, Subject: 3, Detail: 0}, Lines: []string{"Message not accepted, try again later"}}
	replyTooMany      = smtp.Reply{Code: 452, Enhanced: smtp.EnhancedCode{Class: 4, Subject: 5, Detail: 3}, Lines: []string{"Too many recipients"}}
	replyHeaderTooBig = smtp.Reply{Code: 552, Enhanced: smtp.EnhancedCode{Class: 5, Subject: 3, Detail: 4}, Lines: []string{"Header section too large"}}
	replyStructure    = smtp.Reply{Code: 554, Enhanced: smtp.EnhancedCode{Class: 5, Subject: 6, Detail: 0}, Lines: []string{"Message structure exceeds a limit"}}
	replyMalformed    = smtp.Reply{Code: 554, Enhanced: smtp.EnhancedCode{Class: 5, Subject: 6, Detail: 0}, Lines: []string{"Message content malformed"}}
	replyGrantDenied  = smtp.Reply{Code: 451, Enhanced: smtp.EnhancedCode{Class: 4, Subject: 7, Detail: 1}, Lines: []string{"No valid grant for this copy"}}
	replyCopyConflict = smtp.Reply{Code: 554, Enhanced: smtp.EnhancedCode{Class: 5, Subject: 7, Detail: 1}, Lines: []string{"This copy was accepted with other content"}}
	replyTooManyHops  = smtp.Reply{Code: 554, Enhanced: smtp.EnhancedCode{Class: 5, Subject: 4, Detail: 6}, Lines: []string{"Too many hops"}}
)

// clarifyWindow is the time cleanup may spend resolving a lost publish
// reply after the handoff timeout (design r2 §5).
const clarifyWindow = 30 * time.Second

// Policy is the part of an instance's configuration that sessions use.
type Policy struct {
	Instance string
	// Domains maps a served domain (lower case) to its route.
	Domains map[string]string
	// Findings names the filters whose authentication results count, nil without
	// one, and Onward the routes to other hosts (M17.4).
	Findings *findingPolicy
	Onward   map[string]bool
	// Postmaster is the effective target of the bare <Postmaster>.
	Postmaster string
	// MaxFinal is cleanup.max_final_recipients: an RCPT whose alias
	// leaves would cross it gets 452 4.5.3 at RCPT, not at DATA.
	MaxFinal int
	// MaxReceived is smtpd.max_received_headers and Parse the bounds of the
	// message's structure, sent with each Begin.
	MaxReceived int
	Parse       *cleanupwire.ParseLimits
	// MaxPerDomain bounds the accepted recipients of one domain (0: none).
	MaxPerDomain int
	// OriginalTo names the routes whose copies carry X-Original-To: a
	// mailbox reached from two received addresses stays two recipients
	// there, one copy each (ARCHITECTURE "Isolated copies", M4.1 WP-3).
	OriginalTo map[string]bool
	// SessionTimeout and HandoffTimeout set the deadline receive gives
	// cleanup for one message: smtpd.timeouts.data bounds each read, not
	// the transfer, so only the session end bounds the content.
	SessionTimeout time.Duration
	HandoffTimeout time.Duration
	CleanupSocket  string
	SpoolDir       string // private spool for content-stage entries
	Hostname       string // core.hostname, the Milter macro j
	CleanupUID     uint32 // the user that must serve CleanupSocket
	DialTimeout    time.Duration
	// SoftBounce answers a local permanent policy refusal temporarily
	// (core.soft_bounce, M3.5 WP-6b).
	SoftBounce bool
	// Dispositions are smtpd.reject_policy by reply key, Disclosure is
	// smtpd.unknown_recipient_reply (M3.5 WP-6c).
	Dispositions map[string]string
	Disclosure   string
	// Footers are smtpd.reject_footers by key ("*" the wildcard).
	Footers map[string]string
	// Rules are the relay and MAIL FROM rules.
	Rules *rules
	// DKIM2 verifies every message no account submitted (dkim2.verify,
	// M3.5 WP-7c3); nil verifies nothing.
	DKIM2 *Verifier
}

// session is the Handler of one SMTP or LMTP connection.
type session struct {
	// tel records the session's metrics; nil records nothing.
	tel *Telemetry
	// load is the queue's word on its room, shared by the process.
	load *queueLoad
	// dataStart is when the handler received message data, zero once
	// its final reply was recorded; dataBytes is its size.
	dataStart time.Time
	dataBytes int64
	p         *Policy
	gens      *gens            // nil in tests that build a session directly
	txGen     *generation      // pinned at MAIL for the transaction's rules
	tlsInfo   *listenerTLS     // the listener's TLS, nil without
	tls       *cleanupwire.TLS // the negotiated TLS, nil before a handshake
	verified  bool             // a client certificate verified locally
	// certPresented: the client sent a certificate, verified or not.
	certPresented bool
	// certFP is the SHA-256 fingerprint of the client certificate,
	// empty without one or when it is revoked.
	certFP string
	// spki is the SHA-256 of the verified client certificate's public key,
	// empty without one; partner is what the listener's identity map says
	// of it in this transaction.
	spki, partner string
	// checked are the findings of trusted filters in the current transaction.
	checked *authChecks
	// prepend is the current transaction's PREPEND header fields.
	prepend *prependSet
	// mechs caches the AUTH offer narrowed by Lua for the current hello,
	// so EHLO and AUTH see the same set (ARCHITECTURE
	// "inbound.auth_capabilities"); nil until computed.
	mechs    []string
	auth     *sessionAuth // nil on a listener without AUTH
	listener string       // listener name
	ingress  string       // the listener's protocol
	// source is what the instance that hands a message over recorded about it.
	source *queuewire.Accepted
	client string // client IP address
	// adm counts this client's recipients across sessions, with the
	// limits of the session's generation.
	adm       *admission
	admLimits config.Admission
	admExempt bool // the client's recipients are not counted
	// admRelease gives back the admission slot of the current client.
	admRelease func()
	// clientName is the client host name an intermediary reported with
	// XCLIENT NAME; empty when unknown.
	clientName string
	// namedHelo and namedProto are the XCLIENT HELO and PROTO: they stay
	// for the session, whatever the intermediary's own hello says.
	namedHelo, namedProto string
	// forwarded is the XFORWARD record of the open transaction, and
	// keepOrigin stores the client view with the job for a route that
	// passes it on (smtp.provenance).
	forwarded  *queuewire.Origin
	keepOrigin bool
	admNoted   bool // the session logged its first admission refusal
	clientAddr netip.Addr
	// peer is the connecting address: the client, or the proxy on a
	// PROXY listener (smtpd.peer_ip_in).
	peer       netip.Addr
	proxied    bool // the client came from a PROXY header
	delegated  bool // the client was named by XCLIENT
	hideClient bool // smtpd.trace_client: hide
	dnsMemo    *dnsMemo
	domainMemo *domainMemo // the session's answers of the inbound domain entries (M5.3)
	lmtp       bool
	helo       string
	inMail     bool // MAIL accepted in this transaction
	protocol   string
	from       string
	eightBit   bool
	smtputf8   bool // the MAIL parameter SMTPUTF8 (RFC 6531)
	requireTLS bool
	ret, envID string // RFC 3461 MAIL parameters as received
	rcpts      []cleanupwire.Recipient
	pending    []cleanupwire.Recipient // spool mode: Begin waits for the content stage
	origins    int                     // accepted RCPTs of the transaction
	sources    []origin                // per accepted RCPT: received and canonical address
	target     string                  // canonical form of the RCPT being accepted
	sender     string                  // canonical reverse-path, empty when unchanged
	c          *ipc.Conn               // to cleanup, opened at the first DATA
	ready      bool                    // cleanup answered Begin with Ready
	end        time.Time               // the session deadline
	sid        string                  // random session ID for external entries
	qid        string                  // the transaction's queue ID, reserved at MAIL
	rcptParams []smtp.Param            // those of the RCPT under way
	mailParams []smtp.Param            // the parameters of the transaction's MAIL
	txn        int                     // MAIL commands so far, numbering instances
	size       int64                   // the MAIL SIZE declaration, 0 without one
	verb       string                  // the accepted hello verb, upper case
	// refusalKey is the catalog key of a refusal whose reply another key
	// shares (a Lua header rule's header.denied and header.deferred), or
	// noKey for one without a key (a disconnect at connect or hello,
	// whose 421 equals the deferral); finish takes and clears it.
	refusalKey       string
	milters          *dialogues // the session's Milter dialogues
	milterService    string     // the listener's smtpd.milter_service
	removeBcc        bool       // the listener's smtpd.remove_bcc
	workaroundLogged bool       // a client workaround was logged for this session
	// addMissingHeaders is the listener's smtpd.add_missing_headers.
	addMissingHeaders bool
	// prepared is the listener's smtpd.prepared (M6.1): a copy a
	// forwarding service prepared passes without verification, address
	// mappings, automatic copies or content rules.
	prepared bool
	// refusedID is the queue ID of the message cleanup just refused.
	refusedID string
	// receiving: Data reads the content, perhaps chunk by chunk.
	receiving bool
	// maxMessage and maxRecipients are the limits the connection began with.
	maxMessage    int64
	maxRecipients int
	// rcptOptions are the parameter names of the RCPT being decided.
	rcptOptions []string
	// handshakes are the instance's slots of smtpd.max_tls_handshakes, and
	// shaking whether the session holds one.
	handshakes *gate
	shaking    bool
	// perDomain counts the accepted recipients by received domain.
	perDomain map[string]int
	// fixed is the generation a handoff pins for its login and transaction;
	// nil for an SMTP session, whose transactions pin their own.
	fixed *generation
	// service is the source service of a handoff, or of a login under one of
	// its SMTP accounts (M8.1); empty otherwise.
	service string
	// submission identifies a native submission (M17.1), nil otherwise; replayed
	// and stale are what the queue said about it.
	submission      *queuewire.Submission
	replayed, stale bool
	// opened is when the connection was accepted, until its greeting.
	opened time.Time
	// trace is the open transaction's sampled span, nil without one.
	trace *timing.Span
	// grant is the check of a prepared copy's grant (M6.1).
	grant copyCheck
	// home is the generation the connection was accepted under, admitted the
	// listener as it was then.
	home     *generation
	admitted config.Listener
	// redirectAccounts is the listener's smtpd.redirect_accounts (M6.1).
	redirectAccounts []string
	// redirectMarker is the marker field of the instance's relay host,
	// recorded with a redirect input's message.
	redirectMarker string
	// srsModes holds the generation's srsmail route modes: Begin names
	// the srsmail routes the recipients take (M6.1).
	srsModes map[string]string
	// srsBindings holds the srsmail routes' egress identities: Begin
	// names the providers that validated return addresses.
	srsBindings map[string]string
	// redirectRoute is the instance's relay host, recorded likewise.
	redirectRoute string
	hooks         *hookSession // the session's MTA hook state
	lua           *luaUse      // Lua calls and time of the current message
	// began and stored are the connection's start and its messages that were
	// taken, message the clock of the open transaction and finalLine its log line,
	// written with the final reply.
	began     time.Time
	stored    int
	message   clock
	finalLine func(rp smtp.Reply)
	// noted: the command under way has its line in the log.
	noted bool
	// journal notes what the session decides (M16.1); nil notes nothing.
	journal *journal
}

func newSession(p *Policy, client string, lmtp bool) *session {
	d := p.SessionTimeout
	if d <= 0 {
		d = time.Hour // the smtp server's default
	}

	addr, _ := netip.ParseAddr(client)

	s := &session{p: p, client: client, clientAddr: addr, lmtp: lmtp, end: time.Now().Add(d), sid: newSessionID(), began: time.Now(), message: newClock(nil), lua: &luaUse{}, dnsMemo: &dnsMemo{}, domainMemo: &domainMemo{}}
	s.milters = newDialogues(s)
	s.hooks = &hookSession{conn: hookConn{started: time.Now()}}

	return s
}

// TLSStarted records the negotiated TLS and forgets the hello learned
// before it (RFC 3207 §4.2).
func (s *session) TLSStarted(_ context.Context, st tls.ConnectionState) {
	s.helo, s.protocol, s.verb, s.mechs = "", "", "", nil
	s.tls = &cleanupwire.TLS{Version: tls.VersionName(st.Version), Cipher: tls.CipherSuiteName(st.CipherSuite)}

	s.verified, s.certFP = s.tlsInfo.clientCert(st)
	s.spki = ""

	if s.verified && !s.delegated {
		s.spki = certFingerprint(st.PeerCertificates[0].RawSubjectPublicKeyInfo)
	}

	if s.delegated {
		s.certFP = "" // XCLIENT before STARTTLS: still the intermediary's certificate
	}

	s.certPresented = len(st.PeerCertificates) > 0
	if s.hooks != nil {
		s.hooks.cert = certificateOf(st.PeerCertificates, s.verified)
	}

	if s.p.Rules.hasCalls("inbound.tls_ready") {
		s.p.Rules.callNotice("inbound.tls_ready", s.facts(), extRequest{stage: "tls_ready"})
	}
}

// account is the session's confirmed account ID, empty without a login.
// logger is the instance's log; a policy without rules (tests) logs
// through the verifier or nowhere.
func (s *session) logger() *slog.Logger {
	switch {
	case s.p.Rules != nil && s.p.Rules.log != nil:
		return s.p.Rules.log
	case s.p.DKIM2 != nil && s.p.DKIM2.Log != nil:
		return s.p.DKIM2.Log
	}

	return slog.New(slog.DiscardHandler)
}

func (s *session) account() string {
	if s.auth == nil {
		return ""
	}

	return s.auth.account
}

// Hello decides a hello; soft bounce turns a refusal into 421.
func (s *session) Hello(ctx context.Context, h smtp.Hello) smtp.Reply {
	c := newClock(nil)
	rp := s.finish(phaseHelo, s.hello(c.with(s.journal.with(ctx)), h))
	s.journal.reply("helo", h.Name, rp)
	s.refused("helo", rp, c, "name", h.Name)

	return rp
}

func (s *session) hello(ctx context.Context, h smtp.Hello) smtp.Reply {
	if s.hooks != nil {
		s.hooks.caps = nil
	}

	// A refused hello leaves the session state unchanged (RFC 5321 §4.1.4): decide on the candidate name.
	if s.p.Rules != nil {
		f := s.stageFacts()
		f.helo, f.heloVerb, f.offers = cmp.Or(s.namedHelo, h.Name), strings.ToUpper(h.Verb), h.Offers

		res := s.p.Rules.helo.decide(ctx, s.p.Rules, f, extRequest{})
		s.noFooterFor(res)

		if rp := res.replyFor(replyHeloDenied, replyConnectDefer); rp.Code != 0 {
			return rp
		}
	}

	s.helo, s.verb, s.mechs = cmp.Or(s.namedHelo, h.Name), strings.ToUpper(h.Verb), nil

	switch strings.ToUpper(h.Verb) {
	case "EHLO":
		s.protocol = "ESMTP"
	case "LHLO":
		s.protocol = "LMTP"
	default:
		s.protocol = "SMTP"
	}

	s.protocol = cmp.Or(s.namedProto, s.protocol)

	return smtp.Reply{}
}

// Capabilities is what MTA hooks left of the offer (draft-03 §5.10).
func (s *session) Capabilities() smtp.Capabilities {
	if s.hooks == nil {
		return nil
	}

	return s.hooks.caps
}

// LoginWaived lets a client whose certificate a relay permit names start
// a transaction on a submission listener without AUTH (smtp.LoginWaiver).
// It asks the active generation; mail checks again with the one the
// transaction pins.
func (s *session) LoginWaived(context.Context) bool {
	rules := s.p.Rules
	if s.gens != nil {
		g := s.gens.acquire()
		defer s.gens.release(g)

		rules = g.p.Rules
	}

	return rules != nil && rules.certRelay(s.facts())
}

// waiverLost reports a transaction on a submission listener without a
// login whose pinned generation no longer waives it for the client's
// certificate, after a reload between LoginWaived and mail.
func (s *session) waiverLost() bool {
	f := s.facts()

	return f.ingress == "submission" && f.account == "" && (s.p.Rules == nil || !s.p.Rules.certRelay(f))
}

func (s *session) facts() sessionFacts {
	return sessionFacts{listener: s.listener, ingress: s.ingress, account: s.account(), client: s.clientAddr, peer: s.peer, proxied: s.proxied, delegated: s.delegated, clientName: s.clientName, stage: s.stageFacts, milters: s.milters, hooks: s.hooks, lua: s.lua, heloName: s.helo, dns: s.dnsMemo, domains: s.domainMemo, certFP: s.certFP, partner: s.partner, certVerified: s.verified && !s.delegated, certPresented: s.certPresented && !s.delegated, encrypted: s.tls != nil, prepend: s.prepend, checked: s.checked, nullSender: s.inMail && s.from == ""}
}

// Mail decides MAIL FROM under the instance's soft bounce.
func (s *session) Mail(ctx context.Context, from smtp.MailFrom) smtp.Reply {
	s.message = newClock(nil)
	c := newClock(s.message.totals)
	rp := s.mailFrom(c.with(s.journal.with(ctx)), from)
	s.journal.reply("mail_from", from.Path.String(), rp)
	s.refused("mail", rp, c, "from", from.Path.String())

	return rp
}

func (s *session) mailFrom(ctx context.Context, from smtp.MailFrom) smtp.Reply {
	s.endTrace()

	ctx, s.trace = timing.Root(ctx, "submission", timing.Attr{Key: "switchpost.listener", Value: s.listener}, timing.Attr{Key: "switchpost.session_id", Value: s.sid})

	s.pinTransaction()

	if s.fixed == nil && s.txGen != nil && (s.moved(s.txGen.cfg) || s.gens.overdue(s.home)) {
		s.refusalKey = noKey

		return s.finish(phaseMail, replyDisconnect)
	}

	if s.waiverLost() {
		return s.finish(phaseMail, replyLoginRequired)
	}

	rp := s.load.admit(ctx, time.Now())
	if rp.Code == 0 {
		rp = s.identify(ctx)
	}

	if rp.Code == 0 {
		rp = s.grant.mail(from, time.Now())
	}

	if rp.Code == 0 {
		rp = s.mail(ctx, from)
	}

	if out, ok := s.dnsReason(phaseMail, rp); ok {
		return out
	}

	return s.finish(phaseMail, rp)
}

// begins starts a transaction's own state; a refused MAIL opens none, and what it
// left ends here.
func (s *session) begins(from smtp.MailFrom) {
	s.domainMemo.transaction()
	s.txn++
	// The message's queue ID from here on (ARCHITECTURE "Milter protocol 6
	// and standard macros"); it confirms no acceptance (M13.2).
	s.qid = queuewire.NewID()
	s.journal.message(s.qid)
	s.mailParams = from.Params

	if s.milters != nil {
		s.milters.edits = nil // a refused MAIL leaves none behind
	}

	s.checked = &authChecks{}
	s.prepend = &prependSet{log: s.logger(), noBcc: s.removeBcc}
	// A fresh budget: an observation of the last message still queued
	// keeps charging its own (PR 3 review).
	s.lua = &luaUse{}
	// Hook extension data and recipients belong to one transaction
	// (draft-03 §5.8): a refused MAIL opens none, so nothing it wrote
	// may reach the next one.
	s.hooks.reset()
}

// mail decides MAIL FROM in the generation Mail pinned.
func (s *session) mail(ctx context.Context, from smtp.MailFrom) smtp.Reply {
	s.begins(from)

	sender := ""
	if !from.Path.Null {
		sender = from.Path.Local + "@" + from.Path.Domain
	}

	effective := sender

	s.size = 0

	if p, ok := smtp.Lookup(from.Params, "SIZE"); ok {
		if n, err := smtp.ParseSize(p.Value); err == nil && n <= math.MaxInt64 {
			s.size = int64(n)
		}
	}

	if s.p.Rules != nil {
		if rp := s.p.Rules.mail(ctx, s.facts(), sender, mailOptions(from.Params)); rp.Code != 0 {
			return rp
		}

		// Canonical: send-as rights hold for both forms.
		c, ok := s.canonicalSender(ctx, sender)
		if !ok {
			return replySenderDefer
		}

		if !sameAddress(c, sender) {
			f := s.facts()
			f.form = "canonical"

			if rp := s.p.Rules.mail(ctx, f, c, mailOptions(from.Params)); rp.Code != 0 {
				return rp
			}

			effective = c
		}

		s.prepend.commit()
	}

	s.from, s.sender, s.inMail = sender, "", true

	s.forwarded = s.takeForwarded(from.Forwarded)
	if !sameAddress(effective, sender) {
		s.sender = effective
	}

	s.eightBit = false
	if p, ok := smtp.Lookup(from.Params, "BODY"); ok && strings.EqualFold(p.Value, "8BITMIME") {
		s.eightBit = true
	}

	s.smtputf8 = from.SMTPUTF8

	// The session accepts REQUIRETLS only inside TLS (RFC 8689 §4.1).
	_, s.requireTLS = smtp.Lookup(from.Params, "REQUIRETLS")

	// The DSN parameters (RFC 3461 §4.3, §4.4), checked by the session.
	s.ret, s.envID = "", ""
	if p, ok := smtp.Lookup(from.Params, "RET"); ok {
		s.ret = strings.ToUpper(p.Value)
	}

	if p, ok := smtp.Lookup(from.Params, "ENVID"); ok {
		s.envID = p.Value
	}

	return smtp.Reply{}
}

// Rcpt accepts recipients at served domains, routed to the domain's route.
// The bare <Postmaster> resolves once to the effective postmaster target;
// postmaster@served stays on its own domain (design r2 §10).
// Rcpt decides an RCPT and records its outcome for MTA hooks (draft-03
// §5.4: recipients appear with their status, rejected ones too).
func (s *session) Rcpt(ctx context.Context, to smtp.RcptTo) smtp.Reply {
	c, before := newClock(s.message.totals), s.origins
	ctx = c.with(s.journal.with(timing.With(ctx, s.trace)))

	// The attempt was charged in Gate; an unauthenticated client's
	// unknown and relay-denied recipients count towards the harvesting
	// limit.
	counted := s.adm != nil && s.account() == "" && !s.admExempt

	s.rcptOptions, s.rcptParams = mailOptions(to.Params), to.Params

	raw, dropped := s.rcpt(ctx, to), false
	if raw.Code == 0 {
		s.prepend.commit()
		dropped = s.changeAccepted()
	} else {
		s.prepend.discard()
	}

	if counted && (unknownKey(raw) != "" || sameReply(raw, replyRelayDenied)) {
		s.adm.rejected(s.client, s.admLimits)
	}

	// Hooks see the reply the client got.
	rp := s.rcptReply(raw, to)

	sent := rp
	if sent.Code == 0 {
		sent = smtp.Reply{Code: 250, Enhanced: smtp.EnhancedCode{Class: 2, Subject: 1, Detail: 5}, Lines: []string{"OK"}}
	}

	s.hooks.recordRcpt(to, sent, dropped, s.expansion(sent.Code))
	s.journal.reply("rcpt", to.Path.String(), rp)
	s.rcptLine(to, rp, before, c)

	return rp
}

// expansion are the addresses the RCPT just accepted resolves to, nil where it
// is delivered as given.
func (s *session) expansion(code int) []string {
	if code != 250 || s.origins == 0 {
		return nil
	}

	var out []string

	for _, r := range s.rcpts {
		if slices.ContainsFunc(r.Via, func(v queuewire.Via) bool { return v.Origin == s.origins-1 }) {
			out = append(out, r.Effective)
		}
	}

	if len(out) == 1 && sameAddress(out[0], s.sources[s.origins-1].received) {
		return nil
	}

	return out
}

// rcptGate stops RCPT at the most the DKIM2 daemon verifies: later
// ones wait for the next transaction (RFC 5321 §4.5.3.1.10), so the
// envelope never fails after DATA (M3.5 WP-7c3). On a prepared input it
// then binds the copy's grant to the recipient (M6.1).
func (s *session) rcptGate(to smtp.RcptTo) smtp.Reply {
	if s.verifies() && s.origins >= dkim2.MaxRecipients {
		return replyTooMany
	}

	// smtpd.max_recipients_per_domain: the next transaction takes them.
	if s.p.MaxPerDomain > 0 && s.perDomain[config.DomainKey(to.Path.Domain)] >= s.p.MaxPerDomain {
		return replyTooMany
	}

	return s.grant.rcpt(s.from, to, s.requireTLS)
}

// postmaster takes RCPT TO:<Postmaster> for the configured mailbox.
func (s *session) postmaster(ctx context.Context, to smtp.RcptTo) smtp.Reply {
	original, effective := to.Path.String(), s.p.Postmaster

	route, ok := s.p.Domains[domainOf(effective)]
	if effective == "" || !ok {
		return replyLookup // configuration gap: the target is not served
	}

	if s.p.Rules != nil {
		if rp := s.p.Rules.postmasterTarget(ctx, s.facts(), effective); rp.Code != 0 {
			return rp
		}
	}

	s.target = effective
	s.addRecipient(cleanupwire.Recipient{Original: original, Effective: effective, Route: route}, s.via(to, original, "postmaster"))

	return smtp.Reply{}
}

func (s *session) rcpt(ctx context.Context, to smtp.RcptTo) smtp.Reply {
	if rp := s.rcptGate(to); rp.Code != 0 {
		return rp
	}

	original := to.Path.Local + "@" + to.Path.Domain
	effective := original

	if to.Path.Postmaster && to.Path.Domain == "" {
		return s.postmaster(ctx, to)
	}

	s.target = original

	route, final, rp := s.route(ctx, original)
	if rp.Code != 0 {
		return rp
	}

	rule := ""

	if s.p.Rules != nil {
		// Canonical: the received address passed admission; the canonical
		// destination needs its own permission, so a mapping never grants
		// relaying.
		target, ok := s.canonicalRecipient(ctx, original)
		if !ok {
			return replyLookup
		}

		if !sameAddress(target, original) {
			if route, final, rp = s.route(ctx, target); rp.Code != 0 {
				return rp
			}

			effective, rule, s.target = target, "canonical", target
		} else {
			target = original // a rewrite that only folds the domain changes nothing
		}

		eff, leaves, rp := s.p.Rules.recipientLeaves(ctx, s.facts(), original, target, final, s.p.Postmaster, s.aliasDomains())
		if rp.Code != 0 {
			return rp
		}

		if leaves != nil {
			return s.addLeaves(to, original, target, leaves)
		}

		// A postmaster without its own mailbox goes to the instance's
		// postmaster target, at a served domain.
		if eff != target {
			r, ok := s.p.Domains[domainOf(eff)]
			if !ok {
				return replyLookup
			}

			effective, route, rule = eff, r, "postmaster"
		}
	}

	s.addRecipient(cleanupwire.Recipient{Original: original, Effective: effective, Route: route}, s.via(to, original, rule))

	return smtp.Reply{}
}

// route is the route of a recipient at a served domain, or the relay
// route of an external one the relay check permits.
func (s *session) route(ctx context.Context, addr string) (string, bool, smtp.Reply) {
	return s.routeBy(ctx, addr, false)
}

// routeBy is route; static skips external relay entries.
func (s *session) routeBy(ctx context.Context, addr string, static bool) (string, bool, smtp.Reply) {
	route, final := s.p.Domains[domainOf(addr)]
	dest := destExternal

	if final {
		dest = s.p.Rules.staticServed(domainOf(addr)).destination()
	}

	if s.p.Rules.hasDomainMaps() {
		// The entries in their order, static and mapped alike.
		sd, failed := s.p.Rules.resolve(ctx, s.facts(), addr)
		if failed {
			return "", false, replyLookup
		}

		route, final, dest = sd.route, sd.served, sd.destination()
	}

	// Without relay rules an instance serves its domains only (M1).
	if s.p.Rules == nil || len(s.p.Rules.relayRules) == 0 && !s.p.Rules.relayOpen {
		if !final {
			return "", false, replyRelayDenied
		}

		return route, true, smtp.Reply{}
	}

	ext, rp, ok := s.p.Rules.relay(ctx, s.facts(), dest, addr, static)
	if !ok {
		return "", false, rp
	}

	if !final {
		route = ext
	}

	return route, final, smtp.Reply{}
}

// via is the origin of the RCPT being accepted: its sequence number in
// the transaction, its address as received and its DSN parameters.
func (s *session) via(to smtp.RcptTo, original, rule string) queuewire.Via {
	v := queuewire.Via{Origin: s.origins, Address: original, Rule: rule}

	if p, ok := smtp.Lookup(to.Params, "ORCPT"); ok {
		// Stored in the one ASCII form (RFC 6533 §3).
		// A value too long in that form is dropped.
		v.ORCPT = p.Value
		if n, ok := smtp.NormalizeORCPT(p.Value); ok {
			v.ORCPT = n
		}
	}

	if p, ok := smtp.Lookup(to.Params, "NOTIFY"); ok {
		v.Notify = p.Value
	}

	return v
}

// fits reports whether r with v added stays within maxMergedBytes.
func fits(r cleanupwire.Recipient, v queuewire.Via) bool {
	r.Via = append(slices.Clip(r.Via), v)
	b, err := json.Marshal(r)

	return err == nil && len(b) <= maxMergedBytes
}

// addLeaves records an accepted RCPT that an alias expanded: every leaf
// is a recipient reached from this origin along its path.
//
// Leaves that would take the transaction past cleanup.max_final_recipients
// leave it unchanged and get 452 4.5.3 (RFC 5321 §4.5.3.1.10); an alias
// that alone exceeds the limit is an oversized mapping and raises an alarm.
func (s *session) addLeaves(to smtp.RcptTo, original, target string, leaves []leaf) smtp.Reply {
	base := s.via(to, original, "alias")

	// The path lists the aliases after the received address; a canonical
	// target is the first of them.
	skip := 1
	if target != original {
		skip = 0
	}

	saved := s.rcpts
	s.rcpts = slices.Clone(s.rcpts)

	for _, l := range leaves {
		v := base
		v.Path = slices.Clone(l.path[skip:])

		s.merge(cleanupwire.Recipient{Original: original, Effective: l.address, Route: l.route}, v)
	}

	if s.p.MaxFinal > 0 && len(s.rcpts) > s.p.MaxFinal {
		s.rcpts = saved

		if len(leaves) > s.p.MaxFinal {
			s.p.Rules.aliasAlarm("more targets than cleanup.max_final_recipients", original)
		}

		return replyTooMany
	}

	targets := make([]string, 0, len(leaves))
	for _, l := range leaves {
		targets = append(targets, l.address)
	}

	s.accepted(original, targets...)

	return smtp.Reply{}
}

// addRecipient records an accepted RCPT. A recipient that an earlier RCPT
// already reaches with the same route and DSN parameters gains this
// origin instead of a second handoff (docs/addresses-and-provenance.md,
// "Loops, limits and duplicates"); differing ORCPT or NOTIFY keep it
// separate, because one outbound RCPT carries one of each.
func (s *session) addRecipient(r cleanupwire.Recipient, v queuewire.Via) {
	s.merge(r, v)
	s.accepted(v.Address, r.Effective)
}

// accepted counts an accepted RCPT and records its addresses for the
// recipient copy rules, with whether its targets are all SRS returns.
func (s *session) accepted(received string, targets ...string) {
	target := s.target
	if target == "" {
		target = received
	}

	returns := s.p != nil && s.p.Rules.returnsOnly(targets)
	s.sources = append(s.sources, origin{received: received, canonical: target, returns: returns})
	s.origins++
	s.target = ""

	if s.perDomain == nil {
		s.perDomain = map[string]int{}
	}

	if at := strings.LastIndexByte(received, '@'); at >= 0 {
		s.perDomain[config.DomainKey(received[at+1:])]++
	}
}

// maxMergedBytes bounds the encoding of a merged recipient well below
// ipc.BatchBytes, so merging never makes a recipient unsendable.
const maxMergedBytes = ipc.BatchBytes / 4

// merge adds one recipient reached by origin v, or adds v to a recipient
// that an earlier RCPT already reaches. A recipient that is full (MaxVias
// or maxMergedBytes) gets a second entry for the same mailbox: one more
// handoff, never a transaction that cannot be published.
func (s *session) merge(r cleanupwire.Recipient, v queuewire.Via) {
	for i := range s.rcpts {
		e := &s.rcpts[i]
		if s.p != nil && s.p.OriginalTo[r.Route] && !sameAddress(e.Original, r.Original) {
			continue
		}

		// A copy another instance handed over stays apart.
		if len(e.Via) > 0 && e.Via[0].Hidden {
			continue
		}

		if e.Removed == nil && e.Effective == r.Effective && e.Route == r.Route && len(e.Via) < queuewire.MaxVias && fits(*e, v) && !slices.ContainsFunc(e.Via, func(o queuewire.Via) bool {
			return o.ORCPT != v.ORCPT || o.Notify != v.Notify || o.Origin == v.Origin
		}) {
			e.Via = append(e.Via, v)

			return
		}
	}

	r.Via = []queuewire.Via{v}
	s.rcpts = append(s.rcpts, r)
}

func domainOf(addr string) string {
	i := strings.LastIndexByte(addr, '@')
	if i < 0 {
		return ""
	}

	return config.DomainKey(addr[i+1:])
}

// DataStart opens the message at cleanup before 354, so that a capacity
// refusal is a 452 before any content.
func (s *session) DataStart(ctx context.Context) smtp.Reply {
	c := newClock(s.message.totals)
	rp := s.dataStarts(c.with(s.journal.with(timing.With(ctx, s.trace))))
	s.journal.reply("data", "", rp)
	s.refused("data", rp, c, "queue_id", s.qid, "from", s.from)

	return rp
}

func (s *session) dataStarts(ctx context.Context) smtp.Reply {
	if rp := s.beforeData(ctx); rp.Code != 0 {
		return s.finish(phaseData, rp)
	}

	// Automatic copies join as hidden recipients, never merged with
	// visible ones; a failed lookup defers the whole message.
	copies, ok := s.copies(ctx)
	if !ok {
		return replyLookup
	}

	all := append(slices.Clip(s.rcpts), copies...)
	if s.p.MaxFinal > 0 && len(all) > s.p.MaxFinal {
		return replyTooMany
	}

	// A content-stage entry sees the whole message before cleanup gets
	// anything, Begin included (M3.3 plan, BB2): Data sends Begin after
	// the decision.
	// DKIM2 verification needs the message as received, too (M3.5
	// WP-7c3).
	if (s.p.Rules != nil && s.p.Rules.endOfMessage.needsContent()) || s.changesContent() || len(s.milters.edits) > 0 {
		s.pending, s.ready = all, true

		return smtp.Reply{}
	}

	return s.begin(ctx, all)
}

// begin dials cleanup if needed and sends Begin with the recipients.
// beginFrame is the transaction's Begin without its recipients.
func (s *session) beginFrame() cleanupwire.Begin {
	results, sealRoutes := s.authResults()

	return cleanupwire.Begin{
		QueueID: s.qid,
		Trace:   s.trace.SpanContext().String(), Provenance: s.provenance(), HookData: s.hooks.kept(), Service: s.sourceService(), ClientAddress: s.client, Helo: s.helo, HideClient: s.hideClient, Protocol: s.protocol, Ingress: s.ingress, NoBcc: s.removeBcc, TLS: s.tls, From: s.from, Sender: s.sender, EightBit: s.eightBit, SMTPUTF8: s.smtputf8, RequireTLS: s.requireTLS, Ret: s.ret, EnvID: s.envID,
		Deadline: s.end.Add(s.p.HandoffTimeout + clarifyWindow), MaxReceived: s.p.MaxReceived, Parse: s.p.Parse, Findings: s.facts().findings(), Account: s.account(), Prepend: s.prependList(), Prepared: s.prepared, Copy: s.grant.wire(), Submission: s.submission, AuthResults: results, SealRoutes: sealRoutes, RedirectInput: s.redirectInput(), RedirectMarker: s.redirectMarkerName(), RedirectRoute: s.redirectRouteName(),
	}
}

func (s *session) begin(ctx context.Context, all []cleanupwire.Recipient) smtp.Reply {
	if s.c == nil {
		c, err := dialCleanup(ctx, s.p)
		if err != nil {
			return replyUnavailable
		}

		s.c = c
	}

	b := s.beginFrame()
	b.ReturnRoutes, b.ForwardRoutes = srsRoutes(all, s.srsModes)
	b.ReturnBindings = returnBindings(b.ReturnRoutes, s.srsBindings)

	// The batches are written under this message's deadline, not the
	// previous one's.
	if err := s.c.SetDeadline(b.Deadline); err != nil {
		return s.lost()
	}

	// Batches are bounded by count and encoded size; Begin carries the
	// last one, which leaves it room within a control frame.
	batches, err := ipc.Batch(all, cleanupwire.MaxRecipientsPerFrame)
	if err != nil || len(batches) == 0 {
		return replyUnavailable
	}

	separate, inBegin := splitBegin(b, batches)
	for _, rb := range separate {
		if err := s.c.WriteMessage(cleanupwire.OpRecipients, cleanupwire.Recipients{Recipients: rb}); err != nil {
			return s.lost()
		}
	}

	b.Recipients = inBegin

	m, err := s.call(cleanupwire.OpBegin, b, b.Deadline)
	if err != nil {
		return s.lost()
	}

	switch m.Op {
	case cleanupwire.OpReady:
		s.ready = true

		var r cleanupwire.Ready
		if ipc.DecodeBody(m, &r) == nil {
			s.load.ready(r.Throttle, time.Now())
		}

		return smtp.Reply{}
	case cleanupwire.OpError:
		rp := refusal(m)
		if rp.Code == replyStorageFull.Code && rp.Enhanced == replyStorageFull.Enhanced {
			s.load.refused(time.Now())
		}

		return rp
	default:
		return s.lost()
	}
}

// crowded reports a Begin whose own fields take the room a recipient
// batch would have: PREPEND fields (at most maxPrependBytes), the srsmail
// routes and return bindings (up to 16 of 512 bytes, M6.1), many findings
// or more about the message's origin than its own session.
func crowded(b cleanupwire.Begin) bool {
	return len(b.Prepend) > 0 || len(b.ReturnRoutes) > 0 || len(b.ForwardRoutes) > 0 || len(b.ReturnBindings) > 0 || len(b.Findings) > 8 || len(b.Provenance) > 512 || b.HookData != ""
}

// splitBegin decides which recipient batches go in their own frames and
// which one Begin carries. A crowded Begin takes the room the last batch
// would have: every batch goes in its own frame then, and Begin holds the
// session facts and its own fields.
func splitBegin(b cleanupwire.Begin, batches [][]cleanupwire.Recipient) ([][]cleanupwire.Recipient, []cleanupwire.Recipient) {
	if crowded(b) {
		return batches, nil
	}

	return batches[:len(batches)-1], batches[len(batches)-1]
}

func refusal(m ipc.Message) smtp.Reply {
	var e cleanupwire.Error

	_ = ipc.DecodeBody(m, &e)

	switch e.Code {
	case cleanupwire.CodeFull:
		return replyStorageFull
	case cleanupwire.CodeContent:
		if e.Reason == "cleanup.too_many_recipients" {
			return replyTooMany
		}

		return replyMalformed
	default:
		return replyUnavailable
	}
}

// lost drops the cleanup connection before content was sent: nothing can
// be published without an end frame, so 451 is safe.
func (s *session) lost() smtp.Reply {
	s.closeCleanup()

	return replyUnavailable
}

func (s *session) call(op string, body any, deadline time.Time) (ipc.Message, error) {
	if err := s.send(op, body, deadline); err != nil {
		return ipc.Message{}, err
	}

	return s.c.ReadMessage()
}

func (s *session) send(op string, body any, deadline time.Time) error {
	if err := s.c.SetDeadline(deadline); err != nil {
		return err
	}

	if err := s.c.WriteMessage(op, body); err != nil {
		return err
	}

	return s.c.Flush()
}

// Data streams the content to cleanup and answers from cleanup's outcome
// (design r2 §2): before the end frame any failure is 451; after it only
// Released gives 250 and Aborted 451, anything else closes without reply.
func (s *session) Data(ctx context.Context, body io.Reader) smtp.DataResult {
	// The final reply is recorded when written (replied), after the
	// SMTP layer may have replaced it.
	s.dataStart, s.dataBytes, s.receiving = time.Now(), 0, true
	defer func() { s.receiving = false }()

	res := s.data(s.message.with(s.journal.with(timing.With(ctx, s.trace))), body)
	s.contentDone(res)

	return res
}

// ownRefusal notes a refusal the SMTP layer decided itself: it reached no handler.
func (s *session) ownRefusal(a smtp.Answered) {
	content := !s.dataStart.IsZero() && (a.Verb == "DATA" || a.Verb == "BDAT")

	if a.Reply.Code >= 400 && !s.noted && !s.receiving && !content {
		command := strings.ToLower(a.Verb)
		s.refused(command, a.Reply, newClock(nil), "argument", a.Arg)
		s.journal.reply(command, a.Arg, a.Reply)
	}

	s.noted = false
}

// replied sees every reply written to the client: the first final reply
// to message data records the submission metrics.
func (s *session) replied(a smtp.Answered) {
	verb, code, took := a.Verb, a.Reply.Code, a.Took

	s.ownRefusal(a)

	s.tel.reply(timing.With(context.Background(), s.trace), s.listener, verb, code, took)

	// The reply to a chunk before the last one comes while Data still runs.
	final := (verb == "DATA" || verb == "BDAT") && code != 354 && !s.dataStart.IsZero() && !s.receiving

	if s.hooks != nil {
		s.hooks.counters.count(verb, code, took, final)
	}

	if verb == "MAIL" && code/100 != 2 {
		s.endTrace()
	}

	if verb == "CONNECT" && !s.opened.IsZero() {
		timing.Observe(timing.Setup, time.Since(s.opened), s.listener, replyClass(code))
		s.opened = time.Time{}
	}

	if final {
		if s.finalLine != nil {
			s.finalLine(a.Reply)
			s.finalLine = nil
		}

		s.tel.data(s.listener, time.Since(s.dataStart), code, s.dataBytes)
		s.dataStart = time.Time{}
		s.trace.Set("switchpost.reply_class", replyClass(code))
		s.trace.End(code/100 == 4)
		s.trace = nil
	}
}

func (s *session) data(ctx context.Context, body io.Reader) smtp.DataResult {
	if !s.ready {
		return s.result(replyUnavailable)
	}

	s.ready = false

	scan := s.headerScan()

	// A content-stage entry sees the whole message before cleanup gets
	// any of it (M3.3 plan, BB2); otherwise content streams through.
	sp, rp := s.contentSpool(ctx)
	if rp.Code != 0 {
		return s.result(rp)
	}

	defer sp.remove()

	h := sha256.New()

	n, rp, done := s.receiveContent(ctx, body, h, scan, sp)
	s.dataBytes = n

	if done {
		return s.result(rp)
	}

	if rp := s.grant.content(h.Sum(nil)); rp.Code != 0 {
		s.cancel()

		return s.result(rp)
	}

	// Taken before any change: a Milter or hook may remove the fields.
	dkim2 := spoolDKIM2(sp)

	// Decided before publication: a refusal never sends the end frame,
	// so cleanup discards the content (ARCHITECTURE "Confirmed visible
	// sender check").
	r, rp := s.beforePublication(ctx, scan, sp, n)
	defer r.done()

	if rp.Code != 0 {
		s.cancel()

		return s.result(rp)
	}

	if res, ok := s.discarded(); ok {
		return res
	}

	if sp != nil {
		if n, h, rp = s.handoffSpool(ctx, sp, r, n, h); rp.Code != 0 {
			return s.result(rp)
		}
	}

	end := cleanupwire.End{Length: n, SHA256: hex.EncodeToString(h.Sum(nil)), DKIM2: dkim2, Hold: s.prepend.heldBy()}
	if s.sourceService() != "" {
		end.Received = s.dataBytes
	}

	if err := s.send(cleanupwire.OpEnd, end, time.Now().Add(s.p.HandoffTimeout+clarifyWindow)); err != nil {
		// The end frame did not leave in full: cleanup cannot publish.
		s.closeCleanup()

		return s.result(replyUnavailable)
	}

	m, err := s.c.ReadMessage()
	if err != nil {
		s.closeCleanup()

		return smtp.DataResult{Close: true}
	}

	return s.outcome(m)
}

// changesContent reports whether the session itself needs the whole message:
// to verify it, or to change its header.
func (s *session) changesContent() bool {
	return len(s.ownAuthservIDs()) > 0 || s.removeBcc || s.addMissingHeaders || s.rewritesHeaders()
}

// contentSpool opens the spool a content-stage entry or DKIM2
// verification needs; nil when the content streams through.
func (s *session) contentSpool(ctx context.Context) (*spool, smtp.Reply) {
	sp, err := s.openSpool()
	if err != nil && !s.changesContent() && !s.p.Rules.endOfMessage.enforcedNeedsContent() {
		// Only observed entries wanted the content: they go without it
		// and the message streams as usual.
		s.p.Rules.log.Warn("spool unavailable, observed entries see no content", "error", err)

		all := s.pending
		s.pending = nil

		return nil, s.begin(ctx, all)
	}

	if err != nil {
		s.logger().Error("spool unavailable", "error", err)

		return nil, s.cancel()
	}

	return sp, smtp.Reply{}
}

// beforePublication keeps the message as received and removes forged
// results before anything sees or changes it, then runs the
// end-of-message stage (M3.5 WP-7c3). The caller releases what it
// keeps.
func (s *session) beforePublication(ctx context.Context, scan *headerScan, sp *spool, n int64) (*received, smtp.Reply) {
	r, rp := s.holdReceived(ctx, sp)
	if rp.Code != 0 {
		return nil, rp
	}

	stripped, rp := s.stripForged(sp)
	if rp.Code != 0 {
		return r, rp
	}

	chain, rp := s.arcChain(sp)
	if rp.Code != 0 {
		return r, rp
	}

	// Filters, hooks and signers see the added fields.
	added, rp := s.addMissing(sp)
	if rp.Code != 0 {
		return r, rp
	}

	rewritten, rp := s.canonicalHeaders(ctx, scan, sp)
	if rp.Code != 0 {
		return r, rp
	}

	// The end_of_headers rules see the header without the forged
	// fields and with the added ones, as filters and hooks do, which
	// read the spool.
	if (added || rewritten || stripped) && scan != nil {
		if scan = s.headerScan(); scan != nil {
			scan.recheck = rewritten

			if _, err := io.Copy(scanWriter{scan}, io.NewSectionReader(sp.f, 0, sp.n)); err != nil {
				return r, replyDataDefer
			}
		}
	}

	if rp := s.endOfMessage(ctx, scan, sp, n); rp.Code != 0 {
		return r, rp
	}

	// After the last content change, before cleanup and any signer.
	return r, orReply(s.keepARC(sp, chain), func() smtp.Reply { return s.stripBcc(sp) })
}

// handoffSpool opens the transaction at cleanup, verifies with the
// DKIM2 daemon and streams the spool. The daemon is asked after cleanup
// accepted the transaction, so only the transfer and the commit can
// still fail after it; a refusal then cancels at
// cleanup. n and h are the received length and digest, replaced when a
// change rewrote the spool.
func (s *session) handoffSpool(ctx context.Context, sp *spool, r *received, n int64, h hash.Hash) (int64, hash.Hash, smtp.Reply) {
	all := s.pending
	s.pending = nil

	rp := s.begin(ctx, all)
	s.ready = false

	if rp.Code != 0 {
		return n, h, rp
	}

	rp = s.verifyDKIM2(ctx, sp, r)

	// The kept copy and its room are no longer needed for the transfer
	// and the commit.
	r.done()

	if rp.Code != 0 {
		s.cancel()

		return n, h, rp
	}

	// A change replaced the spooled message: its length and digest are
	// the new ones.
	if sp.edited {
		var err error
		if n, h, err = sp.digest(); err != nil {
			s.logger().Error("spool unreadable", "error", err)

			return n, h, s.cancel()
		}
	}

	if !s.streamSpool(sp) {
		s.closeCleanup()

		return n, h, replyUnavailable
	}

	return n, h, smtp.Reply{}
}

// spoolDKIM2 reports DKIM2 fields in the spooled message as received;
// without a spool the content reaches cleanup unchanged, which reads
// it there. An unreadable header counts as carrying them: absence must
// be proven.
func spoolDKIM2(sp *spool) bool {
	if sp == nil {
		return false
	}

	fields, _, err := parseHeader(sp.f, sp.n)
	if err != nil {
		return true
	}

	for _, f := range fields {
		if strings.EqualFold(f.name, "DKIM2-Signature") || strings.EqualFold(f.name, "Message-Instance") {
			return true
		}
	}

	return false
}

// outcome answers from cleanup's reply to the end frame.
func (s *session) outcome(m ipc.Message) smtp.DataResult {
	switch m.Op {
	case cleanupwire.OpReleased:
		var r cleanupwire.Released
		if ipc.DecodeBody(m, &r) != nil || r.QueueID == "" {
			s.closeCleanup()

			return smtp.DataResult{Close: true}
		}

		s.replayed = r.Replayed

		return s.result(smtp.Reply{Code: 250, Enhanced: smtp.EnhancedCode{Class: 2}, Lines: []string{"Queued as " + r.QueueID}})
	case cleanupwire.OpAborted:
		return s.result(replyUnavailable)
	case cleanupwire.OpError:
		var e cleanupwire.Error

		_ = ipc.DecodeBody(m, &e)

		s.refusedID = e.QueueID
		s.stale = e.Reason == "cleanup.submission_stale"

		// Cleanup refuses content only after a durable abort.
		if rp, ok := contentRefusals[e.Reason]; ok && e.Code == cleanupwire.CodeContent {
			return s.result(rp)
		}

		s.closeCleanup()

		return smtp.DataResult{Close: true}
	default:
		s.closeCleanup()

		return smtp.DataResult{Close: true}
	}
}

// contentRefusals answer cleanup's refusals after the content; each one
// comes only after a durable abort, so a final reply is safe.
var contentRefusals = map[string]smtp.Reply{
	"cleanup.header_too_large": replyHeaderTooBig,
	"cleanup.too_many_hops":    replyTooManyHops,
	"cleanup.structure_limit":  replyStructure,
	"cleanup.policy_denied":    replyMessageDenied,
	"cleanup.policy_deferred":  replyDataDefer,
	"cleanup.staging_full":     replyStorageFull,
	"cleanup.hold_full":        replyStorageFull,
	"cleanup.rate_limited":     replyRateLimited,
	"cleanup.over_limit":       replyOverLimit,
	"cleanup.copy_conflict":    replyCopyConflict,
	"cleanup.copy_expired":     replyGrantDenied,
	// The service answers both from the submission's record.
	"cleanup.submission_conflict": replyCopyConflict,
	"cleanup.submission_stale":    replyGrantDenied,
	"cleanup.staging_failed":      replyUnavailable,
}

// cancel ends a message before its end frame and waits for cleanup's
// abort; without one the connection is dropped, which also prevents
// publication.
func (s *session) cancel() smtp.Reply {
	if s.pending != nil {
		// Spool mode before Begin: cleanup holds nothing to give up.
		s.pending = nil

		return replyUnavailable
	}

	m, err := s.call(cleanupwire.OpCancel, nil, time.Now().Add(s.p.HandoffTimeout+clarifyWindow))
	if err != nil || m.Op != cleanupwire.OpAborted {
		s.closeCleanup()
	}

	return replyUnavailable
}

// result answers the content, once or per LMTP recipient, under the
// instance's soft bounce.
func (s *session) result(rp smtp.Reply) smtp.DataResult {
	// LMTP answers once per accepted RCPT (RFC 2033 §4.2), also for
	// RCPTs merged into one recipient.
	n := 1
	if s.lmtp {
		n = s.origins
	}

	rp = s.finish(phaseMessage, rp)
	s.refusedID = ""

	out := make([]smtp.Reply, n)
	for i := range out {
		out[i] = rp
	}

	return smtp.DataResult{Replies: out}
}

// sourceService is the service whose quota the transaction uses.
func (s *session) sourceService() string {
	if s.service != "" || s.account() == "" || s.gens == nil {
		return s.service
	}

	g := s.gens.acquire()
	defer s.gens.release(g)

	return g.smtpServices[s.account()]
}

// endTrace ends the span of a transaction without a final content reply.
func (s *session) endTrace() {
	s.trace.End(false)
	s.trace = nil
}

func (s *session) Reset(context.Context) {
	// The final reply to the content ends the span itself (replied).
	if s.dataStart.IsZero() {
		s.endTrace()
	}

	s.qid = ""
	s.from, s.sender, s.eightBit, s.rcpts, s.origins, s.sources, s.perDomain = "", "", false, nil, 0, nil, nil
	s.requireTLS, s.smtputf8 = false, false
	s.ret, s.envID = "", ""
	s.inMail, s.size = false, 0
	s.pending = nil
	s.milters.reset(context.Background())
	s.hooks.reset()

	if s.ready {
		// DATA was opened but never ran: give the message up.
		s.ready = false
		_ = s.cancel()
	}
}

func (s *session) closeCleanup() {
	if s.c != nil {
		_ = s.c.Close()
		s.c = nil
	}

	s.ready = false
}

func dialCleanup(ctx context.Context, p *Policy) (*ipc.Conn, error) {
	c, err := ipc.Dial(ctx, p.CleanupSocket, p.DialTimeout, p.CleanupUID)
	if err != nil {
		return nil, err
	}

	if _, err := ipc.ClientHandshake(c, time.Now(), p.DialTimeout, ipc.Hello{Role: cleanupwire.RoleReceive, Instance: p.Instance}); err != nil {
		_ = c.Close()

		return nil, err
	}

	return c, nil
}

// pinTransaction moves a new transaction to the active generation:
// rules, maps and limits take effect at the next MAIL, while TLS, AUTH
// and the listener stay as the session started.
func (s *session) pinTransaction() {
	g := s.fixed

	if g == nil {
		if s.gens == nil {
			return
		}

		g = s.gens.acquire()
		s.gens.release(s.txGen)
		s.txGen = g
	}

	s.p = g.p
	s.journal.serve(g)
	// The forwarding facts publication records come from the same
	// generation as the routes RCPT uses (M6.1).
	s.redirectMarker, s.redirectRoute, s.srsModes, s.srsBindings = g.redirectMarker, string(g.cfg.RoutingDefaults.RelayHost), g.srsModes, g.srsBindings
	s.keepOrigin = g.keepOrigin

	if g.p.Rules != nil {
		s.dnsMemo.use(g.p.Rules.dnsProfile)
	}
}

// releaseTransaction unpins the last transaction's generation.
func (s *session) releaseTransaction() {
	// A transaction that ended before its content; after the final reply
	// the span has ended already.
	s.endTrace()

	if s.gens != nil {
		s.gens.release(s.txGen)
		s.txGen = nil
	}
}

// stageFacts are the session and transaction as the stage lists see them.
func (s *session) stageFacts() stageFacts {
	f := stageFacts{
		sessionFacts: s.facts(), helo: s.helo, inMail: s.inMail, sender: s.from, effSender: s.sender, rcpts: s.origins,
		proto: s.protocol, instance: s.sid + "." + strconv.Itoa(s.txn), heloVerb: s.verb, size: s.size,
		qid: s.qid, mailParams: s.mailParams, rcptParams: s.rcptParams, sid: s.sid, hostname: s.p.Hostname, rcptOptions: s.rcptOptions, limits: s.luaLimits(),
	}

	if s.auth != nil && s.auth.account != "" {
		f.mech = s.auth.mech
	}

	if s.tls != nil {
		f.tlsVersion, f.tlsCipher = s.tls.Version, s.tls.Cipher
	}

	// Automatic copies stay hidden from external entries (Bcc
	// isolation): only the accepted recipients are listed.
	f.final = s.rcpts

	for _, r := range s.rcpts {
		f.recipients = append(f.recipients, r.Effective)
	}

	return f
}

// endOfMessage runs the decisions after the end of DATA and before the
// end frame: the end_of_headers rules, then the end_of_message list. A
// refusal means nothing is published.
func (s *session) endOfMessage(ctx context.Context, scan *headerScan, sp *spool, n int64) smtp.Reply {
	if s.p.Rules == nil {
		return smtp.Reply{}
	}

	if scan != nil {
		if rp := s.headerCheck(ctx, scan); rp.Code != 0 {
			return rp
		}
	}

	ctx, cancel := context.WithDeadline(ctx, s.end)
	defer cancel()

	var req extRequest
	if sp != nil {
		req.content, req.size = sp.f, sp.n
	}

	f := s.stageFacts()
	f.size = n // the received length replaces the declaration
	f.kind = scan.kind()

	if rp := s.p.Rules.endOfMessage.decide(ctx, s.p.Rules, f, req).replyFor(replyMessageDenied, replyDataDefer); rp.Code != 0 {
		return rp
	}

	// Envelope changes take effect before content changes and before
	// cleanup sees the transaction (M3.4 WP-9b).
	if rp := s.applyEnvelope(ctx, envelopeView(f)); rp.Code != 0 {
		return rp
	}

	return s.applyMilterEdits(ctx, sp)
}

// applyMilterEdits writes the granted changes of enforced Milter entries
// into the spool after the stage permitted, and checks changed header
// fields again with the end_of_headers rules (ARCHITECTURE "Change
// rights per milter"). A change that breaks the message defers.
func (s *session) applyMilterEdits(ctx context.Context, sp *spool) smtp.Reply {
	edits := s.milters.edits
	s.milters.edits = nil

	if len(edits) == 0 || sp == nil {
		return smtp.Reply{}
	}

	if err := sp.applyEdits(edits); err != nil {
		s.p.Rules.log.Warn("milter change refused", "error", err)

		return replyDataDefer
	}

	if !editedHeaders(edits) {
		return smtp.Reply{}
	}

	scan := s.headerScan()
	if scan == nil {
		return smtp.Reply{}
	}

	scan.recheck = true

	if _, err := io.Copy(scanWriter{scan}, io.NewSectionReader(sp.f, 0, sp.n)); err != nil {
		return replyDataDefer
	}

	return s.headerCheck(ctx, scan)
}

// headerCheck runs the end_of_headers rules and keeps the refusal's key
// for the footer.
func (s *session) headerCheck(ctx context.Context, scan *headerScan) smtp.Reply {
	rp, key := s.p.Rules.headers(ctx, s.facts(), scan)
	s.refusalKey = key

	return rp
}

// scanWriter feeds a header scan.
type scanWriter struct{ h *headerScan }

func (w scanWriter) Write(p []byte) (int, error) {
	w.h.write(p)

	return len(p), nil
}

// beforeData runs the before-DATA list; a zero reply continues.
func (s *session) beforeData(ctx context.Context) smtp.Reply {
	if s.p.Rules == nil {
		return smtp.Reply{}
	}

	// The stage never outlives the session.
	ctx, cancel := context.WithDeadline(ctx, s.end)
	defer cancel()

	return s.p.Rules.beforeData.decide(ctx, s.p.Rules, s.stageFacts(), extRequest{}).replyFor(replyDataDenied, replyDataDefer)
}

// mailOptions are the MAIL parameter names, upper case, for a Lua
// binding's mail_options.
func mailOptions(params []smtp.Param) []string {
	out := make([]string, len(params))
	for i, p := range params {
		out[i] = strings.ToUpper(p.Keyword)
	}

	return out
}
