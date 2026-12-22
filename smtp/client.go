package smtp

import (
	"bufio"
	"cmp"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"
)

// ClientConfig configures client transactions. Zero timeouts select the
// defaults of the configuration reference (smtp.timeouts); LocalName is
// required.
type ClientConfig struct {
	// LocalName is sent with EHLO, HELO or LHLO.
	LocalName string
	// LMTP selects RFC 2033: LHLO and one reply per accepted recipient
	// after the content.
	LMTP bool
	// Chunking sends the content with BDAT to a peer that offers CHUNKING
	// (RFC 3030), and with DATA to any other.
	Chunking bool
	// ToASCII converts a domain to its A-label (IDNA) when a message with
	// SMTPUTF8 goes to a peer without it; nil leaves a non-ASCII domain
	// unsendable there. The library uses the standard library only.
	ToASCII func(domain string) (string, error)

	GreetingTimeout  time.Duration // default 5m
	HelloTimeout     time.Duration // default 5m
	MailTimeout      time.Duration // default 5m
	RcptTimeout      time.Duration // default 5m
	DataStartTimeout time.Duration // default 2m
	DataBlockTimeout time.Duration // per content write, default 3m
	DataFinalTimeout time.Duration // default 10m
	QuitTimeout      time.Duration // default 10s
	ResetTimeout     time.Duration // RSET before another transaction, default 30s
	TLSTimeout       time.Duration // the TLS handshake, default HelloTimeout
	AuthTimeout      time.Duration // each reply of the login, default HelloTimeout

	// MaxReplyLine bounds a reply line; see ReplyOptions.
	MaxReplyLine int
	// Now returns the time used for deadlines. Default time.Now.
	Now func() time.Time
	// TLS asks for STARTTLS; nil sends in cleartext.
	TLS *ClientTLS
	// Auth logs in to the peer before MAIL; nil never sends AUTH, even
	// when the peer offers it.
	Auth *ClientAuth
	// XClient gives the peer the client view of the message's origin with
	// XCLIENT, before the login. It stays for the whole session.
	XClient Origin
}

// Envelope is what a client transaction sends.
type Envelope struct {
	From Path
	To   []Path
	// Size is the content size in octets for the SIZE parameter, 0 if
	// unknown.
	Size int64
	// EightBit marks content that needs BODY=8BITMIME. There is no
	// downgrade: a peer without 8BITMIME fails the transaction (RFC 6152).
	EightBit bool
	// SMTPUTF8 records the MAIL parameter SMTPUTF8 as received (RFC 6531
	// §3.4); UTF8Header marks a header section with non-ASCII octets
	// (RFC 6532). To a peer that offers SMTPUTF8 the parameter goes
	// along. To one that does not, the message goes without it only when
	// its header is ASCII and its paths are ASCII or have an ASCII local
	// part, whose domain is then written as an A-label; otherwise the
	// sender or the recipient fails (553 5.6.7, 554 5.6.9; RFC 6531 §3.2).
	SMTPUTF8, UTF8Header bool
	// RequireTLS sends MAIL with REQUIRETLS (RFC 8689 §4.2): only inside
	// TLS and only to a peer that advertises REQUIRETLS after TLS; the
	// caller makes sure the TLS policy authenticates the peer.
	RequireTLS bool
	// Ret and EnvID are the MAIL parameters RET and ENVID, and DSN holds
	// NOTIFY and ORCPT per Envelope.To (empty: none); all are sent only
	// to a peer that offers the DSN extension (RFC 3461 §4).
	Ret, EnvID string
	DSN        []RecipientDSN
	// XForward gives the peer the message's origin for its logs, before
	// MAIL.
	XForward Origin
}

// RecipientDSN holds the DSN parameters of one recipient.
type RecipientDSN struct {
	Notify, ORCPT string
}

// Phase names the step of a transaction that decided a recipient.
type Phase int

// Phases in transaction order.
const (
	PhaseGreeting Phase = iota
	PhaseHello
	// PhaseAuth is the service login to a fixed relay host (RFC 4954),
	// after the hello inside TLS and before MAIL (M4.4 WP-3b).
	PhaseAuth
	PhaseMail
	PhaseRcpt
	PhaseData
	PhaseContent
	PhaseFinal
)

var phaseNames = [...]string{"greeting", "hello", "auth", "mail", "rcpt", "data", "content", "final"}

func (p Phase) String() string {
	if int(p) < len(phaseNames) {
		return phaseNames[p]
	}

	return "phase(" + strconv.Itoa(int(p)) + ")"
}

// Outcome classifies a recipient's result.
type Outcome int

// Outcomes.
const (
	// OutcomeTemporary: not handed off; retry later.
	OutcomeTemporary Outcome = iota
	// OutcomeAccepted: the peer accepted responsibility.
	OutcomeAccepted
	// OutcomePermanent: the peer or a local check refused permanently.
	OutcomePermanent
	// OutcomeUncertain: the terminator was sent but no reply decided the
	// recipient; the peer may have accepted the message.
	OutcomeUncertain
)

var outcomeNames = [...]string{"temporary", "accepted", "permanent", "uncertain"}

func (o Outcome) String() string {
	if int(o) < len(outcomeNames) {
		return outcomeNames[o]
	}

	return "outcome(" + strconv.Itoa(int(o)) + ")"
}

// RecipientResult is the result for one envelope recipient.
type RecipientResult struct {
	Outcome Outcome
	Phase   Phase
	// Reply is the deciding reply; zero when none was received.
	Reply Reply
	// Local marks a result decided by a local check, not by the peer.
	Local bool
	// Limited marks a recipient left out because the peer's LIMITS
	// RCPTMAX or RCPTDOMAINMAX did not admit it in this transaction
	// (RFC 9422); it was not sent and is due again at once.
	Limited bool
	// Hooked marks a recipient a caller's hook deferred (Hooks); it is
	// Local and temporary, and nothing of it was sent after the hook.
	Hooked bool
}

// Result is the result of one client transaction.
type Result struct {
	// Recipients has one entry per Envelope.To, in order.
	Recipients []RecipientResult
	// RcptWritten has one entry per Envelope.To: its RCPT command was
	// encoded and flushed to the connection, whatever the peer answered
	// and whatever later decided the recipient (telemetry's count of
	// transmitted RCPTs, docs/telemetry.md "Tuning outbound rates").
	RcptWritten []bool
	// Terminated reports that the content terminator was handed to the
	// connection: from then on the peer may have accepted the message.
	Terminated bool
	// Err is the connection-level failure, if any. It contains no input.
	Err error
	// TLS is the state of the STARTTLS session, nil without one.
	TLS *tls.ConnectionState
	// DSN reports a peer that offered the DSN extension, so the DSN
	// parameters went with the transaction (RFC 3461 §5).
	DSN bool
	// OriginUnsent reports an optional Origin the peer did not take.
	OriginUnsent bool
}

// Hooks are callbacks into a running transaction.
type Hooks struct {
	// BeforeFinalDot runs after the complete content was written and
	// flushed, immediately before the terminator, with the indexes of the
	// accepted recipients. It records the handoff risk. An error aborts the
	// transaction without the terminator: the message was not handed off.
	BeforeFinalDot func(accepted []int) error

	// The following hooks are optional. An error from a hook defers the
	// recipients it concerns locally (451 4.7.0, Local and Hooked); the
	// transaction then goes on without them, or ends with QUIT when none
	// is left. A hook never turns a peer's refusal into an acceptance.

	// Greeting runs after a 220 greeting, before EHLO or LHLO.
	Greeting func(rp Reply) error
	// Hello runs once after the last successful EHLO, LHLO or HELO (the
	// one inside TLS after STARTTLS), with the offered extension keywords
	// in capitals (none after HELO) and whether TLS is active.
	Hello func(keywords []string, tls bool) error
	// BeforeAuth runs before the service login with the mechanism, once
	// TLS and the peer's offer are checked.
	BeforeAuth func(mechanism string) error
	// BeforeMail runs once the envelope is final, before MAIL is
	// written, with the reverse-path and the parameter keywords as they
	// will be sent (after any SMTPUTF8 downgrade and without parameters
	// the peer does not offer).
	BeforeMail func(from Path, params []string) error
	// BeforeRcpt runs for each recipient still to send, before its RCPT
	// is written or pipelined, with the path and parameter keywords as
	// they will be sent.
	BeforeRcpt func(i int, to Path, params []string) error
	// BeforeData runs before DATA with the accepted recipients.
	BeforeData func(accepted []int) error
	// Reply observes every parsed reply with its command (GREETING for
	// the greeting), the recipient index or -1, and whether it is a
	// final reply to the content.
	Reply func(command string, i int, final bool, rp Reply)
	// Timed observes the same replies with the time since the command was
	// flushed or, in a pipeline, the previous reply arrived; the greeting
	// counts from the start of the transaction.
	Timed func(command string, rp Reply, took time.Duration)
	// Handshake observes the TLS handshake after STARTTLS.
	Handshake func(took time.Duration, err error)
}

// Client errors.
var (
	ErrAborted      = errors.New("smtp: transaction aborted before the terminator")
	ErrLocalRefusal = errors.New("smtp: refused by a local check")
	// ErrRequireTLS: the message carries REQUIRETLS, and the session has
	// no TLS or the peer did not advertise REQUIRETLS after TLS. Another
	// mail exchanger may still support it (RFC 8689 §4.2.1).
	ErrRequireTLS = errors.New("smtp: REQUIRETLS not supported by the peer")
)

const (
	defaultGreetingTimeout  = 5 * time.Minute
	defaultHelloTimeout     = 5 * time.Minute
	defaultMailTimeout      = 5 * time.Minute
	defaultRcptTimeout      = 5 * time.Minute
	defaultDataStartTimeout = 2 * time.Minute
	defaultDataBlockTimeout = 3 * time.Minute
	defaultDataFinalTimeout = 10 * time.Minute
	defaultQuitTimeout      = 10 * time.Second
	defaultResetTimeout     = 30 * time.Second
)

func (c ClientConfig) withDefaults() ClientConfig {
	if c.LocalName == "" || !validHelloName(c.LocalName) {
		panic(fmt.Sprintf("smtp: invalid client configuration %+v", c))
	}

	for _, d := range []struct {
		v   *time.Duration
		def time.Duration
	}{
		{&c.GreetingTimeout, defaultGreetingTimeout}, {&c.HelloTimeout, defaultHelloTimeout},
		{&c.MailTimeout, defaultMailTimeout}, {&c.RcptTimeout, defaultRcptTimeout},
		{&c.DataStartTimeout, defaultDataStartTimeout}, {&c.DataBlockTimeout, defaultDataBlockTimeout},
		{&c.DataFinalTimeout, defaultDataFinalTimeout}, {&c.QuitTimeout, defaultQuitTimeout},
		{&c.ResetTimeout, defaultResetTimeout}, {&c.TLSTimeout, cmp.Or(max(c.HelloTimeout, 0), defaultHelloTimeout)},
		{&c.AuthTimeout, cmp.Or(max(c.HelloTimeout, 0), defaultHelloTimeout)},
	} {
		if *d.v <= 0 {
			*d.v = d.def
		}
	}

	if c.Now == nil {
		c.Now = time.Now
	}

	return c
}

// Local refusals of the client. docs/status.md lists them.
var (
	replyLocalTooLarge = Reply{Code: 552, Enhanced: EnhancedCode{5, 3, 4}, Lines: []string{"Message size exceeds the peer's fixed maximum"}}
	replyLocal8Bit     = Reply{Code: 554, Enhanced: EnhancedCode{5, 6, 3}, Lines: []string{"8-bit content and the peer lacks 8BITMIME"}}
	replyLocalUTF8Addr = Reply{Code: 553, Enhanced: EnhancedCode{5, 6, 7}, Lines: []string{"Non-ASCII address and the peer lacks SMTPUTF8"}}
	replyLocalUTF8Hdr  = Reply{Code: 554, Enhanced: EnhancedCode{5, 6, 9}, Lines: []string{"UTF-8 header and the peer lacks SMTPUTF8"}}
	replyLocalAddress  = Reply{Code: 553, Enhanced: EnhancedCode{5, 1, 3}, Lines: []string{"Address cannot be sent"}}
	replyLocalLimited  = Reply{Code: 452, Enhanced: EnhancedCode{4, 5, 3}, Lines: []string{"Over the peer's recipient limit for one transaction"}}
	replyLocalContent  = Reply{Code: 554, Enhanced: EnhancedCode{5, 6, 0}, Lines: []string{"Content cannot be sent"}}
	// ReplyLocalDeferred is the local reply of a recipient a hook deferred.
	ReplyLocalDeferred = Reply{Code: 451, Enhanced: EnhancedCode{4, 7, 0}, Lines: []string{"Deferred by local policy"}}
	// RFC 8689 §5: 5.7.30, REQUIRETLS support required.
	replyLocalRequireTLS = Reply{Code: 550, Enhanced: EnhancedCode{5, 7, 30}, Lines: []string{"REQUIRETLS support required"}}
)

type peerExtensions struct {
	// rcptMax and rcptDomainMax are the peer's LIMITS RCPTMAX and
	// RCPTDOMAINMAX (RFC 9422 §4.2, §4.3), 0 when not given or invalid.
	rcptMax, rcptDomainMax int
	// mailMax is MAILMAX (§4.1): the MAIL commands one session takes.
	mailMax    int
	pipelining bool
	smtputf8   bool
	eightBit   bool
	chunking   bool
	enhanced   bool
	size       bool
	maxSize    int64
	startTLS   bool
	requireTLS bool
	dsn        bool
	// xclient and xforward are the attributes the peer takes.
	xclient, xforward []string
	// keywords are the offered extension keywords in capitals.
	keywords []string
	// mechanisms are the SASL mechanisms of AUTH, in capitals.
	mechanisms []string
}

type client struct {
	cfg  ClientConfig
	ctx  context.Context
	conn Conn
	// wto is the write timeout armed for every write to conn.
	wto time.Duration
	// committed is set once the terminator is about to be written; from
	// then on cancellation no longer interrupts.
	committed bool
	hooks     Hooks
	// verb, idx and fin describe the reply read next, for Hooks.Reply.
	verb string
	idx  int
	fin  bool
	// since is the start of the reply read next, for Hooks.Timed.
	since time.Time
	r     *Reader
	w     *bufio.Writer
	ext   peerExtensions
	res   Result
	// synced is false once the reply stream cannot be trusted; no QUIT
	// is sent then.
	synced bool
	// ready: the greeting, the hello, TLS and the login succeeded, so MAIL
	// may follow. closing: the peer announced the end with 421. mails counts
	// the MAIL commands of the connection.
	ready, closing bool
	// named is the hello name XCLIENT gave the peer.
	named string
	// viewUnsent: the peer did not take an optional XCLIENT in full.
	viewUnsent bool
	mails      int
}

// Send runs one transaction on conn: greeting, EHLO (HELO when EHLO is
// refused with 500 or 502) or LHLO, MAIL, RCPT (pipelined when offered),
// DATA, content and QUIT. Cancelling ctx interrupts the transaction before
// the terminator; after it, the client waits for the final replies within
// DataFinalTimeout, since the outcome is decided there. Send does not close
// conn.
func (c ClientConfig) Send(ctx context.Context, conn Conn, env Envelope, content io.Reader, hooks Hooks) Result {
	return c.NewSession(conn).send(ctx, env, content, hooks, true)
}

// deadlineWriter arms the current write timeout for every write to the
// connection, so a slow peer is bounded per block.
type deadlineWriter struct{ c *client }

func (d deadlineWriter) Write(p []byte) (int, error) {
	if err := d.c.conn.SetWriteDeadline(d.c.cfg.Now().Add(d.c.wto)); err != nil {
		return 0, err
	}

	if err := d.c.interrupted(); err != nil {
		return 0, err
	}

	return d.c.conn.Write(p)
}

// interrupted reports a cancellation before the terminator. It runs after a
// deadline was armed, so a cancellation that races with arming is seen.
func (c *client) interrupted() error {
	if !c.committed && c.ctx.Err() != nil {
		return fmt.Errorf("%w: %w", ErrAborted, c.ctx.Err())
	}

	return nil
}

// envelope runs MAIL and RCPT, in a new session after its start. It returns the accepted
// recipient indexes and whether the transaction can continue.
func (c *client) envelope(env Envelope) ([]int, bool) {
	if c.ready && !c.helloHook() || !c.ready && !c.start() {
		return nil, false
	}

	if !c.localChecks(env) {
		return nil, false
	}

	env, ok := c.downgrade(env)
	if !ok {
		return nil, false
	}

	c.res.DSN = c.ext.dsn

	skip := c.limit(env)
	if !slices.Contains(skip, false) {
		// Nothing left to send: every recipient is decided.
		return nil, false
	}

	if c.hooks.BeforeMail != nil && c.hooks.BeforeMail(env.From, keywords(c.mailParams(env))) != nil {
		return nil, c.hookDefer(PhaseMail, c.open())
	}

	if !c.rcptHooks(env, skip) || !c.xforward(env) {
		return nil, false
	}

	return c.mailRcpt(env, skip)
}

// start opens the session: greeting, hello, TLS and login.
func (c *client) start() bool {
	c.expect("GREETING", -1, false)

	rp, err := c.read(c.cfg.GreetingTimeout, false)
	if err != nil {
		return c.failAll(PhaseGreeting, err)
	}

	if rp.Code != 220 {
		return c.decideAll(PhaseGreeting, rp)
	}

	if c.hooks.Greeting != nil && c.hooks.Greeting(rp) != nil {
		return c.hookDefer(PhaseGreeting, c.open())
	}

	c.ready = c.hello() && c.startTLS() && c.xclient() && c.helloHook() && c.auth()

	return c.ready
}

// rcptHooks runs Hooks.BeforeRcpt for the recipients still to send and
// marks the deferred ones skipped; false when none is left.
func (c *client) rcptHooks(env Envelope, skip []bool) bool {
	if c.hooks.BeforeRcpt == nil {
		return true
	}

	for i := range env.To {
		if !skip[i] && c.hooks.BeforeRcpt(i, env.To[i], keywords(c.rcptParams(env, i))) != nil {
			skip[i] = true
			c.hookDefer(PhaseRcpt, []int{i})
		}
	}

	return slices.Contains(skip, false)
}

// keywords lists the parameter names.
func keywords(params []Param) []string {
	out := make([]string, len(params))
	for i, p := range params {
		out[i] = p.Keyword
	}

	return out
}

// open lists the recipients no local check decided yet.
func (c *client) open() []int {
	var out []int

	for i, r := range c.res.Recipients {
		if !r.Local {
			out = append(out, i)
		}
	}

	return out
}

// hookDefer defers recipients a caller's hook stopped; always false.
func (c *client) hookDefer(phase Phase, idx []int) bool {
	for _, i := range idx {
		c.res.Recipients[i] = RecipientResult{Outcome: OutcomeTemporary, Phase: phase, Reply: ReplyLocalDeferred, Local: true, Hooked: true}
	}

	return false
}

// expect names the reply read next for Hooks.Reply.
func (c *client) expect(verb string, i int, final bool) {
	c.verb, c.idx, c.fin = verb, i, final
}

// helloName is the own name or, after XCLIENT, the one it named: Postfix
// takes the client's name from the new hello, not from the HELO attribute.
func (c *client) helloName() string { return cmp.Or(c.named, c.cfg.LocalName) }

func (c *client) hello() bool {
	verb := "EHLO"
	if c.cfg.LMTP {
		verb = "LHLO"
	}

	rp, err := c.command(verb, c.helloName(), c.cfg.HelloTimeout, false)
	if err != nil {
		return c.failAll(PhaseHello, err)
	}

	if rp.Code/100 == 2 {
		c.ext = parseExtensions(rp)

		return true
	}

	if c.cfg.LMTP || (rp.Code != 500 && rp.Code != 502) {
		return c.decideAll(PhaseHello, rp)
	}

	// RFC 5321 §3.2: a server that refuses EHLO as unknown gets HELO.
	rp, err = c.command("HELO", c.helloName(), c.cfg.HelloTimeout, false)
	if err != nil {
		return c.failAll(PhaseHello, err)
	}

	return rp.Code/100 == 2 || c.decideAll(PhaseHello, rp)
}

// helloHook runs Hooks.Hello once, after the last hello: inside TLS the
// one before STARTTLS no longer counts (RFC 3207 §4.2).
func (c *client) helloHook() bool {
	if c.hooks.Hello != nil && c.hooks.Hello(slices.Clone(c.ext.keywords), c.res.TLS != nil) != nil {
		return c.hookDefer(PhaseHello, c.open())
	}

	return true
}

// limit marks the recipients the peer's LIMITS do not admit in this
// transaction and records them as Limited (RFC 9422 §4.2, §4.3): at most
// RCPTMAX RCPT commands, counted whether accepted or not (§3.3), and at
// most RCPTDOMAINMAX different domains. MAILMAX ends a Session.
func (c *client) limit(env Envelope) []bool {
	skip := make([]bool, len(env.To))
	domains := map[string]bool{}
	n := 0

	for i, to := range env.To {
		d := strings.ToLower(to.Domain)

		switch {
		case c.res.Recipients[i].Local:
			// Decided before, such as by downgrade: not sent, not counted.
			skip[i] = true

			continue
		case c.ext.rcptMax > 0 && n >= c.ext.rcptMax,
			c.ext.rcptDomainMax > 0 && !domains[d] && len(domains) >= c.ext.rcptDomainMax:
			skip[i] = true
			c.res.Recipients[i] = RecipientResult{Outcome: OutcomeTemporary, Phase: PhaseRcpt, Reply: replyLocalLimited, Local: true, Limited: true}

			continue
		}

		domains[d] = true
		n++
	}

	return skip
}

// parseLimits reads the LIMITS parameters (RFC 9422 §3). A limit whose
// value is not 1 to 999999 without a leading zero is ignored (§3.7, §4).
func parseLimits(e *peerExtensions, params []string) {
	for _, p := range params {
		name, v, ok := strings.Cut(p, "=")
		if !ok || len(v) == 0 || len(v) > 6 || v[0] < '1' || v[0] > '9' {
			continue
		}

		n, err := strconv.Atoi(v)
		if err != nil {
			continue
		}

		switch strings.ToUpper(name) {
		case "MAILMAX":
			e.mailMax = n
		case "RCPTMAX":
			e.rcptMax = n
		case "RCPTDOMAINMAX":
			e.rcptDomainMax = n
		}
	}
}

// maxKeywords bounds the keywords a peer's hello may list for hooks.
const maxKeywords = 64

// addKeyword records a keyword once, in capitals; a token that is no
// ehlo-keyword (RFC 5321 §4.1.1.1) is not listed.
func (e *peerExtensions) addKeyword(kw string) {
	if !ehloKeyword(kw) || len(e.keywords) >= maxKeywords {
		return
	}

	if kw = strings.ToUpper(kw); !slices.Contains(e.keywords, kw) {
		e.keywords = append(e.keywords, kw)
	}
}

// ehloKeyword: a letter or digit, then letters, digits and hyphens, at
// most 64 octets.
func ehloKeyword(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}

	for i := range len(s) {
		c := s[i]
		alnum := c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9'

		if !alnum && (i == 0 || c != '-') {
			return false
		}
	}

	return true
}

// parseExtensions reads the EHLO keywords (RFC 5321 §4.1.1.1).
func parseExtensions(rp Reply) peerExtensions {
	var e peerExtensions

	for _, line := range rp.Lines[1:] {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}

		if startTLSKeyword(f) {
			e.startTLS = true
		}

		e.addKeyword(f[0])

		kw := strings.ToUpper(f[0])
		if flag := e.flag(kw); flag != nil {
			*flag = true

			continue
		}

		switch kw {
		case "XCLIENT":
			e.xclient = attrNames(f[1:])
		case "XFORWARD":
			e.xforward = attrNames(f[1:])
		case "LIMITS":
			parseLimits(&e, f[1:])
		case "AUTH":
			e.addMechanisms(f[1:])
		case "SIZE":
			e.parseSize(f[1:])
		}
	}

	return e
}

// flag is the field of an extension without parameters, nil for any other.
func (e *peerExtensions) flag(kw string) *bool {
	return map[string]*bool{
		"PIPELINING": &e.pipelining, "8BITMIME": &e.eightBit, "CHUNKING": &e.chunking, "REQUIRETLS": &e.requireTLS,
		"DSN": &e.dsn, "SMTPUTF8": &e.smtputf8, "ENHANCEDSTATUSCODES": &e.enhanced,
	}[kw]
}

// parseSize reads the SIZE keyword's optional limit (RFC 1870).
func (e *peerExtensions) parseSize(args []string) {
	e.size = true

	if len(args) > 0 {
		if n, err := ParseSize(args[0]); err == nil && n <= 1<<62 {
			e.maxSize = int64(n)
		}
	}
}

// downgrade prepares a message with SMTPUTF8 for a peer without it (RFC
// 6531 §3.2): a path with an ASCII local part goes with its domain as an
// A-label, the same domain; a non-ASCII local part fails its recipient,
// or every recipient for the sender. localChecks already refused a UTF-8
// header.
//
// A message without the parameter whose header has non-ASCII octets
// (8-bit header fields accepted before SMTPUTF8, or added by a hook)
// takes the parameter to a peer that offers it, as RFC 6532 §3.7 asks
// for UTF-8 header fields; to one that does not it goes as before, as
// legacy 8-bit content.
func (c *client) downgrade(env Envelope) (Envelope, bool) {
	if env.UTF8Header && c.ext.smtputf8 {
		env.SMTPUTF8 = true
	}

	if !env.SMTPUTF8 || c.ext.smtputf8 {
		return env, true
	}

	from, ok := c.asciiPath(env.From)
	if !ok {
		return env, c.localAll(PhaseMail, replyLocalUTF8Addr)
	}

	to := make([]Path, len(env.To))

	for i, p := range env.To {
		if to[i], ok = c.asciiPath(p); !ok {
			c.res.Recipients[i] = RecipientResult{Outcome: OutcomePermanent, Phase: PhaseRcpt, Reply: replyLocalUTF8Addr, Local: true}
		}
	}

	env.From, env.To, env.SMTPUTF8 = from, to, false

	return env, true
}

// asciiPath is p with an ASCII local part and its domain as an A-label;
// false for a non-ASCII local part or a domain IDNA refuses.
func (c *client) asciiPath(p Path) (Path, bool) {
	if !p.NonASCII() {
		return p, true
	}

	if hasNonASCII(p.Local) || c.cfg.ToASCII == nil {
		return p, false
	}

	d, err := c.cfg.ToASCII(p.Domain)
	if err != nil || hasNonASCII(d) {
		return p, false
	}

	p.Domain = d

	return p, true
}

// localChecks refuses what the peer cannot accept before MAIL.
func (c *client) localChecks(env Envelope) bool {
	switch {
	case env.RequireTLS && (c.res.TLS == nil || !c.ext.requireTLS):
		c.setErr(fmt.Errorf("%w: %w", ErrLocalRefusal, ErrRequireTLS))

		return c.localAll(PhaseMail, replyLocalRequireTLS)
	case env.EightBit && !c.ext.eightBit:
		return c.localAll(PhaseMail, replyLocal8Bit)
	case env.SMTPUTF8 && !c.ext.smtputf8 && env.UTF8Header:
		return c.localAll(PhaseMail, replyLocalUTF8Hdr)
	case c.ext.size && c.ext.maxSize > 0 && env.Size > c.ext.maxSize:
		// RFC 1870 §6: do not send a message the server cannot accept.
		return c.localAll(PhaseMail, replyLocalTooLarge)
	}

	return true
}

func (c *client) mailParams(env Envelope) []Param {
	var params []Param
	if c.ext.size && env.Size > 0 {
		params = append(params, Param{Keyword: "SIZE", Value: strconv.FormatInt(env.Size, 10), HasValue: true})
	}

	if env.EightBit {
		params = append(params, Param{Keyword: "BODY", Value: "8BITMIME", HasValue: true})
	}

	if env.SMTPUTF8 {
		params = append(params, Param{Keyword: "SMTPUTF8"})
	}

	if env.RequireTLS {
		params = append(params, Param{Keyword: "REQUIRETLS"})
	}

	if c.ext.dsn && env.Ret != "" {
		params = append(params, Param{Keyword: "RET", Value: env.Ret, HasValue: true})
	}

	if c.ext.dsn && env.EnvID != "" {
		params = append(params, Param{Keyword: "ENVID", Value: env.EnvID, HasValue: true})
	}

	return params
}

// rcptParams are the DSN parameters of recipient i for a peer that
// offers the extension.
func (c *client) rcptParams(env Envelope, i int) []Param {
	if !c.ext.dsn || i >= len(env.DSN) {
		return nil
	}

	var params []Param

	if d := env.DSN[i]; d.Notify != "" {
		params = append(params, Param{Keyword: "NOTIFY", Value: d.Notify, HasValue: true})
	}

	if d := env.DSN[i]; d.ORCPT != "" {
		// A stored value of any accepted form goes in the ASCII form a hop
		// without SMTPUTF8 can take (RFC 6533 §3).
		v := d.ORCPT
		if n, ok := NormalizeORCPT(v); ok {
			v = n
		}

		if v == "" {
			return params
		}

		params = append(params, Param{Keyword: "ORCPT", Value: v, HasValue: true})
	}

	return params
}

// mailRcpt sends MAIL and the RCPT commands of the recipients not
// skipped.
func (c *client) mailRcpt(env Envelope, skip []bool) ([]int, bool) {
	c.mails++

	ext := Extensions{Size: c.ext.size, DSN: c.ext.dsn, SMTPUTF8: env.SMTPUTF8}
	if err := EncodeMail(c.w, env.From, c.mailParams(env), ext); err != nil {
		return nil, c.encodeFailure(PhaseMail, err)
	}

	if !c.ext.pipelining {
		return c.mailRcptSerial(env, ext, skip)
	}

	// One group: MAIL and every RCPT (RFC 2920 §3.1). DATA is sent only
	// after the replies, so no content follows a refused envelope.
	sent := make([]bool, len(env.To))

	for i, to := range env.To {
		if skip[i] {
			continue
		}

		sent[i] = EncodeRcpt(c.w, to, c.rcptParams(env, i), env.SMTPUTF8, ext) == nil
	}

	if err := c.flush(c.cfg.MailTimeout); err != nil {
		return nil, c.failAll(PhaseMail, err)
	}

	copy(c.res.RcptWritten, sent)

	c.expect("MAIL", -1, false)

	mail, err := c.read(c.cfg.MailTimeout, c.ext.enhanced)
	if err != nil {
		return nil, c.failAll(PhaseMail, err)
	}

	accepted := make([]int, 0, len(env.To))

	for i := range env.To {
		if skip[i] {
			continue
		}

		if !sent[i] {
			c.res.Recipients[i] = RecipientResult{Outcome: OutcomePermanent, Phase: PhaseRcpt, Reply: replyLocalAddress, Local: true}

			continue
		}

		c.expect("RCPT", i, false)

		rp, err := c.read(c.cfg.RcptTimeout, c.ext.enhanced)
		if err != nil {
			if mail.Code/100 != 2 {
				// The refusal of MAIL decides; keep its diagnostic.
				c.synced = false
				c.setErr(err)

				return nil, c.decideAll(PhaseMail, mail)
			}

			return nil, c.failAll(PhaseRcpt, err)
		}

		if mail.Code/100 == 2 && c.decide(i, PhaseRcpt, rp) {
			accepted = append(accepted, i)
		}
	}

	if mail.Code/100 != 2 {
		return nil, c.decideAll(PhaseMail, mail)
	}

	return accepted, true
}

func (c *client) mailRcptSerial(env Envelope, ext Extensions, skip []bool) ([]int, bool) {
	if err := c.flush(c.cfg.MailTimeout); err != nil {
		return nil, c.failAll(PhaseMail, err)
	}

	c.expect("MAIL", -1, false)

	mail, err := c.read(c.cfg.MailTimeout, c.ext.enhanced)
	if err != nil {
		return nil, c.failAll(PhaseMail, err)
	}

	if mail.Code/100 != 2 {
		return nil, c.decideAll(PhaseMail, mail)
	}

	accepted := make([]int, 0, len(env.To))

	for i, to := range env.To {
		if skip[i] {
			continue
		}

		if err := EncodeRcpt(c.w, to, c.rcptParams(env, i), env.SMTPUTF8, ext); err != nil {
			c.res.Recipients[i] = RecipientResult{Outcome: OutcomePermanent, Phase: PhaseRcpt, Reply: replyLocalAddress, Local: true}

			continue
		}

		if err := c.flush(c.cfg.RcptTimeout); err != nil {
			return nil, c.failAll(PhaseRcpt, err)
		}

		c.res.RcptWritten[i] = true

		c.expect("RCPT", i, false)

		rp, err := c.read(c.cfg.RcptTimeout, c.ext.enhanced)
		if err != nil {
			return nil, c.failAll(PhaseRcpt, err)
		}

		if c.decide(i, PhaseRcpt, rp) {
			accepted = append(accepted, i)
		}
	}

	return accepted, true
}

// data sends the content with DATA or BDAT, then the terminator, and reads
// the final replies.
func (c *client) data(content io.Reader, accepted []int, hooks Hooks, stop func() bool) {
	chunked := c.cfg.Chunking && c.ext.chunking
	if !chunked && !c.dataStart(accepted) {
		return
	}

	c.wto = c.cfg.DataBlockTimeout

	dw, ok := c.content(content, accepted, chunked)
	if !ok {
		return
	}

	if hooks.BeforeFinalDot != nil {
		if err := hooks.BeforeFinalDot(accepted); err != nil {
			c.abort(accepted, fmt.Errorf("%w: %w", ErrAborted, err))

			return
		}
	}

	// From here on cancellation no longer interrupts: the final replies
	// decide the outcome. A cancellation that already started aborts.
	if !stop() {
		c.abort(accepted, fmt.Errorf("%w: %w", ErrAborted, context.Cause(c.ctx)))

		return
	}

	c.committed = true

	if err := dw.Close(); err != nil {
		c.abort(accepted, err)

		return
	}

	c.res.Terminated = true

	if err := c.flush(c.cfg.DataFinalTimeout); err != nil {
		c.uncertain(accepted, err)

		return
	}

	c.final(accepted)
}

// dataStart sends DATA and reports the permission to send the content.
func (c *client) dataStart(accepted []int) bool {
	rp, err := c.command("DATA", "", c.cfg.DataStartTimeout, c.ext.enhanced)
	if err != nil {
		c.failSome(accepted, PhaseData, err)

		return false
	}

	// Only 354 starts the content.
	if rp.Code != 354 {
		c.dataRefused(accepted, rp)

		return false
	}

	return true
}

// dataRefused records a reply other than the one that lets the content go
// on. A positive one is a protocol violation and accepts nothing; the peer
// may be in content mode, so no QUIT follows.
func (c *client) dataRefused(accepted []int, rp Reply) {
	if rp.Code/100 != 4 && rp.Code/100 != 5 {
		c.synced = false
	}

	for _, i := range accepted {
		if c.decide(i, PhaseData, rp) {
			c.res.Recipients[i].Outcome = OutcomeTemporary
		}
	}
}

// final reads one reply for SMTP or one per accepted recipient for LMTP
// (RFC 2033 §4.2). A recipient without a reply is uncertain.
func (c *client) final(accepted []int) {
	verb := "DATA"
	if c.cfg.Chunking && c.ext.chunking {
		verb = "BDAT"
	}

	if !c.cfg.LMTP {
		c.expect(verb, -1, true)

		rp, err := c.read(c.cfg.DataFinalTimeout, c.ext.enhanced)
		if err != nil {
			c.uncertain(accepted, err)

			return
		}

		if !finalClass(rp) {
			c.uncertain(accepted, fmt.Errorf("%w: unexpected final reply %d", ErrReplySyncLost, rp.Code))

			return
		}

		for _, i := range accepted {
			c.decide(i, PhaseFinal, rp)
		}

		return
	}

	for k, i := range accepted {
		c.expect(verb, i, true)

		rp, err := c.read(c.cfg.DataFinalTimeout, c.ext.enhanced)
		if err != nil {
			c.uncertain(accepted[k:], err)

			return
		}

		if !finalClass(rp) {
			c.uncertain(accepted[k:], fmt.Errorf("%w: unexpected final reply %d", ErrReplySyncLost, rp.Code))

			return
		}

		c.decide(i, PhaseFinal, rp)
	}
}

// finalClass reports a reply that can end the content: 2xx, 4xx or 5xx.
// Anything else leaves the outcome open and the stream suspect.
func finalClass(rp Reply) bool {
	k := rp.Code / 100

	return k == 2 || k == 4 || k == 5
}

// content sends the message content without the terminator and flushes
// it. A missing final CRLF is found here, before the handoff-risk hook.
func (c *client) content(content io.Reader, accepted []int, chunked bool) (*DataWriter, bool) {
	dw := NewDataWriter(c.w)

	var chunks *chunkWriter
	if chunked {
		chunks = &chunkWriter{c: c}
		dw.w, dw.chunked = chunks, true
	}

	_, err := io.Copy(dw, content)
	if err == nil {
		err = dw.Complete()
	}

	if err == nil && chunked {
		// The last content goes before the empty last chunk, so all of the
		// message is with the peer before the handoff risk is recorded.
		err = chunks.send()
		dw.w = c.w
	}

	if err != nil {
		if chunked && chunks.refused != nil {
			c.dataRefused(accepted, *chunks.refused)

			return nil, false
		}

		// The verdict comes from the writer's own state, never from an
		// error the content reader returned.
		if contentDefect(dw.err) {
			c.defect(accepted, dw.err)
		} else {
			c.abort(accepted, err)
		}

		return nil, false
	}

	if err := c.w.Flush(); err != nil {
		c.abort(accepted, writeFailure(err))

		return nil, false
	}

	return dw, true
}

// contentDefect reports content that can never be sent as it is: a bare
// LF or CR, or no final CRLF. Retrying cannot help.
func contentDefect(err error) bool {
	switch KindOf(err) {
	case KindBareLF, KindBareCR, KindMissingFinalCRLF:
		return true
	default:
		return false
	}
}

// defect ends a transaction whose content is malformed: a local, permanent
// refusal before the terminator. Content may have been sent, so the
// connection is closed without QUIT.
func (c *client) defect(accepted []int, err error) {
	c.synced = false
	c.setErr(fmt.Errorf("%w: %w", ErrLocalRefusal, err))

	for _, i := range accepted {
		c.res.Recipients[i] = RecipientResult{Outcome: OutcomePermanent, Phase: PhaseContent, Reply: replyLocalContent, Local: true}
	}
}

// abort ends a transaction before the terminator. Content may have been
// sent, so the connection is closed without QUIT.
func (c *client) abort(accepted []int, err error) {
	c.synced = false
	c.failSome(accepted, PhaseContent, err)
}

func (c *client) uncertain(idx []int, err error) {
	c.synced = false
	c.setErr(err)

	for _, i := range idx {
		c.res.Recipients[i] = RecipientResult{Outcome: OutcomeUncertain, Phase: PhaseFinal}
	}
}

func (c *client) quit() {
	if !c.synced {
		return
	}

	if _, err := c.command("QUIT", "", c.cfg.QuitTimeout, c.ext.enhanced); err != nil {
		c.synced = false
	}
}

// command writes one command, flushes and reads its reply.
func (c *client) command(verb, arg string, timeout time.Duration, enhanced bool) (Reply, error) {
	if err := EncodeCommand(c.w, verb, arg, Extensions{Size: c.ext.size, DSN: c.ext.dsn}); err != nil {
		return Reply{}, err
	}

	if err := c.flush(timeout); err != nil {
		return Reply{}, err
	}

	c.expect(verb, -1, false)

	return c.read(timeout, enhanced)
}

func (c *client) flush(timeout time.Duration) error {
	c.wto = timeout

	if err := c.w.Flush(); err != nil {
		c.synced = false

		return writeFailure(err)
	}

	c.since = time.Now()

	return nil
}

func (c *client) read(timeout time.Duration, enhanced bool) (Reply, error) {
	if err := c.conn.SetReadDeadline(c.cfg.Now().Add(timeout)); err != nil {
		return Reply{}, writeFailure(err)
	}

	if err := c.interrupted(); err != nil {
		c.synced = false

		return Reply{}, err
	}

	rp, err := c.r.ReadReply(ReplyOptions{MaxLine: c.cfg.MaxReplyLine, Enhanced: enhanced})
	if err != nil {
		c.synced = false
	}

	c.closing = c.closing || rp.Code == 421

	if err == nil && c.hooks.Reply != nil {
		c.hooks.Reply(c.verb, c.idx, c.fin, rp)
	}

	if err == nil && c.hooks.Timed != nil {
		now := time.Now()
		c.hooks.Timed(c.verb, rp, now.Sub(c.since))
		c.since = now
	}

	return rp, err
}

// decide records a peer reply for recipient i and reports acceptance.
func (c *client) decide(i int, phase Phase, rp Reply) bool {
	o := classify(phase, rp)
	c.res.Recipients[i] = RecipientResult{Outcome: o, Phase: phase, Reply: rp}

	return o == OutcomeAccepted
}

// classify maps a reply. A 5xx at the greeting or hello names the server,
// not the recipient: try again later (RFC 5321 §3.1). 552 at RCPT is
// temporary (RFC 5321 §4.5.3.1.10).
func classify(phase Phase, rp Reply) Outcome {
	switch rp.Code / 100 {
	case 2:
		return OutcomeAccepted
	case 5:
		// A refused service login (535) never fails a recipient for
		// good (ARCHITECTURE "Outbound SMTP AUTH for a fixed relay host").
		if phase == PhaseGreeting || phase == PhaseHello || phase == PhaseAuth || (phase == PhaseRcpt && rp.Code == 552) {
			return OutcomeTemporary
		}

		return OutcomePermanent
	default:
		return OutcomeTemporary
	}
}

// decideAll applies a reply that refuses the whole transaction. Positive
// replies at these steps are unexpected and count as temporary.
func (c *client) decideAll(phase Phase, rp Reply) bool {
	o := classify(phase, rp)
	if o == OutcomeAccepted {
		o = OutcomeTemporary
	}

	for i, r := range c.res.Recipients {
		// A permanent refusal of the transaction, such as of the sender,
		// decides the recipients the peer's LIMITS left out as well: they
		// would meet the same answer.
		if r.Local && (!r.Limited || o != OutcomePermanent) {
			continue
		}

		c.res.Recipients[i] = RecipientResult{Outcome: o, Phase: phase, Reply: rp}
	}

	return false
}

func (c *client) localAll(phase Phase, rp Reply) bool {
	c.setErr(ErrLocalRefusal)

	for i := range c.res.Recipients {
		c.res.Recipients[i] = RecipientResult{Outcome: OutcomePermanent, Phase: phase, Reply: rp, Local: true}
	}

	return false
}

func (c *client) encodeFailure(phase Phase, err error) bool {
	c.setErr(fmt.Errorf("%w: %w", ErrLocalRefusal, err))

	for i := range c.res.Recipients {
		c.res.Recipients[i] = RecipientResult{Outcome: OutcomePermanent, Phase: phase, Reply: replyLocalAddress, Local: true}
	}

	return false
}

// failAll marks every recipient that is not refused for good as temporary
// after a connection failure before the terminator: recipients accepted at
// RCPT are no longer accepted.
func (c *client) failAll(phase Phase, err error) bool {
	c.synced = false
	c.setErr(err)

	for i, r := range c.res.Recipients {
		// A recipient a hook deferred was never sent.
		if (r.Outcome == OutcomePermanent && r.Phase == PhaseRcpt) || r.Limited || r.Hooked {
			continue
		}

		c.res.Recipients[i] = RecipientResult{Outcome: OutcomeTemporary, Phase: phase}
	}

	return false
}

func (c *client) failSome(idx []int, phase Phase, err error) {
	c.setErr(err)

	for _, i := range idx {
		c.res.Recipients[i] = RecipientResult{Outcome: OutcomeTemporary, Phase: phase}
	}
}

// setErr keeps the first error. A failure while the caller's context is
// cancelled, before the commitment, is reported as ErrAborted.
func (c *client) setErr(err error) {
	if c.res.Err != nil {
		return
	}

	if !c.committed && c.ctx.Err() != nil && !errors.Is(err, ErrAborted) {
		err = fmt.Errorf("%w: %w: %w", ErrAborted, context.Cause(c.ctx), err)
	}

	c.res.Err = err
}
