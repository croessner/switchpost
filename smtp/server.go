package smtp

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"
)

// Conn is the part of a connection a server session uses. TCP and Unix
// connections and net.Pipe ends satisfy it. The session never closes the
// connection: the caller does after Serve returns.
type Conn interface {
	io.Reader
	io.Writer
	SetReadDeadline(t time.Time) error
	SetWriteDeadline(t time.Time) error
}

// Handler makes the decisions of a server session. The session owns the
// wire: framing, reply order, command sequence, limits and deadlines. A
// handler only decides. Methods are called from the session's goroutine,
// one at a time.
//
// A zero Reply selects the session's default positive reply. A reply with
// code 421 is sent and closes the session.
type Handler interface {
	// Hello decides an EHLO, HELO or LHLO with a syntactically valid name.
	// Any 2xx accepts it; the session renders the reply and its extensions.
	Hello(ctx context.Context, h Hello) Reply
	// Mail decides a parsed MAIL command whose parameters the session has
	// already checked.
	Mail(ctx context.Context, from MailFrom) Reply
	// Rcpt decides a parsed RCPT command. The session enforces the
	// recipient limit before calling it.
	Rcpt(ctx context.Context, to RcptTo) Reply
	// DataStart decides a DATA command after at least one accepted RCPT,
	// before 354 is sent. A 4xx or 5xx refuses it and ends the transaction.
	DataStart(ctx context.Context) Reply
	// Data receives the message content. Read returns io.EOF only after
	// the genuine terminator; a content error or a lost connection is
	// returned as an error and the content read so far must be discarded.
	// A handler may answer positively only after it read io.EOF. The result
	// has one reply for SMTP and one per accepted recipient, in RCPT order,
	// for LMTP (RFC 2033 §4.2). Close ends the session without a reply,
	// for an outcome that is not known. A content error found while the
	// session drains unread content replaces a negative answer.
	Data(ctx context.Context, body io.Reader) DataResult
	// Reset ends the current transaction: after RSET, a new hello, every
	// DATA outcome and at the end of the session. It must be idempotent.
	Reset(ctx context.Context)
}

// Hello is a validated EHLO, HELO or LHLO command.
type Hello struct {
	Verb string
	Name string
	// Offers is what the session would announce if the hello is accepted, nil
	// for HELO. Handlers that never look do not pay for it.
	Offers func() Capabilities
}

// DataResult is a handler's answer to DATA.
type DataResult struct {
	Replies []Reply
	Close   bool
}

// Session end reasons returned by Serve. None of them contains input.
var (
	ErrSessionTimeout = errors.New("smtp: session timeout")
	ErrSessionLimit   = errors.New("smtp: session limit reached")
	ErrShutdown       = errors.New("smtp: shutting down")
	ErrRefused        = errors.New("smtp: connection refused by policy")
	ErrPregreet       = errors.New("smtp: client sent data before the greeting")
	ErrUnauthPipeline = errors.New("smtp: client pipelined commands it may not pipeline")
	ErrPipelinedData  = errors.New("smtp: client sent data after DATA before 354")
	ErrHandlerPanic   = errors.New("smtp: handler panic")
	ErrHandlerClosed  = errors.New("smtp: handler closed the session")
	ErrHandlerReply   = errors.New("smtp: handler returned an invalid reply")
	ErrSlowData       = errors.New("smtp: message content below the minimum rate")
	errQuit           = errors.New("smtp: quit")
)

// A session greeted with 554 waits at most refusedTimeout per command
// and answers at most refusedCommands commands before QUIT; then it
// closes with 421.
const (
	refusedTimeout  = 30 * time.Second
	refusedCommands = 3
)

// Answered is a reply as it is written, after the session's own checks.
type Answered struct {
	// Verb is the command it answers: CONNECT for the greeting and a refusal in
	// its place, UNKNOWN for a line that is no command.
	Verb string
	// Arg is the command's argument as the client sent it, empty for AUTH.
	Arg   string
	Reply Reply
	// Took is the time since the command was read, the session began or, for a
	// further reply, the previous one was written.
	Took time.Duration
}

// ServerConfig configures server sessions. Zero values select the
// documented defaults; Hostname and MaxMessageBytes are required.
type ServerConfig struct {
	// Hostname appears in the greeting and the EHLO reply.
	Hostname string
	// LMTP selects RFC 2033: LHLO instead of EHLO and HELO, and one DATA
	// reply per accepted recipient.
	LMTP bool
	// EightBitMIME advertises 8BITMIME (RFC 6152) and accepts BODY=.
	EightBitMIME bool
	// RequireTLS advertises REQUIRETLS inside TLS and accepts the MAIL
	// parameter there only (RFC 8689 §4.1).
	RequireTLS bool
	// DSN advertises the DSN extension (RFC 3461) and accepts RET and
	// ENVID on MAIL, NOTIFY and ORCPT on RCPT.
	DSN bool
	// SMTPUTF8 advertises SMTPUTF8 (RFC 6531) with 8BITMIME, accepts the
	// MAIL parameter and then UTF-8 in that transaction's paths.
	SMTPUTF8 bool
	// PrivateMailParam names a private extension between two known peers:
	// it is advertised as an EHLO keyword and accepted as a MAIL parameter
	// with a value, which the handler checks. Empty offers none.
	PrivateMailParam string
	// RcptLimit, when set, returns a lower recipient limit the handler
	// applies to the session at EHLO time, so LIMITS RCPTMAX advertises
	// the effective bound (RFC 9422 §4.2).
	RcptLimit func() int
	// OnReply, when set, sees every reply written to the client, for telemetry
	// and logs. It must not block.
	OnReply func(Answered)
	// OnHandshake, when set, sees every TLS handshake.
	OnHandshake func(took time.Duration, err error)

	// NoPipelining and NoLimits leave the keyword out of the EHLO reply. A
	// client that pipelines anyway is served, or closed with
	// ForbidUnauthPipelining.
	NoPipelining, NoLimits bool
	// Chunking offers CHUNKING and takes messages with BDAT (RFC 3030).
	// Without it a BDAT command ends the session.
	Chunking bool
	// HandshakeTimeout bounds a TLS handshake, default 30 s and never more
	// than CommandTimeout.
	HandshakeTimeout time.Duration

	MaxMessageBytes int64 // SIZE and the DATA limit
	MaxRecipients   int   // default 100; further RCPT get 452 4.5.3
	MaxMessages     int   // DATA attempts per session (refused ones count), default 50
	MaxDataLine     int   // content line cap including CRLF, 0 = none
	MaxErrors       int   // failed commands per session, default 10
	// ErrorDelay slows a client that fails commands: once ErrorDelayAfter
	// failures (default 10) have counted since the last accepted message,
	// every reply to a command waits ErrorDelay first, like Postfix
	// smtpd_error_sleep_time with smtpd_soft_error_limit. Zero never waits.
	ErrorDelay      time.Duration
	ErrorDelayAfter int
	MaxNonProgress  int   // commands without a completed message, default 20
	MaxPipelined    int   // replies buffered before a flush, default 32
	CommandDiscard  int   // octets of an over-long command line, default 16384
	DataDiscard     int64 // octets after a content error, default 1 MiB

	// TLS enables STARTTLS (RFC 3207), or with ImplicitTLS a handshake
	// before the greeting (RFC 8314 §3.3). The connection must then be a
	// net.Conn. LMTP never offers TLS.
	TLS *tls.Config
	// Secured is the state of a connection that is encrypted already, by
	// something else than this session: it behaves as after a handshake. The
	// handler is not told.
	Secured *tls.ConnectionState
	// ImplicitTLS runs the handshake before the greeting, within the
	// greeting delay or the command timeout.
	ImplicitTLS bool
	// TLSRequired answers every known command but NOOP, EHLO, HELO,
	// STARTTLS and QUIT before TLS with 530 5.7.0 (RFC 3207 §4).
	TLSRequired bool

	// MaxAuthAttempts bounds verifier calls per session (default 3); the
	// next AUTH gets 421 and closes the session.
	MaxAuthAttempts int
	// AuthRequired answers MAIL before a successful AUTH with 530 5.7.0
	// (RFC 6409 §4.3, RFC 4954 §6).
	AuthRequired bool

	// XClient are the XCLIENT attributes the session offers an
	// authorized intermediary when the Handler implements XClientHandler;
	// empty offers none. The caller decides who is authorized.
	XClient []string
	// XForward are the XFORWARD attributes the session takes from an
	// authorized peer; Handler.Mail gets them in MailFrom.Forwarded.
	XForward []string

	// Refuse replaces the greeting when its code is non-zero: a 421
	// closes the session, a 554 keeps it open and answers every command
	// but QUIT with 503 5.5.1 until the client quits (RFC 5321 §3.1).
	Refuse Reply

	// ForbidUnauthPipelining closes a session whose client sends a
	// command after one that must end a pipelined group, or any command
	// ahead of a reply where PIPELINING was not offered (RFC 2920 §3.1),
	// like Postfix reject_unauth_pipelining.
	ForbidUnauthPipelining bool
	// SpaceBeforePath accepts spaces between "MAIL FROM:" or "RCPT TO:"
	// and the path, which RFC 5321 §3.3 forbids and some mail programs
	// send. OnSpaceBeforePath, when set, hears of each such command; it
	// must not block.
	SpaceBeforePath   bool
	OnSpaceBeforePath func()
	// GreetingDelay waits this long for client input before the greeting;
	// input in that window ends the session with 421. Zero greets at once.
	GreetingDelay  time.Duration
	CommandTimeout time.Duration // default 5m (RFC 5321 §4.5.3.2.7)
	DataTimeout    time.Duration // per content read, default 10m
	// MinDataRate, when positive, requires message content to arrive at
	// this many octets per second on average over the time the server
	// waits for it, after ProgressGrace of such time: a new read or a
	// single octet does not restart the allowance, and the handler's own
	// processing between reads does not count. A slower client is closed
	// with 421.
	MinDataRate    int64
	ProgressGrace  time.Duration
	SessionTimeout time.Duration // default 1h

	// Now returns the time used for deadlines. Default time.Now. It must
	// be safe for concurrent use: cancellation calls it from another
	// goroutine.
	Now func() time.Time
	// OnPanic receives a recovered handler panic. The session closes.
	OnPanic func(v any)
}

const (
	defaultMaxRecipients   = 100
	defaultMaxMessages     = 50
	defaultMaxErrors       = 10
	defaultMaxNonProgress  = 20
	defaultMaxPipelined    = 32
	defaultCommandDiscard  = 16384
	defaultMaxAuthAttempts = 3
	defaultDataDiscard     = 1 << 20
	defaultCommandTimeout  = 5 * time.Minute
	defaultDataTimeout     = 10 * time.Minute
	defaultSessionTimeout  = time.Hour
	// maxServerCommandLine is the longest command line any verb may use:
	// 512 plus SIZE (26) and SMTPUTF8 (10) extensions; CheckCommandLength
	// applies the limit of the parsed verb.
	maxServerCommandLine = MaxCommandLine + 26 + 10
	closeWriteTimeout    = 10 * time.Second
	// recipientOvershoot bounds RCPTs answered 452 without a budget
	// charge in one transaction. It is large enough for a pipelining
	// client that sends far more recipients than the limit and resends
	// the rest later (RFC 5321 §4.5.3.1.10).
	recipientOvershoot = 1000
)

func (c ServerConfig) withDefaults() ServerConfig {
	if c.Hostname == "" || c.MaxMessageBytes <= 0 || c.MaxDataLine < 0 ||
		((c.ImplicitTLS || c.TLSRequired) && c.TLS == nil) || (c.LMTP && c.TLS != nil) {
		panic(fmt.Sprintf("smtp: invalid server configuration %+v", c))
	}

	setInt := func(v *int, d int) {
		if *v <= 0 {
			*v = d
		}
	}

	setDur := func(v *time.Duration, d time.Duration) {
		if *v <= 0 {
			*v = d
		}
	}

	setInt(&c.MaxRecipients, defaultMaxRecipients)
	setInt(&c.MaxMessages, defaultMaxMessages)
	setInt(&c.MaxErrors, defaultMaxErrors)
	setInt(&c.ErrorDelayAfter, defaultMaxErrors)
	setInt(&c.MaxNonProgress, defaultMaxNonProgress)
	setInt(&c.MaxPipelined, defaultMaxPipelined)
	setInt(&c.CommandDiscard, defaultCommandDiscard)
	setInt(&c.MaxAuthAttempts, defaultMaxAuthAttempts)
	setDur(&c.CommandTimeout, defaultCommandTimeout)
	setDur(&c.DataTimeout, defaultDataTimeout)
	setDur(&c.HandshakeTimeout, maxHandshake)
	setDur(&c.SessionTimeout, defaultSessionTimeout)

	if c.DataDiscard <= 0 {
		c.DataDiscard = defaultDataDiscard
	}

	if c.Now == nil {
		c.Now = time.Now
	}

	return c
}

// Fixed replies of the session. docs/status.md lists their catalog keys.
var (
	replyOK             = Reply{Code: 250, Enhanced: EnhancedCode{2, 0, 0}, Lines: []string{"OK"}}
	replyMailOK         = Reply{Code: 250, Enhanced: EnhancedCode{2, 1, 0}, Lines: []string{"Sender OK"}}
	replyRcptOK         = Reply{Code: 250, Enhanced: EnhancedCode{2, 1, 5}, Lines: []string{"Recipient OK"}}
	replyDataContinue   = Reply{Code: 354, Lines: []string{"End data with <CR><LF>.<CR><LF>"}}
	replyVerify         = Reply{Code: 252, Enhanced: EnhancedCode{2, 1, 5}, Lines: []string{"Cannot VRFY user, but will accept message and attempt delivery"}}
	replyHelp           = Reply{Code: 214, Enhanced: EnhancedCode{2, 0, 0}, Lines: []string{"Commands: HELO EHLO MAIL RCPT DATA RSET NOOP QUIT VRFY"}}
	replyLHLOHelp       = Reply{Code: 214, Enhanced: EnhancedCode{2, 0, 0}, Lines: []string{"Commands: LHLO MAIL RCPT DATA RSET NOOP QUIT VRFY"}}
	replyUnknown        = Reply{Code: 500, Enhanced: EnhancedCode{5, 5, 2}, Lines: []string{"Command unrecognized"}}
	replyTooLong        = Reply{Code: 500, Enhanced: EnhancedCode{5, 5, 2}, Lines: []string{"Line too long"}}
	replySyntax         = Reply{Code: 501, Enhanced: EnhancedCode{5, 5, 4}, Lines: []string{"Syntax error in parameters"}}
	replySenderSyntax   = Reply{Code: 501, Enhanced: EnhancedCode{5, 1, 7}, Lines: []string{"Bad sender address syntax"}}
	replyRcptSyntax     = Reply{Code: 501, Enhanced: EnhancedCode{5, 1, 3}, Lines: []string{"Bad recipient address syntax"}}
	replyNotImplemented = Reply{Code: 502, Enhanced: EnhancedCode{5, 5, 1}, Lines: []string{"Command not implemented"}}
	replySequence       = Reply{Code: 503, Enhanced: EnhancedCode{5, 5, 1}, Lines: []string{"Bad sequence of commands"}}
	replyParamUnknown   = Reply{Code: 555, Enhanced: EnhancedCode{5, 5, 4}, Lines: []string{"Parameter not recognized"}}
	replyNonASCII       = Reply{Code: 553, Enhanced: EnhancedCode{5, 6, 7}, Lines: []string{"Non-ASCII address not permitted"}}
	replyTooMany        = Reply{Code: 452, Enhanced: EnhancedCode{4, 5, 3}, Lines: []string{"Too many recipients"}}
	replyTooLarge       = Reply{Code: 552, Enhanced: EnhancedCode{5, 3, 4}, Lines: []string{"Message too large"}}
	replyMalformed      = Reply{Code: 554, Enhanced: EnhancedCode{5, 6, 0}, Lines: []string{"Message content malformed"}}
	replyUnavailable    = Reply{Code: 421, Enhanced: EnhancedCode{4, 3, 2}, Lines: []string{"Service not available, closing connection"}}
	replyTimeout        = Reply{Code: 421, Enhanced: EnhancedCode{4, 4, 2}, Lines: []string{"Timeout, closing connection"}}
	replySlowData       = Reply{Code: 421, Enhanced: EnhancedCode{4, 4, 2}, Lines: []string{"Message content too slow, closing connection"}}
	replyLimit          = Reply{Code: 421, Enhanced: EnhancedCode{4, 7, 0}, Lines: []string{"Too many errors or commands, closing connection"}}
	replyPipelining     = Reply{Code: 554, Enhanced: EnhancedCode{5, 5, 0}, Lines: []string{"Improper command pipelining, closing connection"}}
)

type session struct {
	cfg    ServerConfig
	full   ServerConfig // cfg without what the hello in effect withheld
	noSize bool         // SIZE is withheld
	caps   Capabilities // what the handler left of the offer; nil all of it
	ctx    context.Context
	conn   Conn
	h      Handler
	r      *Reader
	w      *bufio.Writer

	end         time.Time
	hello       string // accepted hello verb, "" before
	extended    bool   // EHLO or LHLO accepted
	enhanced    bool   // enhanced status codes on replies
	ext         Extensions
	tls         *tls.ConnectionState // nil before a TLS handshake
	refused     bool                 // greeted with 554: only QUIT is served
	refusedCmds int                  // commands answered 503 after a 554 greeting
	// mechs are the AUTH mechanisms offered at the last EHLO.
	mechs         []string
	forward       map[string]string // XFORWARD attributes for the next MAIL
	contentLost   bool              // chunks of the open transaction were abandoned
	paceEnd       time.Time         // when the content's rate allowance ends; zero without one
	authenticated bool
	authAttempts  int // verifier calls; survive RSET and a new hello
	// arg is the argument of the command being answered, for OnReply.
	arg string
	// closing answers the next command with 421: a budget ran out while
	// replies that had to be sent completely were pending.
	closing bool
	// closingWrite bounds the final writes by closeWriteTimeout.
	closingWrite bool
	// overflow counts RCPTs answered 452 without a budget charge in this
	// transaction.
	overflow int
	inMail   bool
	// utf8 is the SMTPUTF8 parameter of the open transaction.
	utf8     bool
	rcpts    int
	messages int
	errors   int
	idle     int
	pending  int
	// verb is the command being answered and since its start, for OnReply.
	verb  string
	since time.Time
}

// Serve runs one server session on conn until QUIT, the end of input, a
// limit, a deadline or the cancellation of ctx. Cancellation interrupts a
// blocked read; at a command boundary the session replies 421 and ends.
// Serve returns nil after QUIT or when the client closed between commands,
// and otherwise the reason. It does not close conn.
func (c ServerConfig) Serve(ctx context.Context, conn Conn, h Handler) error {
	cfg := c.withDefaults()
	s := &session{
		cfg:  cfg,
		full: cfg,
		ctx:  ctx,
		conn: conn,
		h:    h,
		tls:  cfg.Secured,

		since: time.Now(),
		end:   cfg.Now().Add(cfg.SessionTimeout),
	}
	s.r = NewReader(flushReader{s}, 0)
	s.w = bufio.NewWriter(serverWriter{s})

	// Cancellation interrupts a blocked read and bounds a blocked write.
	// Serve waits for the callback, so it never touches conn after Serve
	// returned.
	done := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		defer close(done)

		_ = conn.SetReadDeadline(time.Unix(1, 0))
		_ = conn.SetWriteDeadline(cfg.Now().Add(closeWriteTimeout))
	})

	defer func() {
		if !stop() {
			<-done
		}
	}()

	defer func() {
		if s.inMail {
			s.resetFor(ResetSessionEnd)
		}
	}()

	if cfg.ImplicitTLS {
		if err := s.handshake(); err != nil {
			return err
		}
	}

	if err := s.pregreet(); err != nil {
		if errors.Is(err, errQuit) {
			return nil
		}

		return err
	}

	if ctx.Err() != nil {
		return s.closeWith(replyUnavailable, ErrShutdown)
	}

	if err := s.open(); err != nil {
		return err
	}

	for {
		if err := s.step(); err != nil {
			if errors.Is(err, errQuit) || err == io.EOF { //nolint:errorlint // only the bare io.EOF of a clean close
				return nil
			}

			return err
		}
	}
}

// open sends the greeting, or the configured refusal in its place.
func (s *session) open() error {
	switch {
	case s.cfg.Refuse.Code == 421:
		return s.closeWith(s.cfg.Refuse, ErrRefused)
	case s.cfg.Refuse.Code != 0:
		s.refused = true

		return s.sendNow(s.cfg.Refuse)
	default:
		return s.sendNow(s.greeting())
	}
}

func (s *session) greeting() Reply {
	kind := "ESMTP"
	if s.cfg.LMTP {
		kind = "LMTP"
	}

	return Reply{Code: 220, Lines: []string{s.cfg.Hostname + " " + kind + " ready"}}
}

// pregreet waits GreetingDelay for unsolicited input. Commands sent before
// the greeting are never executed (RFC 5321 §4.3.1).
func (s *session) pregreet() error {
	if s.cfg.GreetingDelay <= 0 {
		return nil
	}

	if err := s.readDeadline(s.cfg.GreetingDelay); err != nil {
		return s.closeWith(replyUnavailable, err)
	}

	_, err := s.r.br.Peek(1)

	switch {
	case err == nil:
		return s.closeWith(replyUnavailable, ErrPregreet)
	case errors.Is(err, os.ErrDeadlineExceeded) && s.ctx.Err() == nil && s.cfg.Now().Before(s.end):
		return nil
	case errors.Is(err, os.ErrDeadlineExceeded):
		return s.timeout()
	case errors.Is(err, io.EOF):
		return errQuit // a clean close before the greeting: no 220
	default:
		return writeFailure(err)
	}
}

// flushReader flushes pending replies before every read from the
// connection: the Reader only reads when its buffer is empty, so replies are
// sent before the session can block (RFC 2920 §3.2), also on a partial line
// and while draining content.
type flushReader struct{ s *session }

func (f flushReader) Read(p []byte) (int, error) {
	if err := f.s.flush(); err != nil {
		return 0, err
	}

	return f.s.conn.Read(p)
}

// serverWriter arms the write deadline for every write to the
// connection, including the writer's own flushes when its buffer fills.
// The deadline is bounded by the session deadline, or by closeWriteTimeout
// once the session closes or shuts down. It is armed before the shutdown
// check, so a cancellation in between is seen.
type serverWriter struct{ s *session }

func (d serverWriter) Write(p []byte) (int, error) {
	s := d.s

	t := s.cfg.Now().Add(s.cfg.CommandTimeout)
	if t.After(s.end) {
		t = s.end
	}

	// Near or past the session end, pending replies still get a short
	// final window: they may report a publication.
	if floor := s.cfg.Now().Add(closeWriteTimeout); s.closingWrite || s.ctx.Err() != nil || t.Before(floor) {
		t = floor
	}

	if err := s.conn.SetWriteDeadline(t); err != nil {
		return 0, err
	}

	if !s.closingWrite && s.ctx.Err() != nil {
		if err := s.conn.SetWriteDeadline(s.cfg.Now().Add(closeWriteTimeout)); err != nil {
			return 0, err
		}
	}

	return s.conn.Write(p)
}

// readDeadline arms the read deadline for one read, bounded by the session
// deadline, and reports a pending shutdown.
func (s *session) readDeadline(d time.Duration) error {
	t := s.cfg.Now().Add(d)
	if t.After(s.end) {
		t = s.end
	}

	if err := s.conn.SetReadDeadline(t); err != nil {
		return writeFailure(err)
	}

	if s.ctx.Err() != nil {
		return ErrShutdown
	}

	return nil
}

// step reads and executes one command.
func (s *session) step() error {
	cmd, ok, err := s.command()
	if err != nil || !ok {
		return err
	}

	return s.admit(cmd)
}

// commandWait is how long the next command may take.
func (s *session) commandWait() time.Duration {
	wait := s.cfg.CommandTimeout
	if s.refused {
		wait = min(wait, refusedTimeout) // a refused peer holds no slot for long
	}

	if !s.paceEnd.IsZero() {
		wait = min(wait, max(s.paceEnd.Sub(s.cfg.Now()), 0))
	}

	return wait
}

// command reads one command; ok is false when the line got its reply here.
func (s *session) command() (cmd Command, ok bool, err error) {
	if !s.cfg.Now().Before(s.end) {
		// Buffered commands do not extend the session deadline.
		return cmd, false, s.timeout()
	}

	if err := s.readDeadline(s.commandWait()); err != nil {
		if errors.Is(err, ErrShutdown) {
			return cmd, false, s.closeWith(replyUnavailable, ErrShutdown)
		}

		return cmd, false, err
	}

	limit := maxServerCommandLine
	if s.ext.DSN {
		limit = max(limit+dsnMailExtra, MaxCommandLine+dsnRcptExtra)
	}

	if s.ext.Auth {
		limit = MaxAuthLine
	}

	if s.ext.XClient || s.ext.XForward {
		limit = max(limit, MaxXClientLine)
	}

	// A reply before a command parses (timeouts, a line too long, an
	// unparseable line) answers no known command.
	s.verb, s.arg = "UNKNOWN", ""

	line, err := s.r.ReadLine(limit, s.cfg.CommandDiscard)
	s.since = time.Now()

	if err != nil {
		return cmd, false, s.readError(err)
	}

	if s.closing {
		return cmd, false, s.closeWith(replyLimit, ErrSessionLimit)
	}

	// RFC 5321 §4.1.1: a receiver SHOULD tolerate trailing white space. The
	// length limit below still counts it.
	if cmd, err = ParseCommand(bytes.TrimRight(line, " \t")); err != nil {
		if len(line) >= 4 && strings.EqualFold(string(line[:4]), "BDAT") {
			// Octets of unknown number follow.
			return cmd, false, s.closeWith(replyUnavailable, ErrPipelinedData)
		}

		return cmd, false, s.refuse(replyUnknown, true)
	}

	s.verb = cmd.Verb
	if cmd.Verb != "AUTH" {
		s.arg = cmd.Arg
	}

	if err := CheckCommandLength(cmd.Verb, len(line)+2, s.ext); err != nil {
		return cmd, false, s.tooLong(cmd.Verb)
	}

	return cmd, true, nil
}

// tooLong answers a command line over its limit. After BDAT the announced
// octets follow, which must never be read as commands.
func (s *session) tooLong(verb string) error {
	if verb == "BDAT" {
		return s.closeWith(replyTooLong, ErrPipelinedData)
	}

	return s.refuse(replyTooLong, false)
}

// admit answers a command after a refused session or one pipelined
// where it may not be, and dispatches every other.
func (s *session) admit(cmd Command) error {
	if s.refused && cmd.Verb != "QUIT" {
		s.refusedCmds++
		if s.refusedCmds > refusedCommands || cmd.Verb == "BDAT" {
			return s.closeWith(replyLimit, ErrSessionLimit)
		}

		return s.answer(replySequence)
	}

	if s.cfg.ForbidUnauthPipelining && s.r.Buffered() > 0 && s.groupEnds(cmd) {
		return s.closeWith(replyPipelining, ErrUnauthPipeline)
	}

	return s.dispatch(cmd)
}

// groupEnds reports whether verb must be the last command of a pipelined
// group: any command before PIPELINING was offered, the commands RFC
// 2920 §3.1 names (the hello commands, DATA, VRFY, EXPN, TURN, NOOP),
// STARTTLS (RFC 3207 §4.2), AUTH (RFC 4954 §4) and the other commands
// that change the session (ETRN, ATRN, XCLIENT). It is checked
// before the command runs, so a refused or unoffered one ends the group
// too. QUIT ends the session anyway. AUTH PLAIN with an initial
// response may be followed: it completes in one exchange without a
// security layer (RFC 4954 §4).
func (s *session) groupEnds(cmd Command) bool {
	switch cmd.Verb {
	case "QUIT":
		return false
	case "BDAT":
		// Its content follows at once; between looks behind it.
		return !s.extended || !s.cfg.Chunking
	case "MAIL", "RCPT", "RSET":
		return !s.extended || s.cfg.NoPipelining
	case "AUTH":
		mech, _, hasInitial, ok := splitAuth(cmd)

		return !s.extended || s.cfg.NoPipelining || !ok || !hasInitial || mech != "PLAIN"
	}

	return true
}

func (s *session) readError(err error) error {
	switch {
	case errors.Is(err, io.EOF):
		return io.EOF
	case KindOf(err) == KindLineTooLong:
		return s.refuse(replyTooLong, false)
	case errors.Is(err, os.ErrDeadlineExceeded):
		return s.timeout()
	default:
		// Lost framing: never interpret further input.
		return s.closeWith(replyUnavailable, err)
	}
}

func (s *session) timeout() error {
	if s.ctx.Err() != nil {
		return s.closeWith(replyUnavailable, ErrShutdown)
	}

	return s.closeWith(replyTimeout, ErrSessionTimeout)
}

func (s *session) dispatch(cmd Command) error {
	if cmd.Verb == "BDAT" {
		return s.cmdBdat(cmd)
	}

	if s.needsTLS(cmd.Verb) {
		return s.refuse(replyTLSRequired, true)
	}

	switch cmd.Verb {
	case "EHLO", "HELO", "LHLO":
		return s.cmdHello(cmd)
	case "MAIL":
		return s.cmdMail(cmd)
	case "RCPT":
		return s.cmdRcpt(cmd)
	case "DATA":
		return s.cmdData(cmd)
	case "RSET":
		return s.cmdSimple(cmd, func() Reply {
			if s.inMail {
				s.resetFor(ResetRSET)
			}

			s.forward = nil

			return replyOK
		})
	case "NOOP":
		// NOOP may carry a string (RFC 5321 §4.1.1.9).
		return s.idleReply(replyOK)
	case "QUIT":
		return s.cmdQuit(cmd)
	case "VRFY", "HELP":
		return s.cmdInfo(cmd)
	case "STARTTLS", "AUTH", "XCLIENT", "XFORWARD":
		return s.cmdSecurity(cmd)
	case "EXPN", "TURN", "ETRN", "ATRN", "BURL":
		return s.refuse(replyNotImplemented, true)
	default:
		return s.refuse(replyUnknown, true)
	}
}

// cmdInfo answers VRFY and HELP, which never change state.
func (s *session) cmdInfo(cmd Command) error {
	switch {
	case cmd.Verb == "VRFY" && !cmd.HasArg:
		return s.refuse(replySyntax, true)
	case cmd.Verb == "VRFY":
		return s.idleReply(replyVerify)
	case s.cfg.LMTP:
		return s.idleReply(replyLHLOHelp)
	default:
		return s.idleReply(replyHelp)
	}
}

func (s *session) cmdSimple(cmd Command, f func() Reply) error {
	if err := NoArgument(cmd); err != nil {
		return s.refuse(replySyntax, true)
	}

	return s.idleReply(f())
}

func (s *session) cmdQuit(cmd Command) error {
	if err := NoArgument(cmd); err != nil {
		return s.refuse(replySyntax, true)
	}

	quit := Reply{Code: 221, Enhanced: EnhancedCode{2, 0, 0}, Lines: []string{s.cfg.Hostname + " closing connection"}}
	if err := s.sendNow(quit); err != nil {
		return err
	}

	return errQuit
}

// validHello reports a hello of this protocol with a valid name.
func (s *session) validHello(cmd Command) bool {
	return s.cfg.LMTP == (cmd.Verb == "LHLO") && cmd.HasArg && validHelloName(cmd.Arg)
}

func (s *session) cmdHello(cmd Command) error {
	extended := cmd.Verb != "HELO"
	if s.cfg.LMTP != (cmd.Verb == "LHLO") {
		// LMTP permits only LHLO (RFC 2033 §4.1); SMTP does not know it.
		return s.refuse(plain(replyUnknown), true)
	}

	if !s.validHello(cmd) {
		return s.refuse(plain(replySyntax), true)
	}

	if s.nonProgress() {
		return s.closeWith(replyLimit, ErrSessionLimit)
	}

	rp, err := s.call(func() Reply {
		return s.h.Hello(s.ctx, Hello{Verb: cmd.Verb, Name: cmd.Arg, Offers: func() Capabilities { return s.offers(cmd.Verb) }})
	})
	if err != nil {
		return err
	}

	if !validClass(rp, false) {
		return s.closeWith(replyUnavailable, ErrHandlerReply)
	}

	if rp.Code != 0 && rp.Code/100 != 2 {
		// A refused hello leaves the state unchanged (RFC 5321 §4.1.4).
		return s.answer(plain(rp))
	}

	// An accepted hello resets the transaction.
	if s.inMail {
		s.resetFor(ResetHello)
	}

	s.restore()
	s.hello, s.forward = cmd.Verb, nil
	s.extended = extended
	s.enhanced = extended

	s.mechs = nil
	if extended {
		s.mechs = s.authMechanisms()
	}

	s.withhold()

	s.ext = Extensions{Size: extended && !s.noSize, DSN: extended && s.cfg.DSN}
	// MAIL may be 10 octets longer with SMTPUTF8 (RFC 6531 §3.2).
	s.ext.SMTPUTF8 = s.offersSMTPUTF8()

	if extended {
		// AUTH= stays valid on MAIL after a login (RFC 4954 §5).
		s.ext.Auth = len(s.mechs) > 0 || s.authenticated
		s.ext.XClient, s.ext.XForward = s.offersXClient(), s.offersXForward()
		s.ext.PrivateMail = s.cfg.PrivateMailParam != ""
	}

	if err := s.errorDelay(); err != nil {
		return err
	}

	return s.send(s.helloReply(extended))
}

func (s *session) helloReply(extended bool) Reply {
	lines := []string{s.cfg.Hostname}
	if extended {
		lines = append(lines, s.announced(s.unrestricted())...)
	}

	return Reply{Code: 250, Lines: lines}
}

// unrestricted are the lines of the extensions the session offers.
func (s *session) unrestricted() []string {
	var lines []string

	if !s.cfg.NoPipelining {
		lines = append(lines, "PIPELINING")
	}

	lines = append(lines, "SIZE "+strconv.FormatInt(s.cfg.MaxMessageBytes, 10))
	if s.cfg.Chunking {
		lines = append(lines, "CHUNKING")
	}

	if !s.cfg.NoLimits {
		lines = append(lines, limitsLine(s.rcptMax(), s.cfg.MaxMessages))
	}

	if s.cfg.EightBitMIME {
		lines = append(lines, "8BITMIME")
	}

	lines = append(lines, "ENHANCEDSTATUSCODES")
	if s.offersSMTPUTF8() {
		lines = append(lines, "SMTPUTF8")
	}

	if s.cfg.DSN {
		lines = append(lines, "DSN")
	}

	if s.offerTLS() {
		lines = append(lines, "STARTTLS")
	}

	if s.offersRequireTLS() {
		lines = append(lines, "REQUIRETLS")
	}

	lines = append(lines, nonEmpty(s.cfg.PrivateMailParam)...)

	if l := authLine(s.mechs); l != "" {
		lines = append(lines, l)
	}

	if s.offersXClient() {
		lines = append(lines, attrLine("XCLIENT", XClientAttributes, s.cfg.XClient))
	}

	if s.offersXForward() {
		lines = append(lines, attrLine("XFORWARD", XForwardAttributes, s.cfg.XForward))
	}

	return lines
}

// nonEmpty is s alone, or nothing for "".
func nonEmpty(s string) []string {
	if s == "" {
		return nil
	}

	return []string{s}
}

// rcptMax is the recipient limit in effect for the session.
func (s *session) rcptMax() int {
	if s.cfg.RcptLimit != nil {
		if n := s.cfg.RcptLimit(); n > 0 && n < s.cfg.MaxRecipients {
			return n
		}
	}

	return s.cfg.MaxRecipients
}

// limitsLine is the LIMITS keyword (RFC 9422): RCPTMAX is the accepted
// recipient limit and MAILMAX the transaction limit of a session. Both
// count conservatively: the server refuses by accepted recipients and by
// DATA attempts, which a client counting every RCPT and MAIL never
// exceeds. Values are capped at the six digits the syntax allows (§4).
// They are upper bounds, not promises: the error budget can refuse
// earlier, which RFC 9422 allows.
func limitsLine(rcpts, mails int) string {
	c := func(n int) string { return strconv.Itoa(min(max(n, 1), 999999)) }

	return "LIMITS RCPTMAX=" + c(rcpts) + " MAILMAX=" + c(mails)
}

func (s *session) cmdMail(cmd Command) error {
	if s.hello == "" || s.inMail {
		return s.refuse(replySequence, true)
	}

	if s.messages >= s.cfg.MaxMessages {
		return s.closeWith(replyLimit, ErrSessionLimit)
	}

	if s.nonProgress() {
		return s.closeWith(replyLimit, ErrSessionLimit)
	}

	// MAIL was counted as non-progress above.
	if !cmd.HasArg {
		return s.refuse(replySyntax, false)
	}

	if s.requireAuth() {
		return s.refuse(replyAuthRequired, false)
	}

	from, err := ParseMailFrom(s.pathArg(cmd.Arg, "FROM:"), MailOptions{SMTPUTF8Offered: s.offersSMTPUTF8()})
	if err != nil {
		return s.refuse(addressReply(err, replySenderSyntax), false)
	}

	if rp, ok := s.checkMailParams(from.Params); !ok {
		return s.refuse(rp, false)
	}

	from.Forwarded = s.forward

	rp, err := s.call(func() Reply { return s.h.Mail(s.ctx, from) })
	if err != nil {
		return err
	}

	if !validClass(rp, false) {
		return s.closeWith(replyUnavailable, ErrHandlerReply)
	}

	if rp.Code == 0 {
		rp = replyMailOK
	}

	if rp.Code/100 == 2 {
		s.inMail, s.rcpts, s.utf8 = true, 0, from.SMTPUTF8
	}

	return s.answer(rp)
}

// pathArg returns the argument of MAIL or RCPT without the spaces between
// prefix and the path, where SpaceBeforePath tolerates them; the parsers
// stay strict.
func (s *session) pathArg(arg, prefix string) string {
	if !s.cfg.SpaceBeforePath {
		return arg
	}

	rest, ok := cutPrefixFold(arg, prefix)
	if !ok || !strings.HasPrefix(rest, " ") {
		return arg
	}

	if s.cfg.OnSpaceBeforePath != nil {
		s.cfg.OnSpaceBeforePath()
	}

	return prefix + strings.TrimLeft(rest, " ")
}

// checkMailParams accepts SIZE after EHLO (RFC 1870) and BODY when
// 8BITMIME is advertised (RFC 6152 §2).
func (s *session) checkMailParams(params []Param) (Reply, bool) {
	for _, p := range params {
		if rp, ok := s.checkMailParam(p); !ok {
			return rp, false
		}
	}

	return Reply{}, true
}

func (s *session) checkMailParam(p Param) (Reply, bool) {
	switch {
	case p.Keyword == "SIZE" && s.ext.Size:
		return s.checkSize(p)
	case p.Keyword == "AUTH" && s.ext.Auth:
		if !validAuthParam(p) {
			return replySyntax, false
		}
	case s.offersFlag(p.Keyword):
		// REQUIRETLS and SMTPUTF8 take no value (RFC 8689 §4.1, RFC
		// 6531 §3.4).
		if p.HasValue {
			return replySyntax, false
		}
	case (p.Keyword == "RET" || p.Keyword == "ENVID") && s.offersDSN():
		return dsnMailParam(p)
	case p.Keyword == "BODY" && s.cfg.EightBitMIME && s.extended:
		return bodyParam(p)
	default:
		return s.privateParam(p)
	}

	return Reply{}, true
}

// privateParam accepts the private MAIL parameter with a value; any other
// keyword is unknown.
func (s *session) privateParam(p Param) (Reply, bool) {
	if s.cfg.PrivateMailParam == "" || p.Keyword != s.cfg.PrivateMailParam || !s.extended {
		return replyParamUnknown, false
	}

	return replySyntax, p.HasValue
}

// bodyParam checks BODY (RFC 6152 §2).
func bodyParam(p Param) (Reply, bool) {
	v := strings.ToUpper(p.Value)
	if !p.HasValue || (v != "7BIT" && v != "8BITMIME") {
		return replySyntax, false
	}

	return Reply{}, true
}

// dsnMailParam checks RET and ENVID (RFC 3461 §4.3, §4.4).
func dsnMailParam(p Param) (Reply, bool) {
	valid := ValidEnvID
	if p.Keyword == "RET" {
		valid = ValidRet
	}

	if !p.HasValue || !valid(p.Value) {
		return replySyntax, false
	}

	return Reply{}, true
}

// offersDSN: the DSN extension (RFC 3461) in an EHLO or LHLO session.
// offersFlag reports an offered MAIL parameter without a value.
func (s *session) offersFlag(keyword string) bool {
	return (keyword == "REQUIRETLS" && s.offersRequireTLS()) || (keyword == "SMTPUTF8" && s.offersSMTPUTF8())
}

// offersSMTPUTF8 reports SMTPUTF8 in the extended hello; it needs
// 8BITMIME (RFC 6531 §3.1).
func (s *session) offersSMTPUTF8() bool {
	return s.cfg.SMTPUTF8 && s.cfg.EightBitMIME && s.extended
}

func (s *session) offersDSN() bool {
	return s.cfg.DSN && s.extended
}

// checkRcptParams accepts NOTIFY and ORCPT when the DSN extension is
// offered (RFC 3461 §4.1, §4.2); anything else is unknown.
func (s *session) checkRcptParams(params []Param) (Reply, bool) {
	for _, p := range params {
		switch {
		case p.Keyword == "NOTIFY" && s.offersDSN():
			if !p.HasValue || !ValidNotify(p.Value) {
				return replySyntax, false
			}
		case p.Keyword == "ORCPT" && s.offersDSN():
			if !p.HasValue || !ValidORCPT(p.Value) {
				return replySyntax, false
			}
		default:
			return replyParamUnknown, false
		}
	}

	return Reply{}, true
}

// offersRequireTLS: REQUIRETLS exists only inside TLS (RFC 8689 §4.1).
func (s *session) offersRequireTLS() bool {
	return s.cfg.RequireTLS && s.tls != nil
}

func (s *session) checkSize(p Param) (Reply, bool) {
	n, err := ParseSize(p.Value)
	if !p.HasValue || err != nil {
		return replySyntax, false
	}

	if n > uint64(s.cfg.MaxMessageBytes) { //nolint:gosec // positive, checked by withDefaults
		return replyTooLarge, false
	}

	return Reply{}, true
}

// addressReply maps a MAIL or RCPT parse error.
func addressReply(err error, syntax Reply) Reply {
	switch KindOf(err) {
	case KindNonASCII, KindSMTPUTF8Required:
		return replyNonASCII
	case KindSMTPUTF8NotOffered:
		return replyParamUnknown
	case KindDuplicateParameter, KindUnexpectedArgument:
		return replySyntax
	default:
		return syntax
	}
}

// rcptOverflow answers a RCPT beyond the recipient budget with 452;
// a client that ignores it is cut off too.
func (s *session) rcptOverflow() error {
	s.overflow++
	if s.overflow > recipientOvershoot {
		return s.closeWith(replyLimit, ErrSessionLimit)
	}

	if err := s.errorDelay(); err != nil {
		return err
	}

	return s.send(replyTooMany)
}

func (s *session) cmdRcpt(cmd Command) error {
	// The recipient limit (RFC 5321 §4.5.3.1.10) and an exhausted error
	// budget in a transaction that already has recipients answer 452
	// without charging a budget, so the accepted part can still be sent;
	// it comes first, so a refusing gate cannot turn it into errors that
	// close the session.
	if s.inMail && (s.rcpts >= s.cfg.MaxRecipients || (s.rcpts > 0 && s.errors >= s.cfg.MaxErrors)) {
		return s.rcptOverflow()
	}

	// Every other RCPT command is charged, before its syntax and
	// sequence.
	if done, err := s.gated("RCPT", true); done {
		return err
	}

	if !s.inMail {
		return s.refuse(replySequence, true)
	}

	if !cmd.HasArg {
		return s.refuse(replySyntax, true)
	}

	to, err := ParseRcptTo(s.pathArg(cmd.Arg, "TO:"), RcptOptions{SMTPUTF8: s.utf8})
	if err != nil {
		return s.refuse(addressReply(err, replyRcptSyntax), true)
	}

	if rp, ok := s.checkRcptParams(to.Params); !ok {
		return s.refuse(rp, true)
	}

	rp, err := s.call(func() Reply { return s.h.Rcpt(s.ctx, to) })
	if err != nil {
		return err
	}

	if !validClass(rp, false) {
		return s.closeWith(replyUnavailable, ErrHandlerReply)
	}

	if rp.Code == 0 {
		rp = replyRcptOK
	}

	if rp.Code/100 == 2 {
		s.rcpts++
	}

	return s.answer(rp)
}

func (s *session) cmdData(cmd Command) error {
	// DATA ends a pipelined group (RFC 2920 §3.1): octets after it, before
	// 354, are content sent too early and never commands. This check is
	// best effort; the strict terminator rule is the real defence.
	if s.r.Buffered() > 0 {
		return s.closeWith(replyUnavailable, ErrPipelinedData)
	}

	if err := NoArgument(cmd); err != nil {
		return s.refuse(replySyntax, true)
	}

	if !s.inMail || s.rcpts == 0 || s.contentLost {
		return s.refuse(replySequence, true)
	}

	rp, err := s.call(func() Reply { return s.h.DataStart(s.ctx) })
	if err != nil {
		return err
	}

	if !validClass(rp, true) {
		return s.closeWith(replyUnavailable, ErrHandlerReply)
	}

	if rp.Code != 0 && rp.Code != 354 {
		s.endTransaction()

		return s.answer(rp)
	}

	if err := s.errorDelay(); err != nil {
		return err
	}

	if err := s.sendNow(replyDataContinue); err != nil {
		return err
	}

	dr, err := s.r.DataReader(DataOptions{MaxSize: s.cfg.MaxMessageBytes, MaxLineLength: s.cfg.MaxDataLine, DiscardBudget: s.cfg.DataDiscard})
	if err != nil {
		return err
	}

	return s.receive(dr)
}

// body is the reader handed to Handler.Data. It arms the DATA deadline for
// every read and records what the handler observed.
type body struct {
	s       *session
	dr      content
	sawEOF  bool
	syncErr error
	active  time.Duration // time spent waiting in reads
}

// allowance is the read time left before the content falls below the
// minimum rate, and whether a rate applies.
func (b *body) allowance() (time.Duration, bool) {
	rate := b.s.cfg.MinDataRate
	if rate <= 0 {
		return 0, false
	}

	earned := time.Duration(float64(b.dr.N()) / float64(rate) * float64(time.Second))

	return max(b.s.cfg.ProgressGrace, earned) - b.active, true
}

func (b *body) Read(p []byte) (int, error) {
	for {
		// Between two chunks the source returns without content.
		if n, err := b.read(p); n > 0 || err != nil || len(p) == 0 {
			return n, err
		}
	}
}

func (b *body) read(p []byte) (int, error) {
	// After the terminator nothing more is read: a read past io.EOF must
	// not turn a complete message into a failure.
	if b.sawEOF {
		return 0, io.EOF
	}

	if b.syncErr != nil {
		return 0, b.syncErr
	}

	wait, paced := b.s.cfg.DataTimeout, false

	if left, ok := b.allowance(); ok {
		if left <= 0 {
			b.syncErr = ErrSlowData

			return 0, b.syncErr
		}

		// Paced only when the allowance ends before the session does,
		// so a session timeout is not reported as slow content.
		if left < wait && b.s.cfg.Now().Add(left).Before(b.s.end) {
			wait, paced = left, true
			b.s.paceEnd = b.s.cfg.Now().Add(left)
		}
	}

	defer func() { b.s.paceEnd = time.Time{} }()

	if err := b.s.readDeadline(wait); err != nil {
		b.syncErr = err

		return 0, err
	}

	start := b.s.cfg.Now()
	n, err := b.dr.Read(p)
	b.active += b.s.cfg.Now().Sub(start)

	switch {
	case err != nil && paced && errors.Is(err, os.ErrDeadlineExceeded):
		// The read ran out of the rate's allowance, not of DataTimeout.
		b.syncErr = ErrSlowData
		err = b.syncErr
	case err == nil:
	case errors.Is(err, io.EOF):
		b.sawEOF = true
	case !b.dr.Terminated():
		// Recoverable errors leave the framing in step.
		b.syncErr = err
	}

	return n, err
}

// receive runs Handler.Data and sends its outcome. An unknown outcome closes
// the session without a reply, so a published message is never refused.
func (s *session) receive(dr content) error {
	b := &body{s: s, dr: dr}

	res, err := s.callData(b)
	if err != nil {
		return err
	}

	handlerSawEOF := b.sawEOF

	// An abandoned message was never complete: whatever the handler says,
	// the client gets the answer to its command.
	if c, ok := dr.(*chunkSource); ok && c.next != nil {
		return s.abandon(*c.next)
	}

	if res.Close {
		return ErrHandlerClosed
	}

	if !dr.Terminated() && b.syncErr == nil {
		dr.drain(b)

		if c, ok := dr.(*chunkSource); ok && !c.synced {
			b.syncErr = c.err
		}
	}

	positive := anyPositive(res.Replies)
	if positive && !handlerSawEOF {
		// Accepted without the complete content: the outcome is unknown.
		return ErrHandlerReply
	}

	replies, err := s.dataReplies(b, res)
	if err != nil {
		return err
	}

	s.endTransaction()

	if positive {
		s.idle, s.errors = 0, 0
	}

	if err := s.sendSet(replies); err != nil {
		return err
	}

	if b.syncErr != nil {
		// A content error exhausted the discard budget: one final reply,
		// then close (see DataOptions.DiscardBudget).
		return s.closeNow(ErrSessionLimit)
	}

	return nil
}

// sendSet sends every reply of a DATA outcome verbatim: one per accepted
// LMTP recipient, never cut short by a budget or a 421 (RFC 2033 §4.2). A
// budget exceeded here closes at the next command.
func (s *session) sendSet(replies []Reply) error {
	closing := false

	for _, rp := range replies {
		if rp.Code >= 400 {
			s.errors++
		}

		closing = closing || rp.Code == 421

		if err := s.send(rp); err != nil {
			return err
		}
	}

	if closing {
		return s.closeNow(ErrHandlerClosed)
	}

	if s.errors > s.cfg.MaxErrors {
		s.closing = true
	}

	return nil
}

// dataReplies validates the handler's replies or replaces them with the
// content error.
func (s *session) dataReplies(b *body, res DataResult) ([]Reply, error) {
	n := 1
	if s.cfg.LMTP {
		n = s.rcpts
	}

	want := n
	if !b.dr.final() {
		want = 1
	}

	if b.syncErr != nil {
		kind := b.dr.ContentError()
		if KindOf(b.syncErr) != KindDiscardExhausted || kind == KindUnknown {
			return nil, s.dataSyncLost(b.syncErr)
		}

		return repeat(contentReply(kind), want), nil
	}

	if kind := b.dr.ContentError(); kind != KindUnknown {
		return repeat(contentReply(kind), want), nil
	}

	if len(res.Replies) != n {
		return nil, ErrHandlerReply
	}

	for _, rp := range res.Replies {
		if rp.Code == 0 || rp.Code/100 == 3 || rp.Code/100 == 1 {
			return nil, ErrHandlerReply
		}

		// Check the whole set before writing any of it: a reply that
		// cannot be encoded must not turn into a refusal after another
		// recipient was accepted.
		if !s.enhanced {
			rp.Enhanced = EnhancedCode{}
		}

		if _, err := rp.Encode(io.Discard); err != nil {
			return nil, ErrHandlerReply
		}
	}

	return res.Replies[:want], nil
}

func (s *session) dataSyncLost(err error) error {
	switch {
	case s.closingWrite:
		return err // the 421 is out
	case errors.Is(err, ErrShutdown):
		return s.closeWith(replyUnavailable, ErrShutdown)
	case errors.Is(err, ErrSlowData):
		return s.closeWith(replySlowData, ErrSlowData)
	case errors.Is(err, os.ErrDeadlineExceeded):
		return s.timeout()
	default:
		return err
	}
}

func contentReply(kind Kind) Reply {
	if kind == KindMessageTooLarge {
		return replyTooLarge
	}

	return replyMalformed
}

func repeat(rp Reply, n int) []Reply {
	out := make([]Reply, n)
	for i := range out {
		out[i] = rp
	}

	return out
}

func anyPositive(replies []Reply) bool {
	for _, rp := range replies {
		if rp.Code/100 == 2 {
			return true
		}
	}

	return false
}

func (s *session) endTransaction() {
	s.messages++
	s.reset()
}

// Reasons a ResetObserver hears: a transaction discarded by RSET, by a new
// hello or at the end of the session. ResetTLS stays for completeness:
// STARTTLS inside a transaction is refused with 503, so it cannot occur.
// The end of a DATA transaction is not a reset.
const (
	ResetRSET       = "rset"
	ResetHello      = "hello"
	ResetTLS        = "starttls"
	ResetSessionEnd = "session_end"
)

// ResetObserver is an optional Handler extension: ResetStarting is told
// why an open transaction is about to be discarded, before Reset.
type ResetObserver interface {
	ResetStarting(ctx context.Context, reason string)
}

// resetFor tells a ResetObserver the reason, then resets.
func (s *session) resetFor(reason string) {
	if o, ok := s.h.(ResetObserver); ok {
		func() {
			defer func() {
				if v := recover(); v != nil {
					s.panicked(v)
				}
			}()

			o.ResetStarting(s.ctx, reason)
		}()
	}

	s.reset()
}

// reset ends the transaction. A panic in Handler.Reset is reported; the
// session state is already clean, and writing a reply here could break the
// order of replies.
func (s *session) reset() {
	s.inMail, s.rcpts, s.overflow, s.forward, s.contentLost = false, 0, 0, nil, false

	defer func() {
		if v := recover(); v != nil {
			s.panicked(v)
		}
	}()

	s.h.Reset(s.ctx)
}

// CommandGate is implemented by a Handler that charges commands to a
// budget shared across sessions, such as per-client admission limits.
// Gate runs for AUTH and RCPT before the server parses or runs them, so
// malformed, out-of-sequence and failed attempts count as well. It
// returns the zero Reply to go on, or a temporary (4xx) reply that
// refuses the command at its own reply boundary.
type CommandGate interface {
	Gate(ctx context.Context, verb string) Reply
}

// gated runs gate for verb; done is true when the command ends here,
// refused with its reply or with the session closed. idle counts the
// refusal as a non-progress command, for a caller that has not counted
// the command already.
func (s *session) gated(verb string, idle bool) (bool, error) {
	rp, refused, err := s.gate(verb)
	if err != nil {
		return true, err
	}

	if !refused {
		return false, nil
	}

	return true, s.refuse(rp, idle)
}

// gate asks a CommandGate about verb; refused is true with the reply to
// send. A reply that is not temporary closes the session.
func (s *session) gate(verb string) (Reply, bool, error) {
	g, ok := s.h.(CommandGate)
	if !ok {
		return Reply{}, false, nil
	}

	rp, err := s.call(func() Reply { return g.Gate(s.ctx, verb) })
	if err != nil || rp.Code == 0 {
		return rp, false, err
	}

	if rp.Code < 400 || rp.Code > 499 {
		return rp, false, s.closeWith(replyUnavailable, ErrHandlerReply)
	}

	return rp, true, nil
}

// call runs a handler method and converts a panic into a closed session.
func (s *session) call(f func() Reply) (rp Reply, err error) {
	defer func() {
		if v := recover(); v != nil {
			s.panicked(v)

			err = s.closeWith(replyUnavailable, ErrHandlerPanic)
		}
	}()

	return f(), nil
}

// callData runs Handler.Data. A panic there closes without a reply: the
// handler may have published the message.
func (s *session) callData(b *body) (res DataResult, err error) {
	defer func() {
		if v := recover(); v != nil {
			s.panicked(v)

			err = ErrHandlerPanic
		}
	}()

	return s.h.Data(s.ctx, b), nil
}

func (s *session) panicked(v any) {
	if s.cfg.OnPanic != nil {
		s.cfg.OnPanic(v)
	}
}

// refuse sends a negative reply generated by the session and applies the
// error and non-progress budgets.
func (s *session) refuse(rp Reply, idle bool) error {
	if idle && s.nonProgress() {
		return s.closeWith(replyLimit, ErrSessionLimit)
	}

	return s.answer(rp)
}

func (s *session) idleReply(rp Reply) error {
	if s.nonProgress() {
		return s.closeWith(replyLimit, ErrSessionLimit)
	}

	return s.answer(rp)
}

// nonProgress counts a command that does not complete a message.
func (s *session) nonProgress() bool {
	s.idle++

	return s.idle > s.cfg.MaxNonProgress
}

// answer sends a final reply, counts failures and closes after 421.
func (s *session) answer(rp Reply) error {
	if rp.Code >= 400 {
		s.errors++
		if s.errors > s.cfg.MaxErrors && rp.Code != 421 {
			return s.closeWith(replyLimit, ErrSessionLimit)
		}
	}

	if err := s.errorDelay(); err != nil {
		return err
	}

	if rp.Code == 421 {
		return s.closeWith(rp, ErrHandlerClosed)
	}

	return s.send(rp)
}

// errorDelay waits ErrorDelay before a command reply once
// ErrorDelayAfter commands have failed, sending what is buffered first so
// a pipelining client does not wait for earlier replies too. A stop or
// the session's end cuts it short and closes with its 421 instead of the
// reply, so no 354 invites content the session can no longer take.
func (s *session) errorDelay() error {
	if s.cfg.ErrorDelay <= 0 || s.errors < s.cfg.ErrorDelayAfter {
		return nil
	}

	if err := s.flush(); err != nil {
		return err
	}

	if d := min(s.cfg.ErrorDelay, s.end.Sub(s.cfg.Now())); d > 0 {
		t := time.NewTimer(d)
		defer t.Stop()

		select {
		case <-t.C:
		case <-s.ctx.Done():
		}
	}

	if s.ctx.Err() != nil || !s.cfg.Now().Before(s.end) {
		return s.timeout()
	}

	return nil
}

func (s *session) send(rp Reply) error {
	if !s.enhanced {
		rp.Enhanced = EnhancedCode{}
	}

	if _, err := rp.Encode(s.w); err != nil {
		if KindOf(err) == KindIO {
			return err
		}

		// An invalid handler reply: nothing was written.
		return s.closeWith(replyUnavailable, ErrHandlerReply)
	}

	s.observe(rp)

	s.pending++
	if s.pending >= s.cfg.MaxPipelined {
		return s.flush()
	}

	return nil
}

func (s *session) sendNow(rp Reply) error {
	if err := s.send(rp); err != nil {
		return err
	}

	return s.flush()
}

func (s *session) flush() error {
	s.pending = 0

	if s.w.Buffered() == 0 {
		return nil
	}

	if err := s.w.Flush(); err != nil {
		return writeFailure(err)
	}

	return nil
}

// closeWith sends a final 421-class reply and ends the session with reason.
func (s *session) closeWith(rp Reply, reason error) error {
	if !s.enhanced {
		rp.Enhanced = EnhancedCode{}
	}

	s.closingWrite = true

	if _, err := rp.Encode(s.w); err == nil {
		s.observe(rp)

		_ = s.w.Flush()
	}

	return reason
}

func (s *session) closeNow(reason error) error {
	s.closingWrite = true
	_ = s.w.Flush()

	return reason
}

// plain drops the enhanced code: replies to EHLO, HELO and LHLO carry none
// (RFC 2034 §4).
func plain(rp Reply) Reply {
	rp.Enhanced = EnhancedCode{}

	return rp
}

// validClass accepts the reply classes a handler may return: a zero
// reply, 2xx, 4xx or 5xx, and for DataStart a zero reply, 354, 4xx or 5xx.
func validClass(rp Reply, dataStart bool) bool {
	switch {
	case rp.Code == 0:
		return true
	case dataStart:
		return rp.Code == 354 || rp.Code/100 == 4 || rp.Code/100 == 5
	default:
		return rp.Code/100 == 2 || rp.Code/100 == 4 || rp.Code/100 == 5
	}
}

// validHelloName accepts a domain (RFC 5321 §4.1.2) or an address literal.
// The name is only reported; it is never trusted.
func validHelloName(name string) bool {
	if len(name) == 0 || len(name) > MaxDomain {
		return false
	}

	if name[0] == '[' {
		return validLiteral(name)
	}

	for label := range strings.SplitSeq(name, ".") {
		if !validLabel(label) {
			return false
		}
	}

	return true
}

func validLiteral(name string) bool {
	if len(name) < 3 || name[len(name)-1] != ']' {
		return false
	}

	for i := 1; i < len(name)-1; i++ {
		c := name[i]
		if c <= ' ' || c > '~' || c == '[' || c == ']' || c == '\\' {
			return false
		}
	}

	return true
}

func validLabel(label string) bool {
	if label == "" || len(label) > 63 {
		return false
	}

	for i := range len(label) {
		c := label[i]
		if !isAlpha(c) && (c < '0' || c > '9') && c != '-' && c != '_' {
			return false
		}
	}

	return true
}

// observe reports a reply about to be written to OnReply.
func (s *session) observe(rp Reply) {
	if s.cfg.OnReply == nil {
		return
	}

	verb := s.verb
	if verb == "" {
		verb = "CONNECT"
	}

	now := time.Now()
	s.cfg.OnReply(Answered{Verb: verb, Arg: s.arg, Reply: rp, Took: now.Sub(s.since)})
	s.since = now
}
