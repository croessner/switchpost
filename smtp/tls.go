package smtp

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"time"
)

// TLSObserver is implemented by a Handler that needs the TLS state of its
// session. TLSStarted is called after every successful handshake, implicit
// or after STARTTLS, before the next command. After STARTTLS the session
// has already discarded the hello and any transaction (RFC 3207 §4.2); the
// handler must discard what it learned before the handshake too.
type TLSObserver interface {
	TLSStarted(ctx context.Context, state tls.ConnectionState)
}

// TLSGate is an optional Handler extension: StartTLS decides a permitted
// STARTTLS before 220 is sent. A zero reply starts TLS; a 454 refuses it
// for now and the session continues in cleartext (RFC 3207 §4). Any
// other reply closes the session.
type TLSGate interface {
	StartTLS(ctx context.Context) Reply
}

// TLS session errors returned by Serve. None of them contains input.
var (
	// ErrPipelinedTLS: the client sent octets after STARTTLS before the
	// handshake. They were sent in plaintext and are never interpreted
	// (RFC 3207 §5, the command injection class of CVE-2011-0411).
	ErrPipelinedTLS = errors.New("smtp: client sent data after STARTTLS before the handshake")
	// ErrHandshake: the TLS handshake failed; the session ends without a
	// reply, since none can be sent safely.
	ErrHandshake = errors.New("smtp: TLS handshake failed")
	// ErrNotNetConn: TLS was configured for a connection that is not a
	// net.Conn.
	ErrNotNetConn = errors.New("smtp: TLS needs a net.Conn")
)

// maxHandshake is the default bound of a TLS handshake.
const maxHandshake = 30 * time.Second

var (
	replyTLSBegin    = Reply{Code: 220, Enhanced: EnhancedCode{2, 0, 0}, Lines: []string{"Ready to start TLS"}}
	replyTLSRequired = Reply{Code: 530, Enhanced: EnhancedCode{5, 7, 0}, Lines: []string{"Must issue a STARTTLS command first"}}
)

// offerTLS reports whether EHLO advertises STARTTLS.
func (s *session) offerTLS() bool {
	return s.cfg.TLS != nil && !s.cfg.LMTP && s.tls == nil
}

// needsTLS reports whether a known command must wait for STARTTLS:
// everything but NOOP, EHLO, HELO, STARTTLS and QUIT (RFC 3207 §4).
func (s *session) needsTLS(verb string) bool {
	if !s.cfg.TLSRequired || s.tls != nil {
		return false
	}

	switch verb {
	case "NOOP", "EHLO", "HELO", "LHLO", "STARTTLS", "QUIT":
		return false
	case "MAIL", "RCPT", "DATA", "BDAT", "AUTH", "RSET", "VRFY", "HELP", "EXPN", "XCLIENT", "XFORWARD":
		return true
	default:
		return false // unknown verbs keep their own reply
	}
}

func (s *session) cmdStartTLS(cmd Command) error {
	if !s.offerTLS() {
		return s.refuse(replyNotImplemented, true)
	}

	if err := NoArgument(cmd); err != nil {
		return s.refuse(replySyntax, true)
	}

	// After EHLO only, outside a transaction (RFC 3207 §4: a server may
	// refuse it there; a client never needs it).
	if !s.extended || s.inMail {
		return s.refuse(replySequence, true)
	}

	if s.nonProgress() {
		return s.closeWith(replyLimit, ErrSessionLimit)
	}

	// Octets after the command line were sent in plaintext: never execute
	// them, and do not start TLS over them.
	if s.r.Buffered() > 0 {
		return s.closeWith(replyUnavailable, ErrPipelinedTLS)
	}

	if g, ok := s.h.(TLSGate); ok {
		rp, err := s.call(func() Reply { return g.StartTLS(s.ctx) })

		switch {
		case err != nil:
			return err
		case rp.Code == 454:
			return s.answer(rp)
		case rp.Code != 0:
			return s.closeWith(replyUnavailable, ErrHandlerReply)
		}
	}

	if err := s.sendNow(replyTLSBegin); err != nil {
		return err
	}

	return s.handshake()
}

// handshake runs the server handshake on the session's connection within
// the command timeout and replaces the connection, the reader and every
// state learned before it.
func (s *session) handshake() error {
	nc, ok := s.conn.(net.Conn)
	if !ok {
		return ErrNotNetConn
	}

	// A silent client holds a slot no longer than the handshake bound.
	limit := min(s.cfg.CommandTimeout, s.cfg.HandshakeTimeout)

	if err := s.readDeadline(limit); err != nil {
		return err
	}

	if err := s.conn.SetWriteDeadline(s.cfg.Now().Add(limit)); err != nil {
		return writeFailure(err)
	}

	tc := tls.Server(nc, s.cfg.TLS)
	start := time.Now()
	err := tc.HandshakeContext(s.ctx)

	if s.cfg.OnHandshake != nil {
		s.cfg.OnHandshake(time.Since(start), err)
	}

	if err != nil {
		return errors.Join(ErrHandshake, handshakeCause(err))
	}

	state := tc.ConnectionState()
	s.conn = tc
	s.tls = &state
	s.r = NewReader(flushReader{s}, 0)
	s.w.Reset(serverWriter{s})

	// RFC 3207 §4.2: discard all knowledge obtained from the client.
	if s.inMail {
		s.resetFor(ResetTLS)
	}

	s.hello, s.extended, s.enhanced, s.ext = "", false, false, Extensions{}
	s.mechs, s.authenticated = nil, false

	if o, ok := s.h.(TLSObserver); ok {
		return s.tlsStarted(o, state)
	}

	return nil
}

// tlsStarted tells the handler; a panic closes the session, since the
// handler's state no longer matches the session's.
func (s *session) tlsStarted(o TLSObserver, state tls.ConnectionState) (err error) {
	defer func() {
		if v := recover(); v != nil {
			s.panicked(v)

			err = s.closeWith(replyUnavailable, ErrHandlerPanic)
		}
	}()

	o.TLSStarted(s.ctx, state)

	return nil
}

// handshakeCause keeps the kind of a handshake failure without the peer's
// octets: a timeout stays recognizable, everything else is generic.
func handshakeCause(err error) error {
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return ErrSessionTimeout
	}

	return nil
}
