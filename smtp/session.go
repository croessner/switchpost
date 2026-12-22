package smtp

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"time"
)

// Session is one client connection for one transaction after another. The
// first Send opens it with the greeting, the hello, STARTTLS and the login;
// between two Sends the caller asks Reusable and calls Reset. What the
// connection was opened for, its peer, TLS policy, EHLO name and login, does
// not change: only the caller knows whether the next message fits it. A
// Session is not safe for concurrent use and does not close its connection.
type Session struct{ c *client }

// ErrStaleSession reports that the connection does not take another transaction.
var ErrStaleSession = errors.New("smtp: the session takes no further transaction")

// NewSession returns a session on conn, which has read nothing yet.
func (c ClientConfig) NewSession(conn Conn) *Session {
	cl := &client{cfg: c.withDefaults(), ctx: context.Background(), conn: conn, r: NewReader(conn, 0), synced: true, idx: -1, since: time.Now()}
	cl.w = bufio.NewWriter(deadlineWriter{cl})

	return &Session{c: cl}
}

// Send runs one transaction as ClientConfig.Send does, without QUIT.
func (s *Session) Send(ctx context.Context, env Envelope, content io.Reader, hooks Hooks) Result {
	return s.send(ctx, env, content, hooks, false)
}

func (s *Session) send(ctx context.Context, env Envelope, content io.Reader, hooks Hooks, quit bool) Result {
	c := s.c
	c.hooks, c.committed = hooks, false
	c.res = Result{TLS: c.res.TLS, OriginUnsent: c.viewUnsent, Recipients: make([]RecipientResult, len(env.To)), RcptWritten: make([]bool, len(env.To))}

	stop, end := c.watch(ctx)
	defer end()

	if len(env.To) == 0 {
		return c.res
	}

	accepted, ok := c.envelope(env)
	if ok && len(accepted) > 0 && hooks.BeforeData != nil && hooks.BeforeData(accepted) != nil {
		c.hookDefer(PhaseData, accepted)

		ok = false
	}

	if ok && len(accepted) > 0 {
		c.data(content, accepted, hooks, stop)
	}

	if quit {
		c.quit()
	}

	return c.res
}

// watch lets a cancellation of ctx interrupt the connection. stop reports,
// once and for every later call, whether the cancellation was stopped
// before it ran; end returns only when it no longer touches the connection,
// which is not used again after one.
func (c *client) watch(ctx context.Context) (stop func() bool, end func()) {
	c.ctx = ctx
	conn, done := c.conn, make(chan struct{})

	stop = sync.OnceValue(context.AfterFunc(ctx, func() {
		defer close(done)

		past := time.Unix(1, 0)
		_ = conn.SetReadDeadline(past)
		_ = conn.SetWriteDeadline(past)
	}))

	return stop, func() {
		if !stop() {
			<-done

			c.synced = false
		}

		c.hooks = Hooks{}
	}
}

// Reusable reports whether the session may take another transaction: it
// was opened in full, every reply arrived in order, the peer announced no
// end, and its MAILMAX (RFC 9422 §4.1) is not reached.
func (s *Session) Reusable() bool {
	c := s.c

	return c.ready && c.synced && !c.closing && c.r.Buffered() == 0 && (c.ext.mailMax == 0 || c.mails < c.ext.mailMax)
}

// Mails is the number of MAIL commands sent, refused ones included.
func (s *Session) Mails() int { return s.c.mails }

// quietTime is how long Reset listens for octets no command asked for.
const quietTime = time.Millisecond

// Reset prepares the session for the next Send. It fails when the peer
// closed the connection or sent anything meanwhile, since a stray reply
// would answer the next command, and when RSET is not answered with 250;
// nothing of a message was sent then, and the caller opens another
// connection.
func (s *Session) Reset(ctx context.Context) error {
	c := s.c
	if !s.Reusable() {
		return ErrStaleSession
	}

	c.committed = false

	_, end := c.watch(ctx)
	defer end()

	if err := c.conn.SetReadDeadline(time.Now().Add(quietTime)); err != nil {
		return c.stale(err)
	}

	if _, err := c.r.br.Peek(1); !errors.Is(err, os.ErrDeadlineExceeded) {
		return c.stale(err)
	}

	rp, err := c.command("RSET", "", c.cfg.ResetTimeout, c.ext.enhanced)
	if err != nil {
		return c.stale(err)
	}

	if rp.Code != 250 {
		return c.stale(fmt.Errorf("RSET answered with %d", rp.Code))
	}

	if c.r.Buffered() > 0 {
		return c.stale(nil)
	}

	return nil
}

func (c *client) stale(err error) error {
	c.ready = false

	if err == nil {
		err = errors.New("the peer sent something unasked")
	}

	return fmt.Errorf("%w: %w", ErrStaleSession, err)
}

// Quit ends an intact session with QUIT and waits for its reply within the
// quit timeout; a broken one, or one never opened, just ends.
func (s *Session) Quit(ctx context.Context) {
	c := s.c
	if c.r.Offset() == 0 || c.closing {
		return
	}

	c.committed = false

	_, end := c.watch(ctx)
	defer end()

	c.quit()

	c.ready = false
}
