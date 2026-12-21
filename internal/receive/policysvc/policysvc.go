// Package policysvc is a client of the Postfix SMTP access policy
// delegation protocol (https://www.postfix.org/SMTPD_POLICY_README.html):
// name=value lines ending with an empty line, answered by one action.
package policysvc

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/croessner/switchpost/internal/lookup"
)

// Attr is one request attribute.
type Attr struct{ Name, Value string }

// Actions of a reply. Every other action is a contract error.
const (
	OK            = "ok"
	Dunno         = "dunno"
	Reject        = "reject"
	Defer         = "defer"
	DeferIfPermit = "defer_if_permit"
	DeferIfReject = "defer_if_reject"
	Prepend       = "prepend" // Text holds the header
)

// Reply is a parsed action. Code is the numeric reply code of a "4NN" or
// "5NN" action (then Action is defer or reject), zero otherwise. Text is
// the service's text; callers decide whether any of it is shown.
type Reply struct {
	Action string
	Code   int
	Text   string
}

// Errors of a query. ErrContract marks a reply that breaks the protocol
// or names an action outside the supported set.
var (
	ErrContract = errors.New("policy service contract")
	errNoReply  = errors.New("connection ended before the reply")
)

// Config is one policy.services entry.
type Config struct {
	// Network is "unix" or "tcp".
	Network, Address string
	// Control, when set, checks each connection's address before it is
	// made (net.Dialer.Control).
	Control func(network, address string, c syscall.RawConn) error
	// Timeout covers connecting, writing and reading one complete query.
	Timeout, ConnectTimeout time.Duration
	IdleTimeout, MaxAge     time.Duration
	// MaxReply bounds the reply in bytes, attribute lines included.
	MaxReply int
}

// Client keeps idle connections; each carries one query at a time and a
// connection whose query failed in any way is discarded, so a late reply
// never answers a later query.
type Client struct {
	cfg  Config
	dial func(ctx context.Context, network, address string) (net.Conn, error)

	mu     sync.Mutex
	idle   []*conn
	closed bool // Close ran; a returning connection is closed, not pooled
}

type conn struct {
	c       net.Conn
	r       *bufio.Reader
	created time.Time
	used    time.Time
}

// New returns a client; it connects on the first query.
func New(cfg Config) *Client {
	d := &net.Dialer{Control: cfg.Control}

	return &Client{cfg: cfg, dial: d.DialContext}
}

// Close closes the idle connections.
func (c *Client) Close() {
	c.mu.Lock()
	c.closed = true
	idle := c.idle
	c.idle = nil
	c.mu.Unlock()

	for _, x := range idle {
		_ = x.c.Close()
	}
}

// Query sends attrs and returns the action. A value with a control
// character is sent with that character replaced by '?', so no value can
// end a line or the request early.
func (c *Client) Query(ctx context.Context, attrs []Attr) (Reply, error) {
	if c.cfg.Timeout > 0 {
		var cancel context.CancelFunc

		ctx, cancel = context.WithTimeout(ctx, c.cfg.Timeout)
		defer cancel()
	}

	req := encode(attrs)

	rp, retry, err := c.attempt(ctx, req)
	if retry {
		// A pooled connection the peer had closed: one retry on a fresh
		// connection within the same deadline, never after reply bytes.
		rp, _, err = c.attempt(ctx, req)
	}

	return rp, err
}

func encode(attrs []Attr) []byte {
	var b bytes.Buffer

	for _, a := range attrs {
		b.WriteString(a.Name)
		b.WriteByte('=')
		b.WriteString(strings.Map(func(r rune) rune {
			if r < 0x20 || r == 0x7f {
				return '?'
			}

			return r
		}, a.Value))
		b.WriteByte('\n')
	}

	b.WriteByte('\n')

	return b.Bytes()
}

func (c *Client) attempt(ctx context.Context, req []byte) (Reply, bool, error) {
	x, reused, err := c.get(ctx)
	if err != nil {
		return Reply{}, false, fmt.Errorf("connect: %w", err)
	}

	rp, clean, err := c.exchange(ctx, x, req)
	if err != nil {
		_ = x.c.Close()

		return Reply{}, reused && errors.Is(err, errNoReply) && ctx.Err() == nil, err
	}

	if !clean {
		_ = x.c.Close()

		return rp, false, nil
	}

	x.used = time.Now()
	c.put(x)

	return rp, false, nil
}

func (c *Client) get(ctx context.Context) (*conn, bool, error) {
	if x := c.pooled(); x != nil {
		return x, true, nil
	}

	dctx := ctx

	if c.cfg.ConnectTimeout > 0 {
		var cancel context.CancelFunc

		dctx, cancel = context.WithTimeout(ctx, c.cfg.ConnectTimeout)
		defer cancel()
	}

	nc, err := c.dial(dctx, c.cfg.Network, c.cfg.Address)
	if err != nil {
		return nil, false, err
	}

	now := time.Now()

	return &conn{c: nc, r: bufio.NewReaderSize(nc, max(c.cfg.MaxReply, 512)), created: now, used: now}, false, nil
}

// pooled prunes idle connections past their idle timeout or maximum age
// and returns the newest live one, if any.
func (c *Client) pooled() *conn {
	now := time.Now()

	c.mu.Lock()

	var stale []*conn

	live := c.idle[:0]
	for _, x := range c.idle {
		if (c.cfg.IdleTimeout > 0 && now.Sub(x.used) >= c.cfg.IdleTimeout) || (c.cfg.MaxAge > 0 && now.Sub(x.created) >= c.cfg.MaxAge) {
			stale = append(stale, x)

			continue
		}

		live = append(live, x)
	}

	c.idle = live

	var x *conn
	if n := len(c.idle); n > 0 {
		x, c.idle = c.idle[n-1], c.idle[:n-1]
	}
	c.mu.Unlock()

	for _, s := range stale {
		_ = s.c.Close()
	}

	if x != nil && !lookup.Idle(x.c, x.r) {
		_ = x.c.Close()

		return c.pooled()
	}

	return x
}

func (c *Client) put(x *conn) {
	c.mu.Lock()
	closed := c.closed

	if !closed {
		c.idle = append(c.idle, x)
	}
	c.mu.Unlock()

	if closed {
		_ = x.c.Close()
	}
}

// exchange writes one request and reads its reply; a cancelled context
// interrupts a blocked read or write. clean is false when the connection
// must not be pooled: a cancellation raced the reply.
func (c *Client) exchange(ctx context.Context, x *conn, req []byte) (Reply, bool, error) {
	stop := context.AfterFunc(ctx, func() { _ = x.c.SetDeadline(time.Unix(1, 0)) })

	if end, ok := ctx.Deadline(); ok {
		if err := x.c.SetDeadline(end); err != nil {
			stop()

			return Reply{}, false, err
		}
	}

	rp, err := c.roundTrip(x, req)
	stopped := stop()

	if err != nil {
		// Every connection deadline comes from ctx, so a deadline error is
		// the query's timeout even before ctx itself reports it.
		if errors.Is(err, os.ErrDeadlineExceeded) && !errors.Is(err, context.DeadlineExceeded) {
			err = fmt.Errorf("%w: %w", context.DeadlineExceeded, err)
		}

		return Reply{}, false, err
	}

	if x.r.Buffered() > 0 {
		return Reply{}, false, fmt.Errorf("%w: bytes after the reply", ErrContract)
	}

	return rp, stopped && x.c.SetDeadline(time.Time{}) == nil, nil
}

func (c *Client) roundTrip(x *conn, req []byte) (Reply, error) {
	if _, err := x.c.Write(req); err != nil {
		if errors.Is(err, syscall.EPIPE) || errors.Is(err, syscall.ECONNRESET) {
			return Reply{}, fmt.Errorf("%w: %w", errNoReply, err)
		}

		return Reply{}, err
	}

	if _, err := x.r.Peek(1); err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, syscall.ECONNRESET) {
			return Reply{}, fmt.Errorf("%w: %w", errNoReply, err)
		}

		return Reply{}, err
	}

	return readReply(x.r, c.cfg.MaxReply)
}

// readReply reads attribute lines up to the empty line. Exactly one
// action is required; other attributes are ignored, as Postfix does.
func readReply(r *bufio.Reader, limit int) (Reply, error) {
	var (
		action string
		seen   bool
		total  int
	)

	for {
		line, err := r.ReadSlice('\n')
		total += len(line)

		switch {
		case total > limit:
			return Reply{}, fmt.Errorf("%w: reply exceeds %d bytes", ErrContract, limit)
		case errors.Is(err, bufio.ErrBufferFull):
			return Reply{}, fmt.Errorf("%w: line too long", ErrContract)
		case errors.Is(err, io.EOF):
			return Reply{}, fmt.Errorf("%w: reply ended early", ErrContract)
		case err != nil:
			return Reply{}, err
		}

		text := strings.TrimSuffix(string(line[:len(line)-1]), "\r")
		if text == "" {
			break
		}

		name, value, ok := strings.Cut(text, "=")
		if !ok {
			return Reply{}, fmt.Errorf("%w: line without '='", ErrContract)
		}

		if name == "action" {
			if seen {
				return Reply{}, fmt.Errorf("%w: more than one action", ErrContract)
			}

			action, seen = value, true
		}
	}

	if !seen {
		return Reply{}, fmt.Errorf("%w: no action", ErrContract)
	}

	return ParseAction(action)
}

// ParseAction parses an access(5) action as a policy service may return
// it: OK, DUNNO, REJECT, DEFER, DEFER_IF_PERMIT and DEFER_IF_REJECT with
// optional text, case-insensitive, or "4NN text" and "5NN text".
func ParseAction(s string) (Reply, error) {
	s = strings.TrimSpace(s)
	word, text := s, ""

	if i := strings.IndexAny(s, " \t"); i >= 0 {
		word, text = s[:i], strings.TrimSpace(s[i+1:])
	}

	switch strings.ToUpper(word) {
	case "OK":
		return Reply{Action: OK}, nil
	case "DUNNO":
		return Reply{Action: Dunno}, nil
	case "REJECT":
		return Reply{Action: Reject, Text: text}, nil
	case "DEFER":
		return Reply{Action: Defer, Text: text}, nil
	case "DEFER_IF_PERMIT":
		return Reply{Action: DeferIfPermit, Text: text}, nil
	case "DEFER_IF_REJECT":
		return Reply{Action: DeferIfReject, Text: text}, nil
	case "INFO", "WARN":
		// Log and continue (access(5)); the text is not kept.
		return Reply{Action: Dunno}, nil
	case "PREPEND":
		return Reply{Action: Prepend, Text: text}, nil
	}

	if code, err := strconv.Atoi(word); err == nil && len(word) == 3 {
		switch code / 100 {
		case 4:
			return Reply{Action: Defer, Code: code, Text: text}, nil
		case 5:
			return Reply{Action: Reject, Code: code, Text: text}, nil
		}
	}

	// Anything else (HOLD, DISCARD, REDIRECT, FILTER, BCC, a restriction
	// name or a 2NN code) is not supported here.
	return Reply{}, fmt.Errorf("%w: unsupported action", ErrContract)
}
