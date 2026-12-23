package lookup

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"sync"
	"syscall"
	"time"
)

// SocketmapConfig is one `lookup.connections` entry of type socketmap.
type SocketmapConfig struct {
	// Network is "unix" or "tcp".
	Network, Address string
	// Control, when set, checks each connection's address before it is
	// made (net.Dialer.Control).
	Control func(network, address string, c syscall.RawConn) error
	// MaxQuery bounds the request payload: map name, space and key.
	MaxQuery int
	// MaxReply bounds the reply payload: status, space and data.
	MaxReply int
	// MaxDigits bounds the netstring length prefix.
	MaxDigits                                                int
	ConnectTimeout, WriteTimeout, ReadTimeout, LookupTimeout time.Duration
	IdleTimeout, MaxAge                                      time.Duration
}

// Socketmap is a client of the Postfix socketmap protocol
// (https://www.postfix.org/socketmap_table.5.html). Each connection
// carries one request at a time; a connection whose request failed in
// any way is discarded, so a late reply never answers a later request.
type Socketmap struct {
	cfg  SocketmapConfig
	dial func(ctx context.Context, network, address string) (net.Conn, error)
	now  func() time.Time // ages pooled connections; deadlines use the wall clock

	mu   sync.Mutex
	idle []*smConn
}

type smConn struct {
	c       net.Conn
	r       *bufio.Reader
	created time.Time // on the aging clock
	used    time.Time
	born    time.Time // on the wall clock, for the exchange deadline
}

// NewSocketmap returns a client; it connects on the first lookup.
func NewSocketmap(cfg SocketmapConfig) *Socketmap {
	d := &net.Dialer{Control: cfg.Control}

	return &Socketmap{cfg: cfg, dial: d.DialContext, now: time.Now}
}

// Map returns the named data set of this connection.
func (s *Socketmap) Map(name string) Map { return smMap{s: s, name: name} }

type smMap struct {
	s    *Socketmap
	name string
}

func (m smMap) Lookup(ctx context.Context, key string) Result { return m.s.Lookup(ctx, m.name, key) }

// Close closes the idle connections.
func (s *Socketmap) Close() {
	s.mu.Lock()
	idle := s.idle
	s.idle = nil
	s.mu.Unlock()

	for _, c := range idle {
		_ = c.c.Close()
	}
}

// Lookup queries key in the named map. The overall deadline is the
// earlier of ctx and LookupTimeout and covers connecting, writing and
// reading the complete reply.
func (s *Socketmap) Lookup(ctx context.Context, name, key string) Result {
	payload := len(name) + 1 + len(key)
	if payload > s.cfg.MaxQuery {
		return Result{Kind: Contract, Detail: fmt.Sprintf("query of %d bytes exceeds %d", payload, s.cfg.MaxQuery)}
	}

	if s.cfg.LookupTimeout > 0 {
		var cancel context.CancelFunc

		ctx, cancel = context.WithTimeout(ctx, s.cfg.LookupTimeout)
		defer cancel()
	}

	res, retry := s.attempt(ctx, name, key, false)
	if retry {
		// A pooled connection the peer had closed: one retry on a fresh
		// connection within the same deadline, never after reply bytes.
		res, _ = s.attempt(ctx, name, key, true)
	}

	return res
}

// attempt runs one exchange; retry reports a reused connection that
// failed before any reply byte arrived.
func (s *Socketmap) attempt(ctx context.Context, name, key string, fresh bool) (Result, bool) {
	c, reused, err := s.get(ctx, fresh)
	if err != nil {
		return failure(ctx, err, "connect"), false
	}

	res, clean, err := s.exchange(ctx, c, name, key)
	if err != nil {
		_ = c.c.Close()

		return failure(ctx, err, "exchange"), reused && errors.Is(err, errNoReply) && ctx.Err() == nil
	}

	if !clean {
		_ = c.c.Close()

		return res, false
	}

	c.used = s.now()
	s.put(c)

	return res, false
}

// errFrame marks a reply that breaks the netstring or socketmap framing;
// errNoReply a connection that ended before any reply byte.
var (
	errFrame   = errors.New("socketmap frame")
	errNoReply = errors.New("connection ended before the reply")
)

func failure(ctx context.Context, err error, stage string) Result {
	switch {
	case errors.Is(err, errFrame):
		return Result{Kind: Contract, Detail: err.Error()}
	case errors.Is(err, os.ErrDeadlineExceeded), errors.Is(err, context.DeadlineExceeded), ctx.Err() != nil:
		return Result{Kind: Timeout, Detail: stage + " deadline"}
	default:
		return Result{Kind: Unavailable, Detail: stage + ": " + err.Error()}
	}
}

func (s *Socketmap) get(ctx context.Context, fresh bool) (*smConn, bool, error) {
	if !fresh {
		if c := s.pooled(); c != nil {
			return c, true, nil
		}
	}

	dctx := ctx

	if s.cfg.ConnectTimeout > 0 {
		var cancel context.CancelFunc

		dctx, cancel = context.WithTimeout(ctx, s.cfg.ConnectTimeout)
		defer cancel()
	}

	nc, err := s.dial(dctx, s.cfg.Network, s.cfg.Address)
	if err != nil {
		return nil, false, err
	}

	now := s.now()

	return &smConn{c: nc, r: bufio.NewReader(nc), created: now, used: now, born: time.Now()}, false, nil
}

// pooled prunes every idle connection past its idle timeout or maximum
// age and returns the newest live one, if any.
func (s *Socketmap) pooled() *smConn {
	s.prune()

	s.mu.Lock()

	var c *smConn
	if n := len(s.idle); n > 0 {
		c, s.idle = s.idle[n-1], s.idle[:n-1]
	}
	s.mu.Unlock()

	if c != nil && !alive(c) {
		_ = c.c.Close()

		return s.pooled()
	}

	return c
}

// prune closes the idle connections past their idle timeout or maximum age.
func (s *Socketmap) prune() {
	now := s.now()

	s.mu.Lock()

	var stale []*smConn

	live := s.idle[:0]
	for _, c := range s.idle {
		if (s.cfg.IdleTimeout > 0 && now.Sub(c.used) >= s.cfg.IdleTimeout) || (s.cfg.MaxAge > 0 && now.Sub(c.created) >= s.cfg.MaxAge) {
			stale = append(stale, c)

			continue
		}

		live = append(live, c)
	}

	s.idle = live
	s.mu.Unlock()

	for _, x := range stale {
		_ = x.c.Close()
	}
}

func (s *Socketmap) put(c *smConn) {
	if s.cfg.MaxAge > 0 && s.now().Sub(c.created) >= s.cfg.MaxAge {
		_ = c.c.Close()

		return
	}

	s.mu.Lock()
	s.idle = append(s.idle, c)
	s.mu.Unlock()

	// Also a connection nobody asks for again ends with its idle time.
	if s.cfg.IdleTimeout > 0 {
		time.AfterFunc(s.cfg.IdleTimeout, s.prune)
	}
}

// deadline is the earliest of the overall deadline and now+d.
func deadline(ctx context.Context, now time.Time, d time.Duration) time.Time {
	end, ok := ctx.Deadline()
	if d > 0 && (!ok || now.Add(d).Before(end)) {
		return now.Add(d)
	}

	return end
}

// exchange writes one request and reads its reply. clean is false when
// the connection must not be pooled: bytes behind the reply, or a
// cancellation that raced the reply.
func (s *Socketmap) exchange(ctx context.Context, c *smConn, name, key string) (Result, bool, error) {
	// A cancelled context interrupts a blocked read or write.
	stop := context.AfterFunc(ctx, func() { _ = c.c.SetDeadline(time.Unix(1, 0)) })

	reply, err := s.roundTrip(ctx, c, name, key)

	stopped := stop()

	if err != nil {
		return Result{}, false, err
	}

	res, err := parseReply(reply)
	if err != nil {
		return Result{}, false, err
	}

	if c.r.Buffered() > 0 {
		return Result{Kind: Contract, Detail: "bytes after the reply"}, false, nil
	}

	return res, stopped && c.c.SetDeadline(time.Time{}) == nil, nil
}

func (s *Socketmap) roundTrip(ctx context.Context, c *smConn, name, key string) ([]byte, error) {
	// No phase outlives the connection's maximum age.
	limit := func(d time.Duration) time.Time {
		t := deadline(ctx, time.Now(), d)
		if s.cfg.MaxAge > 0 {
			if end := c.born.Add(s.cfg.MaxAge); t.IsZero() || end.Before(t) {
				return end
			}
		}

		return t
	}

	if err := c.c.SetWriteDeadline(limit(s.cfg.WriteTimeout)); err != nil {
		return nil, err
	}

	payload := name + " " + key
	if _, err := io.WriteString(c.c, strconv.Itoa(len(payload))+":"+payload+","); err != nil {
		if errors.Is(err, syscall.EPIPE) || errors.Is(err, syscall.ECONNRESET) {
			return nil, fmt.Errorf("%w: %w", errNoReply, err)
		}

		return nil, err
	}

	// Partial reads do not extend the read deadline.
	if err := c.c.SetReadDeadline(limit(s.cfg.ReadTimeout)); err != nil {
		return nil, err
	}

	if _, err := c.r.Peek(1); err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, syscall.ECONNRESET) {
			return nil, fmt.Errorf("%w: %w", errNoReply, err)
		}

		return nil, err
	}

	return readNetstring(c.r, s.cfg.MaxDigits, s.cfg.MaxReply)
}

// readNetstring reads one netstring, checking the digit count, overflow
// and the payload limit before it reserves the payload buffer.
func readNetstring(r *bufio.Reader, maxDigits, maxPayload int) ([]byte, error) {
	n, err := readLength(r, maxDigits, maxPayload)
	if err != nil {
		return nil, err
	}

	buf := make([]byte, n+1)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}

	if buf[n] != ',' {
		return nil, fmt.Errorf("%w: missing comma", errFrame)
	}

	return buf[:n], nil
}

// readLength reads the length prefix up to its colon.
func readLength(r *bufio.Reader, maxDigits, maxPayload int) (int, error) {
	n, digits := 0, 0

	for {
		b, err := r.ReadByte()
		if err != nil {
			return 0, err
		}

		switch {
		case b == ':' && digits > 0:
			return n, nil
		case b < '0' || b > '9':
			return 0, fmt.Errorf("%w: invalid length prefix", errFrame)
		case digits == 1 && n == 0:
			return 0, fmt.Errorf("%w: leading zero in length", errFrame)
		}

		digits++
		if digits > maxDigits {
			return 0, fmt.Errorf("%w: length prefix longer than %d digits", errFrame, maxDigits)
		}

		n = n*10 + int(b-'0')
		if n > maxPayload {
			return 0, fmt.Errorf("%w: reply of more than %d bytes", errFrame, maxPayload)
		}
	}
}

// parseReply maps a socketmap reply. Only a complete "NOTFOUND " is a
// miss; "OK " carries the value.
func parseReply(p []byte) (Result, error) {
	status, rest, ok := cut(p)
	if !ok {
		return Result{}, fmt.Errorf("%w: reply without status separator", errFrame)
	}

	switch status {
	case "OK":
		return Result{Kind: Hit, Value: rest}, nil
	case "NOTFOUND":
		if len(rest) > 0 {
			return Result{}, fmt.Errorf("%w: text behind NOTFOUND", errFrame)
		}

		return Result{Kind: Miss}, nil
	case "TEMP":
		return Result{Kind: Unavailable, Detail: "TEMP " + diag(rest)}, nil
	case "TIMEOUT":
		return Result{Kind: Timeout, Detail: "TIMEOUT " + diag(rest)}, nil
	case "PERM":
		return Result{Kind: Config, Detail: "PERM " + diag(rest)}, nil
	default:
		return Result{}, fmt.Errorf("%w: unknown status", errFrame)
	}
}

func cut(p []byte) (string, []byte, bool) {
	for i, b := range p {
		if b == ' ' {
			return string(p[:i]), p[i+1:], true
		}
	}

	return "", nil, false
}

// diag keeps a provider diagnostic short and printable.
func diag(b []byte) string {
	const maxDiag = 200

	out := make([]byte, 0, min(len(b), maxDiag))
	for _, c := range b {
		if len(out) == maxDiag {
			break
		}

		if c < 0x20 || c == 0x7f {
			c = '?'
		}

		out = append(out, c)
	}

	return string(out)
}
