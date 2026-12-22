package lookuphelper

import (
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"time"
)

// pool keeps connections to a directory: at most size at once, an idle one
// at most for idle. It opens nothing until the first lookup.
type pool[T io.Closer] struct {
	dial  func(ctx context.Context) (T, error)
	idle  time.Duration
	slots chan struct{} // connections in use

	mu     sync.Mutex
	free   []pooled[T] // the longest idle one first
	timer  *time.Timer // closes free[0] when its time is over
	closed bool
}

type pooled[T io.Closer] struct {
	c     T
	since time.Time
}

func newPool[T io.Closer](size int, idle time.Duration, dial func(ctx context.Context) (T, error)) *pool[T] {
	return &pool[T]{dial: dial, idle: idle, slots: make(chan struct{}, size)}
}

// errNoSlot: every connection is busy until the deadline.
var errNoSlot = errors.New("no free connection")

// use runs one exchange. fn reports whether the connection may be used
// again. A failure on a pooled connection that ended while it was idle is
// tried once more on a new one: every exchange only reads.
func (p *pool[T]) use(ctx context.Context, fn func(T) (keep, retry bool, err error)) error {
	select {
	case p.slots <- struct{}{}:
		defer func() { <-p.slots }()
	case <-ctx.Done():
		return errNoSlot
	}

	for {
		c, reused, err := p.get(ctx)
		if err != nil {
			return err
		}

		keep, retry, err := fn(c)
		if keep {
			p.put(c)
		} else {
			_ = c.Close()
		}

		if err == nil || !retry || !reused || ctx.Err() != nil {
			return err
		}
	}
}

// get takes the connection used last, or opens one. A slot is held, so the
// connections in use and the idle ones never exceed the pool's size.
func (p *pool[T]) get(ctx context.Context) (c T, reused bool, err error) {
	p.mu.Lock()
	p.expireLocked()

	if n := len(p.free); n > 0 {
		c = p.free[n-1].c
		p.free = p.free[:n-1]
		p.mu.Unlock()

		return c, true, nil
	}

	p.mu.Unlock()

	c, err = p.dial(ctx)

	return c, false, err
}

func (p *pool[T]) put(c T) {
	p.mu.Lock()
	defer p.mu.Unlock()

	if p.closed {
		_ = c.Close()

		return
	}

	p.free = append(p.free, pooled[T]{c: c, since: time.Now()})
	p.expireLocked()
}

// expireLocked closes the connections that are idle too long and sets the
// timer for the next one.
func (p *pool[T]) expireLocked() {
	for len(p.free) > 0 && time.Since(p.free[0].since) >= p.idle {
		_ = p.free[0].c.Close()
		p.free = p.free[1:]
	}

	if p.timer != nil {
		p.timer.Stop()
		p.timer = nil
	}

	if len(p.free) > 0 {
		p.timer = time.AfterFunc(p.idle-time.Since(p.free[0].since), func() {
			p.mu.Lock()
			defer p.mu.Unlock()

			p.expireLocked()
		})
	}
}

// size is the number of idle connections.
func (p *pool[T]) size() int {
	p.mu.Lock()
	defer p.mu.Unlock()

	return len(p.free)
}

// Close ends the idle connections; one in use closes when it comes back.
func (p *pool[T]) Close() {
	p.mu.Lock()
	defer p.mu.Unlock()

	p.closed = true

	for _, e := range p.free {
		_ = e.c.Close()
	}

	p.free = nil
	p.expireLocked()
}

// dialEndpoint connects to host:port or a socket path.
func dialEndpoint(ctx context.Context, endpoint string) (net.Conn, error) {
	network := "tcp"
	if strings.HasPrefix(endpoint, "/") {
		network = "unix"
	}

	var d net.Dialer

	return d.DialContext(ctx, network, endpoint)
}

// substitute puts the key into a fixed text whose placeholders are {key},
// {local} and {domain}, each escaped for its place. It reports false for a
// key that is no address when a part of one is asked for: such a key cannot
// be in the map.
func substitute(text, key string, escape func(string) string) (string, bool) {
	pairs := []string{"{key}", escape(key)}

	if strings.Contains(text, "{local}") || strings.Contains(text, "{domain}") {
		at := strings.LastIndexByte(key, '@')
		if at <= 0 || at == len(key)-1 {
			return "", false
		}

		pairs = append(pairs, "{local}", escape(key[:at]), "{domain}", escape(key[at+1:]))
	}

	return strings.NewReplacer(pairs...).Replace(text), true
}

// values collects a result within the row and byte limits.
type values struct {
	maxRows, maxBytes int
	rows, size        int
	list              []string
}

// row counts one row, entry or element and reports false past the limit.
func (v *values) row() bool {
	v.rows++

	return v.rows <= v.maxRows
}

func (v *values) add(s string) bool {
	if v.size += len(s) + min(len(v.list), 1); v.size > v.maxBytes {
		return false
	}

	v.list = append(v.list, s)

	return true
}

var (
	tooManyRows = Answer{Outcome: Permanent, Reason: "more rows than lookup.max_rows"}
	tooLong     = Answer{Outcome: Permanent, Reason: "reply over the limit"}
)

// answer joins the values by commas; none is a genuine miss.
func (v *values) answer() Answer {
	if v.list == nil {
		return Answer{Outcome: NotFound}
	}

	return Answer{Outcome: Found, Value: []byte(strings.Join(v.list, ","))}
}
