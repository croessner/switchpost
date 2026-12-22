package lookuphelper

import (
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"time"
)

// pool keeps connections to a directory: at most size at once, an idle one
// at most for idle. It opens nothing until the first lookup.
type pool[T io.Closer] struct {
	dial  func(ctx context.Context) (T, error)
	idle  time.Duration
	slots chan struct{}
	free  chan pooled[T]
}

type pooled[T io.Closer] struct {
	c     T
	since time.Time
}

func newPool[T io.Closer](size int, idle time.Duration, dial func(ctx context.Context) (T, error)) *pool[T] {
	return &pool[T]{dial: dial, idle: idle, slots: make(chan struct{}, size), free: make(chan pooled[T], size)}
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

// put keeps a connection and closes it when nobody took it in time.
func (p *pool[T]) put(c T) {
	select {
	case p.free <- pooled[T]{c: c, since: time.Now()}:
		time.AfterFunc(p.idle+time.Millisecond, p.expire)
	default:
		_ = c.Close()
	}
}

// expire closes the connections that are idle too long.
func (p *pool[T]) expire() {
	for range len(p.free) {
		select {
		case e := <-p.free:
			if time.Since(e.since) < p.idle {
				select {
				case p.free <- e:
					continue
				default:
				}
			}

			_ = e.c.Close()
		default:
			return
		}
	}
}

func (p *pool[T]) get(ctx context.Context) (c T, reused bool, err error) {
	for {
		select {
		case e := <-p.free:
			if time.Since(e.since) < p.idle {
				return e.c, true, nil
			}

			_ = e.c.Close()
		default:
			c, err = p.dial(ctx)

			return c, false, err
		}
	}
}

// Close ends the idle connections.
func (p *pool[T]) Close() {
	for {
		select {
		case e := <-p.free:
			_ = e.c.Close()
		default:
			return
		}
	}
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
