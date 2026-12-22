package lookuphelper

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
	"time"
)

// RedisConfig is one Redis server, as redis.profiles names it.
type RedisConfig struct {
	Endpoint           string // host:port or a socket path
	Username, Password string
	Database           int64
	TLS                *tls.Config // nil without TLS
	ConnectTimeout     time.Duration
	IdleTimeout        time.Duration
	PoolSize           int
}

// redisConn speaks RESP2 (https://redis.io/docs/latest/develop/reference/protocol-spec/),
// as much of it as the reading commands of a map need.
type redisConn struct {
	net.Conn
	r *bufio.Reader
}

// OpenRedis prepares the connections to a server.
func OpenRedis(c RedisConfig) *pool[*redisConn] {
	return newPool(c.PoolSize, c.IdleTimeout, func(ctx context.Context) (*redisConn, error) {
		ctx, cancel := context.WithTimeout(ctx, c.ConnectTimeout)
		defer cancel()

		nc, err := dialEndpoint(ctx, c.Endpoint)
		if err != nil {
			return nil, err
		}

		if c.TLS != nil {
			t := tls.Client(nc, c.TLS)
			if err := t.HandshakeContext(ctx); err != nil {
				_ = nc.Close()

				return nil, err
			}

			nc = t
		}

		conn := &redisConn{Conn: nc, r: bufio.NewReader(nc)}
		if err := c.login(ctx, conn); err != nil {
			_ = nc.Close()

			return nil, err
		}

		return conn, nil
	})
}

func (c RedisConfig) login(ctx context.Context, conn *redisConn) error {
	var cmds [][]string

	switch {
	case c.Username != "":
		cmds = append(cmds, []string{"AUTH", c.Username, c.Password})
	case c.Password != "":
		cmds = append(cmds, []string{"AUTH", c.Password})
	}

	if c.Database != 0 {
		cmds = append(cmds, []string{"SELECT", strconv.FormatInt(c.Database, 10)})
	}

	for _, cmd := range cmds {
		if err := conn.do(ctx, cmd, &values{maxRows: 1, maxBytes: 64}); err != nil {
			return err
		}
	}

	return nil
}

// redisError is an error reply; it keeps the error's first word only, such
// as WRONGTYPE, never its text.
type redisError struct{ code string }

func (e redisError) Error() string { return "redis: " + e.code }

var (
	errRedisFrame = errors.New("redis: malformed reply")
	errRedisRows  = errors.New("redis: too many elements")
	errRedisBytes = errors.New("redis: reply too long")
)

// do sends one command and collects the reply. Only an error reply leaves
// the connection usable.
func (c *redisConn) do(ctx context.Context, args []string, v *values) error {
	_ = c.SetDeadline(deadlineOf(ctx))

	var b strings.Builder

	b.WriteString("*" + strconv.Itoa(len(args)) + "\r\n")

	for _, a := range args {
		b.WriteString("$" + strconv.Itoa(len(a)) + "\r\n" + a + "\r\n")
	}

	if _, err := io.WriteString(c, b.String()); err != nil {
		return err
	}

	kind, n, err := c.header(v)
	if err != nil || kind != '*' {
		return err
	}

	for range n {
		if !v.row() {
			return errRedisRows
		}

		var re redisError

		switch kind, _, err := c.header(v); {
		case errors.As(err, &re):
			return errRedisFrame // the elements behind it are still to come
		case err != nil:
			return err
		case kind == '*':
			return errRedisFrame
		}
	}

	return nil
}

// line reads one reply line without its end.
func (c *redisConn) line() (string, error) {
	line, err := c.r.ReadSlice('\n')

	switch {
	case errors.Is(err, bufio.ErrBufferFull):
		return "", errRedisFrame
	case err != nil:
		return "", err
	case len(line) < 3 || line[len(line)-2] != '\r':
		return "", errRedisFrame
	}

	return string(line[:len(line)-2]), nil
}

// header reads one reply line and, for a string, its value. It returns the
// kind and the number of an array's elements.
func (c *redisConn) header(v *values) (byte, int, error) {
	line, err := c.line()
	if err != nil {
		return 0, 0, err
	}

	kind, text := line[0], line[1:]

	switch kind {
	case '-':
		code, _, _ := strings.Cut(text, " ")

		return kind, 0, redisError{code: safeWord(code)}
	case '+', ':':
		if !v.add(text) {
			return kind, 0, errRedisBytes
		}

		return kind, 0, nil
	case '$', '*':
	default:
		return 0, 0, errRedisFrame
	}

	n, err := strconv.Atoi(text)
	if err != nil || n < -1 {
		return 0, 0, errRedisFrame
	}

	if kind == '*' || n < 0 { // a null is no value
		return kind, max(n, 0), nil
	}

	return kind, 0, c.bulk(n, v)
}

// bulk reads a string of n octets.
func (c *redisConn) bulk(n int, v *values) error {
	if n > v.maxBytes {
		return errRedisBytes
	}

	buf := make([]byte, n+2)
	if _, err := io.ReadFull(c.r, buf); err != nil {
		return err
	}

	if buf[n] != '\r' || buf[n+1] != '\n' {
		return errRedisFrame
	}

	if !v.add(string(buf[:n])) {
		return errRedisBytes
	}

	return nil
}

// safeWord keeps an error code of capital letters.
func safeWord(s string) string {
	if s == "" || len(s) > 32 || strings.ContainsFunc(s, func(r rune) bool { return r < 'A' || r > 'Z' }) {
		return "ERR"
	}

	return s
}

// RedisMap runs one fixed command; the key is part of its arguments, never
// a command of its own.
type RedisMap struct {
	DB       *pool[*redisConn]
	Command  string // words separated by single spaces
	Timeout  time.Duration
	MaxRows  int
	MaxBytes int
}

// Lookup answers a string, or the elements of a list or set joined by
// commas. A missing key, field or an empty collection is a genuine miss, an
// empty string a hit.
func (m RedisMap) Lookup(ctx context.Context, key string) Answer {
	ctx, cancel := context.WithTimeout(ctx, m.Timeout)
	defer cancel()

	args := strings.Split(m.Command, " ")
	for i := 1; i < len(args); i++ {
		arg, ok := substitute(args[i], key, func(s string) string { return s })
		if !ok {
			return Answer{Outcome: NotFound}
		}

		args[i] = arg
	}

	v := &values{}

	err := m.DB.use(ctx, func(c *redisConn) (keep, retry bool, err error) {
		*v = values{maxRows: m.MaxRows, maxBytes: m.MaxBytes}
		err = c.do(ctx, args, v)

		var re redisError

		reply := errors.As(err, &re)
		limit := errors.Is(err, errRedisRows) || errors.Is(err, errRedisBytes) || errors.Is(err, errRedisFrame)

		return err == nil || reply, !reply && !limit, err
	})
	if err != nil {
		return redisFailed(ctx, err)
	}

	return v.answer()
}

func redisFailed(ctx context.Context, err error) Answer {
	var (
		re redisError
		ne net.Error
	)

	switch {
	case errors.Is(err, errRedisRows):
		return tooManyRows
	case errors.Is(err, errRedisBytes):
		return tooLong
	case ctx.Err() != nil || errors.Is(err, errNoSlot) || errors.As(err, &ne) && ne.Timeout():
		return Answer{Outcome: TimedOut, Reason: "command deadline"}
	case errors.As(err, &re):
		switch re.code {
		case "WRONGTYPE", "NOPERM", "MOVED", "ASK", "ERR":
			// The command does not fit the key, the user or a single server.
			return Answer{Outcome: Permanent, Reason: "command refused, " + re.code}
		}

		return Answer{Outcome: Temporary, Reason: re.code}
	default:
		return Answer{Outcome: Temporary, Reason: "server unavailable"}
	}
}
