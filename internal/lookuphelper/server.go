// Package lookuphelper is the optional lookup program switchpost-lookup
// (M4.4 WP-1): a Postfix Socketmap server
// (https://www.postfix.org/socketmap_table.5.html) whose maps run fixed
// queries with the key as data. Only this program holds the database
// access of its maps; the receive role reaches it as a socketmap
// connection.
package lookuphelper

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strconv"
	"sync"
	"time"
	"unicode/utf8"
)

// Outcome classifies a provider answer.
type Outcome int

// Outcomes map to the Socketmap statuses OK, NOTFOUND, TEMP, TIMEOUT and
// PERM.
const (
	Found Outcome = iota
	NotFound
	Temporary
	TimedOut
	Permanent
)

// Answer is a provider's result; Value is set for Found only. Reason is a
// short fixed text for the other outcomes, never data of the store.
type Answer struct {
	Outcome Outcome
	Value   []byte
	Reason  string
}

// Provider answers the lookups of one map.
type Provider interface {
	Lookup(ctx context.Context, key string) Answer
}

// Limits bound the exchange; they mirror the client's lookup.connections
// fields.
type Limits struct {
	MaxQuery, MaxReply, MaxDigits int
	// IdleTimeout ends a connection that sends no request.
	IdleTimeout time.Duration
	// MaxConnections bounds concurrent connections; one more is closed at
	// once.
	MaxConnections int
}

// Server serves the maps. A connection carries one request at a time; a
// request that breaks the framing ends the connection.
type Server struct {
	Maps   map[string]Provider
	Limits Limits
	Log    *slog.Logger

	mu      sync.Mutex
	active  int
	refused int
}

// errFrame marks a request that breaks the netstring framing.
var errFrame = errors.New("socketmap request frame")

// Serve handles one accepted connection until it ends or ctx is done.
func (s *Server) Serve(ctx context.Context, c net.Conn) {
	defer func() { _ = c.Close() }()

	if n, ok := s.enter(); !ok {
		// The first refusal and every 100th are logged, so a client in a
		// retry loop cannot flood the log.
		if n%100 == 1 {
			s.Log.Warn("lookup helper connection refused", "reason", "max_connections", "refused", n)
		}

		return
	}
	defer s.leave()

	// Shutdown closes the connection: a deadline the loop sets later
	// cannot keep it open.
	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	defer stop()

	r := bufio.NewReaderSize(c, 4096)

	for ctx.Err() == nil {
		_ = c.SetReadDeadline(time.Now().Add(s.Limits.IdleTimeout))

		req, err := s.readRequest(r)
		if err != nil {
			if !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) && ctx.Err() == nil {
				s.Log.Info("lookup helper connection ended", "reason", reasonOf(err))
			}

			return
		}

		_ = c.SetReadDeadline(time.Time{})

		reply := s.answer(ctx, req)

		_ = c.SetWriteDeadline(time.Now().Add(s.Limits.IdleTimeout))
		if _, err := c.Write(netstring(reply)); err != nil {
			return
		}
	}
}

// fit keeps a failure reply within the reply limit by shortening its
// fixed reason; the status word stays whole.
func (s *Server) fit(p []byte) []byte {
	if len(p) > s.Limits.MaxReply {
		return p[:s.Limits.MaxReply]
	}

	return p
}

// enter takes a connection slot; a refusal returns the running count of
// refusals.
func (s *Server) enter() (int, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.active >= s.Limits.MaxConnections {
		s.refused++

		return s.refused, false
	}

	s.active++

	return 0, true
}

func (s *Server) leave() {
	s.mu.Lock()
	s.active--
	s.mu.Unlock()
}

func reasonOf(err error) string {
	var ne net.Error

	switch {
	case errors.Is(err, errFrame):
		return "frame"
	case errors.As(err, &ne) && ne.Timeout():
		return "idle"
	default:
		return "read"
	}
}

// readRequest reads one netstring of at most MaxQuery bytes with at most
// MaxDigits length digits.
func (s *Server) readRequest(r *bufio.Reader) ([]byte, error) {
	n, digits := 0, 0

	for {
		b, err := r.ReadByte()
		if err != nil {
			if digits > 0 && errors.Is(err, io.EOF) {
				return nil, fmt.Errorf("%w: truncated length", errFrame)
			}

			return nil, err
		}

		if b == ':' {
			break
		}

		if b < '0' || b > '9' || digits == s.Limits.MaxDigits || (digits == 1 && n == 0) {
			return nil, fmt.Errorf("%w: length", errFrame)
		}

		n = n*10 + int(b-'0')
		digits++

		if n > s.Limits.MaxQuery {
			return nil, fmt.Errorf("%w: request over the limit", errFrame)
		}
	}

	if digits == 0 {
		return nil, fmt.Errorf("%w: length", errFrame)
	}

	p := make([]byte, n+1)
	if _, err := io.ReadFull(r, p); err != nil {
		return nil, fmt.Errorf("%w: truncated payload", errFrame)
	}

	if p[n] != ',' {
		return nil, fmt.Errorf("%w: missing comma", errFrame)
	}

	return p[:n], nil
}

// answer runs one request: "name key" in, "STATUS data" out, within
// the reply limit.
func (s *Server) answer(ctx context.Context, req []byte) []byte {
	return s.fit(s.reply(ctx, req))
}

func (s *Server) reply(ctx context.Context, req []byte) []byte {
	var name, key []byte

	for i, b := range req {
		if b == ' ' {
			name, key = req[:i], req[i+1:]

			break
		}
	}

	if name == nil {
		return []byte("PERM request without a map name")
	}

	p, ok := s.Maps[string(name)]
	if !ok {
		return []byte("PERM unknown map")
	}

	if !utf8.Valid(key) {
		return []byte("PERM key is not UTF-8")
	}

	a := p.Lookup(ctx, string(key))

	switch a.Outcome {
	case Found:
		if len("OK ")+len(a.Value) > s.Limits.MaxReply {
			return []byte("PERM reply over the limit")
		}

		return append([]byte("OK "), a.Value...)
	case NotFound:
		return []byte("NOTFOUND ")
	case TimedOut:
		return []byte("TIMEOUT " + a.Reason)
	case Permanent:
		return []byte("PERM " + a.Reason)
	default:
		return []byte("TEMP " + a.Reason)
	}
}

func netstring(p []byte) []byte {
	out := make([]byte, 0, len(p)+12)
	out = strconv.AppendInt(out, int64(len(p)), 10)
	out = append(out, ':')
	out = append(out, p...)

	return append(out, ',')
}
