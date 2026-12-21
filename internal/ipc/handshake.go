package ipc

import (
	"errors"
	"fmt"
	"slices"
	"time"
)

// Protocol is the IPC protocol version. A peer with another version is
// refused: frames and schemas change only with the version.
const Protocol = "switchpost-ipc/1"

// Handshake operations.
const (
	OpHello   = "hello"
	OpReady   = "ready"
	OpRefused = "refused"
)

// Refusal reasons sent in OpRefused.
const (
	RefuseProtocol = "protocol"
	RefuseRole     = "role"
	RefuseInstance = "instance"
)

// Hello opens a connection. Generation names the client's configuration
// generation for diagnostics; it is never a reason to refuse, since roles
// restart independently.
type Hello struct {
	Protocol   string `json:"protocol"`
	Role       string `json:"role"`
	Instance   string `json:"instance"`
	Generation string `json:"generation"`
}

// Ready accepts a Hello.
type Ready struct {
	Generation string `json:"generation"`
}

// Refused rejects a Hello.
type Refused struct {
	Reason string `json:"reason"`
}

// ErrRefused reports a refused handshake.
var ErrRefused = errors.New("ipc: handshake refused")

// ServerHandshake reads the client's Hello within timeout and accepts it
// when the protocol matches, the role is one this socket serves and the
// instance is the server's. The deadline is cleared on success.
func ServerHandshake(c *Conn, now time.Time, timeout time.Duration, instance, generation string, roles ...string) (Hello, error) {
	if err := c.SetDeadline(now.Add(timeout)); err != nil {
		return Hello{}, err
	}

	m, err := c.ReadMessage()
	if err != nil {
		return Hello{}, err
	}

	var h Hello
	if m.Op != OpHello || DecodeBody(m, &h) != nil {
		return Hello{}, ErrMalformed
	}

	reason := ""

	switch {
	case h.Protocol != Protocol:
		reason = RefuseProtocol
	case !slices.Contains(roles, h.Role):
		reason = RefuseRole
	case h.Instance != instance:
		reason = RefuseInstance
	}

	if reason != "" {
		_ = c.WriteMessage(OpRefused, Refused{Reason: reason})
		_ = c.Flush()

		return h, fmt.Errorf("%w: %s", ErrRefused, reason)
	}

	if err := c.WriteMessage(OpReady, Ready{Generation: generation}); err != nil {
		return h, err
	}

	if err := c.Flush(); err != nil {
		return h, err
	}

	return h, c.SetDeadline(time.Time{})
}

// ClientHandshake sends h and waits for the answer within timeout. The
// deadline is cleared on success.
func ClientHandshake(c *Conn, now time.Time, timeout time.Duration, h Hello) (Ready, error) {
	if err := c.SetDeadline(now.Add(timeout)); err != nil {
		return Ready{}, err
	}

	h.Protocol = Protocol

	if err := c.WriteMessage(OpHello, h); err != nil {
		return Ready{}, err
	}

	if err := c.Flush(); err != nil {
		return Ready{}, err
	}

	m, err := c.ReadMessage()
	if err != nil {
		return Ready{}, err
	}

	switch m.Op {
	case OpReady:
		var r Ready
		if err := DecodeBody(m, &r); err != nil {
			return Ready{}, err
		}

		return r, c.SetDeadline(time.Time{})
	case OpRefused:
		var r Refused
		if err := DecodeBody(m, &r); err != nil {
			return Ready{}, err
		}

		reason := r.Reason
		if reason != RefuseProtocol && reason != RefuseRole && reason != RefuseInstance {
			reason = "unknown"
		}

		return Ready{}, fmt.Errorf("%w: %s", ErrRefused, reason)
	default:
		return Ready{}, ErrMalformed
	}
}
