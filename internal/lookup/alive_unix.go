//go:build unix

package lookup

import (
	"bufio"
	"errors"
	"net"
	"syscall"
)

// alive reports whether an idle connection has neither data nor EOF
// waiting: unsolicited bytes would answer the next request. It reads the
// descriptor without blocking; a deadline in the past would be reported
// before any read is tried.
func alive(c *smConn) bool { return Idle(c.c, c.r) }

// Idle reports whether a pooled request-response connection is fit for
// reuse: nothing buffered, and neither data nor EOF waiting on c.
func Idle(c net.Conn, r *bufio.Reader) bool {
	if r.Buffered() > 0 {
		return false
	}

	sc, ok := c.(syscall.Conn)
	if !ok {
		return true
	}

	rc, err := sc.SyscallConn()
	if err != nil {
		return false
	}

	var (
		b    [1]byte
		n    int
		rerr error
	)

	if err := rc.Read(func(fd uintptr) bool {
		n, rerr = syscall.Read(int(fd), b[:])

		return true
	}); err != nil {
		return false
	}

	return n < 0 && (errors.Is(rerr, syscall.EAGAIN) || errors.Is(rerr, syscall.EWOULDBLOCK))
}
