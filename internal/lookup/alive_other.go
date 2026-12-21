//go:build !unix

package lookup

import (
	"bufio"
	"net"
)

// alive cannot probe the descriptor here; the retry after a reply-less
// failure and the check for bytes behind a reply still apply.
func alive(c *smConn) bool { return Idle(c.c, c.r) }

// Idle reports whether a pooled connection has nothing buffered.
func Idle(_ net.Conn, r *bufio.Reader) bool { return r.Buffered() == 0 }
