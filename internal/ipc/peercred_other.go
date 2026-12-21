//go:build !linux && !darwin

package ipc

import (
	"errors"
	"net"
)

// peerUID refuses every peer where the kernel cannot report credentials:
// the socket permissions alone are not an identity check.
func peerUID(*net.UnixConn) (uint32, error) {
	return 0, errors.New("ipc: peer credentials are not supported on this platform")
}
