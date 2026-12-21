package ipc

import (
	"errors"
	"net"
	"syscall"
	"unsafe"
)

// xucred mirrors struct xucred from <sys/ucred.h>.
type xucred struct {
	Version uint32
	UID     uint32
	NGroups int16
	Groups  [16]uint32
}

const (
	solLocal      = 0 // SOL_LOCAL
	localPeerCred = 1 // LOCAL_PEERCRED
	xucredVersion = 0 // XUCRED_VERSION
)

// peerUID reads LOCAL_PEERCRED, the macOS counterpart of SO_PEERCRED. The
// standard library has no wrapper, so the call is made directly.
func peerUID(uc *net.UnixConn) (uint32, error) {
	raw, err := uc.SyscallConn()
	if err != nil {
		return 0, err
	}

	var (
		cred xucred
		cerr error
	)

	if err := raw.Control(func(fd uintptr) {
		size := uint32(unsafe.Sizeof(cred))
		_, _, errno := syscall.Syscall6(syscall.SYS_GETSOCKOPT, fd, solLocal, localPeerCred,
			uintptr(unsafe.Pointer(&cred)), uintptr(unsafe.Pointer(&size)), 0) //nolint:gosec // getsockopt writes at most size octets into cred

		if errno != 0 {
			cerr = errno
		}
	}); err != nil {
		return 0, err
	}

	if cerr != nil {
		return 0, cerr
	}

	if cred.Version != xucredVersion {
		return 0, errors.New("ipc: unexpected xucred version")
	}

	return cred.UID, nil
}
