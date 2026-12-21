package ipc

import (
	"net"
	"syscall"
)

// peerUID reads SO_PEERCRED: the credentials the kernel recorded when the
// peer connected.
func peerUID(uc *net.UnixConn) (uint32, error) {
	raw, err := uc.SyscallConn()
	if err != nil {
		return 0, err
	}

	var (
		cred *syscall.Ucred
		cerr error
	)

	if err := raw.Control(func(fd uintptr) {
		cred, cerr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	}); err != nil {
		return 0, err
	}

	if cerr != nil {
		return 0, cerr
	}

	return cred.Uid, nil
}
