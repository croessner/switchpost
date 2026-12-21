package luaapi

import "syscall"

// workerAttr kills a worker when its role dies, so no interpreter
// outlives the process that supervises it. Linux
// sends the signal when the starting OS thread ends, not the process; Go
// ends a thread only after a goroutine exits while locked to it, which
// the roles do not do. Such a spurious kill would cost one restart and
// show as a protocol failure.
func workerAttr() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
}
