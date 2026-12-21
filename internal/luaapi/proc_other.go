//go:build !linux

package luaapi

import "syscall"

// workerAttr is empty: only Linux offers a parent-death signal. A worker
// whose role died sees its pipe close and exits.
func workerAttr() *syscall.SysProcAttr { return nil }
