// Package diskfree reads the free space of a file system.
package diskfree

import (
	"math"
	"syscall"
)

// Bytes is the space an unprivileged writer may still use in dir's file system.
func Bytes(dir string) (int64, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		return 0, err
	}

	free := st.Bavail * blockSize(st.Bsize)

	return int64(min(free, math.MaxInt64)), nil
}

// blockSize takes the block size as Linux (signed, 32 bits on 386 and
// ARM) and Darwin (unsigned) declare it.
func blockSize[T int64 | int32 | uint32](v T) uint64 {
	if v <= 0 {
		return 0
	}

	return uint64(v)
}
