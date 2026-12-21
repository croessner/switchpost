package cleanup

import (
	"math"
	"syscall"

	"github.com/croessner/switchpost/internal/ipc/cleanupwire"
)

// spaceCheck refuses a new message while the staging file system has
// less than cleanup.staging.min_free_bytes free (Postfix queue_minfree),
// so a filling disk defers mail before any content instead of failing
// it in the middle. An unreadable file system is unavailable.
func (s *Service) spaceCheck() string {
	if s.cfg.StagingMinFree <= 0 {
		return ""
	}

	free := s.cfg.FreeBytes
	if free == nil {
		free = statfsFree
	}

	n, err := free(s.cfg.StagingDir)

	switch {
	case err != nil:
		return cleanupwire.CodeUnavailable
	case n < s.cfg.StagingMinFree:
		return cleanupwire.CodeFull
	default:
		return ""
	}
}

// statfsFree is the space an unprivileged writer may still use.
func statfsFree(dir string) (int64, error) {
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
