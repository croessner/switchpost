package cleanup

import (
	"github.com/croessner/switchpost/internal/diskfree"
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
		free = diskfree.Bytes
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
