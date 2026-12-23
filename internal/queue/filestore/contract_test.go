package filestore

import (
	"testing"

	"github.com/croessner/switchpost/internal/queue"
	"github.com/croessner/switchpost/internal/queue/storetest"
)

// The file store passes the store-neutral contract suite.
func TestContract(t *testing.T) {
	storetest.Run(t, func(t *testing.T, env storetest.Env) func() (queue.Store, error) {
		dir := t.TempDir()

		return func() (queue.Store, error) {
			s, err := Open(Config{Dir: dir, Clock: env.Clock, Retry: env.Retry, Rand: env.Rand, MaxMessages: env.MaxMessages, MaxBytes: env.MaxBytes, Tuning: env.Tuning, Hold: env.Hold, Quotas: env.Quotas, CopyEnded: env.CopyEnded})
			if err != nil {
				return nil, err
			}

			return s.Contract(), nil
		}
	})
}
