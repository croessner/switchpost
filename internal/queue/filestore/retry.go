package filestore

import "github.com/croessner/switchpost/internal/queue"

// SetRetry replaces the retry schedule of failures to come.
func (s *Store) SetRetry(p queue.RetryPolicy) error {
	if err := p.Validate(); err != nil {
		return err
	}

	s.schedule.Store(&p)

	return nil
}

func (s *Store) retryPolicy() queue.RetryPolicy {
	if p := s.schedule.Load(); p != nil {
		return *p
	}

	return s.cfg.Retry
}
