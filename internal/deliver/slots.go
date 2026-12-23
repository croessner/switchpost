package deliver

import "sync"

// slots runs the delivery slots, whose number a reload may change (M16.3). A slot
// that is too many ends after its attempt, never within one.
type slots struct {
	mu      sync.Mutex
	want    int
	running map[int]bool
	start   func(i int)
	done    sync.WaitGroup
}

// run runs n slots and returns once all have ended. slot asks goOn before each
// turn; false ends it for good.
func (s *slots) run(n int, slot func(goOn func() bool)) {
	s.mu.Lock()

	if s.want == 0 {
		s.want = n
	}

	s.running = map[int]bool{}
	s.start = func(i int) {
		s.running[i] = true
		left := false // under mu

		s.done.Go(func() {
			// The mark goes before the count does, so that resize finds one only
			// while it may still add to the count.
			defer func() {
				s.mu.Lock()
				defer s.mu.Unlock()

				if !left {
					delete(s.running, i)
				}
			}()

			slot(func() bool {
				s.mu.Lock()
				defer s.mu.Unlock()

				if i >= s.want {
					left = true

					delete(s.running, i)
				}

				return !left
			})
		})
	}

	for i := range s.want {
		s.start(i)
	}

	s.mu.Unlock()
	s.done.Wait()
}

// resize sets the number of slots; 0 keeps it. Slots start only while others run:
// after the last one ended, the role has stopped.
func (s *slots) resize(n int) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if n <= 0 {
		return
	}

	s.want = n

	if len(s.running) == 0 {
		return
	}

	for i := range n {
		if !s.running[i] {
			s.start(i)
		}
	}
}
