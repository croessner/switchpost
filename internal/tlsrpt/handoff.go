package tlsrpt

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"
)

// Handoff errors.
var (
	// ErrConflict: the service already holds another batch under this
	// ID; retrying cannot help.
	ErrConflict = errors.New("tlsrpt: batch ID conflict")
	// ErrRefused: the service refused the batch for good (not
	// authorized for the organization, malformed).
	ErrRefused = errors.New("tlsrpt: batch refused")
)

// Sink hands one batch to the reporting service. It must be idempotent
// per batch ID: the same batch may be handed off again after a lost
// acknowledgement.
type Sink interface {
	Handoff(ctx context.Context, b Batch, body []byte) error
}

// HTTPSink posts batches to the reporting service over HTTPS. The client
// carries the mutual TLS that identifies the source.
type HTTPSink struct {
	URL    string
	Client *http.Client
}

// Handoff posts the batch with its ID in the Idempotency-Key header. 200
// and 201 acknowledge it, 409 is a conflict, other 4xx refuse it, and
// anything else is retried.
func (s HTTPSink) Handoff(ctx context.Context, b Batch, body []byte) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.URL, bytes.NewReader(body))
	if err != nil {
		return err
	}

	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Idempotency-Key", b.ID)

	resp, err := s.Client.Do(req)
	if err != nil {
		return err
	}

	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	_ = resp.Body.Close()

	switch {
	case resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusCreated:
		return nil
	case resp.StatusCode == http.StatusConflict:
		return ErrConflict
	case resp.StatusCode >= 400 && resp.StatusCode < 500 && !retryable(resp.StatusCode):
		return fmt.Errorf("%w: status %d", ErrRefused, resp.StatusCode)
	default:
		return fmt.Errorf("tlsrpt: status %d", resp.StatusCode)
	}
}

// retryable reports 4xx statuses worth retrying: a timeout, a rate limit,
// and an authorization the service may not have yet.
func retryable(status int) bool {
	switch status {
	case http.StatusRequestTimeout, http.StatusTooManyRequests, http.StatusUnauthorized, http.StatusForbidden:
		return true
	}

	return false
}

// QueueConfig bounds the batches waiting for handoff.
type QueueConfig struct {
	Sink Sink
	// MaxPendingBytes bounds the encoded batches waiting; default 64 MiB.
	MaxPendingBytes int
	// MaxAge drops a batch that could not be handed off within it;
	// default 24h, the retry window of RFC 8460 §5.5.
	MaxAge time.Duration
	// Timeout bounds one handoff; default 5s.
	Timeout time.Duration
	// MinBackoff and MaxBackoff space retries; defaults 1s and 5m.
	MinBackoff, MaxBackoff time.Duration
	Now                    func() time.Time
	// OnLost receives the sessions of each dropped batch and why; nil
	// ignores it. The count also goes into the next batch.
	OnLost func(sessions int64, reason string)
	// Lose feeds dropped sessions back into the next batch.
	Lose func(int64)
	// OnRetry receives each failed handoff that will be retried, with
	// the batches waiting; nil ignores it.
	OnRetry func(err error, pending int)
}

type pending struct {
	b      Batch
	body   []byte
	queued time.Time
}

// Queue holds closed batches and hands them off in order, one at a time.
// Add never blocks: a batch that does not fit, or does not encode, is
// dropped and counted.
type Queue struct {
	cfg   QueueConfig
	mu    sync.Mutex
	items []pending
	bytes int
	wake  chan struct{}
	kick  chan struct{}
}

// NewQueue returns a queue with defaults applied.
func NewQueue(cfg QueueConfig) *Queue {
	if cfg.MaxPendingBytes <= 0 {
		cfg.MaxPendingBytes = 64 << 20
	}

	if cfg.MaxAge <= 0 {
		cfg.MaxAge = 24 * time.Hour
	}

	if cfg.Timeout <= 0 {
		cfg.Timeout = 5 * time.Second
	}

	if cfg.MinBackoff <= 0 {
		cfg.MinBackoff = time.Second
	}

	if cfg.MaxBackoff <= 0 {
		cfg.MaxBackoff = 5 * time.Minute
	}

	if cfg.Now == nil {
		cfg.Now = time.Now
	}

	return &Queue{cfg: cfg, wake: make(chan struct{}, 1), kick: make(chan struct{}, 1)}
}

// Add queues a closed batch. An empty batch without losses is skipped.
func (q *Queue) Add(b Batch) {
	if len(b.Policies) == 0 && b.Lost == 0 {
		return
	}

	body, err := b.Encode()
	if err != nil {
		q.drop(b, "encode")

		return
	}

	q.mu.Lock()

	if q.bytes+len(body) > q.cfg.MaxPendingBytes {
		q.mu.Unlock()
		q.drop(b, "overflow")

		return
	}

	q.items = append(q.items, pending{b: b, body: body, queued: q.cfg.Now()})
	q.bytes += len(body)
	q.mu.Unlock()

	select {
	case q.wake <- struct{}{}:
	default:
	}
}

// Kick ends a running backoff, so the next handoff starts now; stop uses
// it before its final wait.
func (q *Queue) Kick() {
	select {
	case q.kick <- struct{}{}:
	default:
	}
}

// PendingSessions counts the sessions waiting, carried losses included.
func (q *Queue) PendingSessions() int64 {
	q.mu.Lock()
	defer q.mu.Unlock()

	var n int64
	for _, p := range q.items {
		n += p.b.Findings() + p.b.Lost
	}

	return n
}

// Pending returns the number of batches waiting.
func (q *Queue) Pending() int {
	q.mu.Lock()
	defer q.mu.Unlock()

	return len(q.items)
}

// drop counts a batch that will not reach the service: its own sessions
// are newly lost; together with the losses it carried they go into the
// next batch, so the service sees every gap once.
func (q *Queue) drop(b Batch, reason string) {
	if n := b.Findings(); n > 0 && q.cfg.OnLost != nil {
		q.cfg.OnLost(n, reason)
	}

	if n := b.Findings() + b.Lost; n > 0 && q.cfg.Lose != nil {
		q.cfg.Lose(n)
	}
}

// Run hands off batches until ctx ends. Each batch keeps its ID across
// retries; a conflict or refusal drops it, and so does exceeding MaxAge.
func (q *Queue) Run(ctx context.Context) {
	backoff := q.cfg.MinBackoff

	for {
		p, ok := q.head()
		if !ok {
			select {
			case <-ctx.Done():
				return
			case <-q.wake:
				continue
			}
		}

		if q.cfg.Now().Sub(p.queued) > q.cfg.MaxAge {
			q.pop()
			q.drop(p.b, "expired")

			continue
		}

		hctx, cancel := context.WithTimeout(ctx, q.cfg.Timeout)
		err := q.cfg.Sink.Handoff(hctx, p.b, p.body)

		cancel()

		switch {
		case err == nil:
			q.pop()

			backoff = q.cfg.MinBackoff

			continue
		case errors.Is(err, ErrConflict):
			q.pop()
			q.drop(p.b, "conflict")

			continue
		case errors.Is(err, ErrRefused):
			q.pop()
			q.drop(p.b, "refused")

			continue
		}

		if q.cfg.OnRetry != nil {
			q.cfg.OnRetry(err, q.Pending())
		}

		select {
		case <-ctx.Done():
			return
		case <-q.kick:
		case <-time.After(backoff):
		}

		backoff = min(backoff*2, q.cfg.MaxBackoff)
	}
}

func (q *Queue) head() (pending, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()

	if len(q.items) == 0 {
		return pending{}, false
	}

	return q.items[0], true
}

func (q *Queue) pop() {
	q.mu.Lock()
	defer q.mu.Unlock()

	if len(q.items) > 0 {
		q.bytes -= len(q.items[0].body)
		q.items = q.items[1:]
	}
}
