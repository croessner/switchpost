package relay

import (
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/ipc/queuewire"
	"github.com/croessner/switchpost/internal/relay/submissionv1"
	"github.com/croessner/switchpost/smtp"
)

var denial = smtp.Reply{Code: 550, Lines: []string{"no"}}

// jobRun is a submission whose session answers as told.
type jobRun struct {
	admit  smtp.Reply
	result SubmitResult
	during func() // runs while the session decides
}

func (r jobRun) Admit(context.Context, *submissionv1.Begin, *queuewire.Submission) (smtp.Reply, []smtp.Reply) {
	if r.during != nil {
		r.during()
	}

	return r.admit, nil
}

func (r jobRun) Content(_ context.Context, body io.Reader) SubmitResult {
	_, _ = io.Copy(io.Discard, body)

	return r.result
}

func (jobRun) Close() {}

func sumOf(s string) []byte {
	h := sha256.Sum256([]byte(s))

	return h[:]
}

type oneChunk struct{ body []byte }

func (c oneChunk) Recv() (*submissionv1.SubmitRequest, error) {
	return &submissionv1.SubmitRequest{Part: &submissionv1.SubmitRequest_Chunk{Chunk: c.body}}, nil
}

// TestSubmitRefusalIsFinal (M17.1): a submission is refused only when no earlier
// call for its job can have queued it: not while one is under way, not until the
// publication of one that ended without knowing is over, and not when the record
// appeared meanwhile.
func TestSubmitRefusalIsFinal(t *testing.T) {
	const body = "Subject: x\r\n\r\n"

	now := time.Unix(1_800_000_000, 0)
	records := map[string]*queuewire.SubmissionRecord{}

	s := NewSubmitServer(SubmitConfig{
		Instance: "mx1", MaxActive: 1, Claim: time.Hour, Now: func() time.Time { return now }, Log: slog.New(slog.DiscardHandler),
		Find: func(_ context.Context, q queuewire.SubmissionQuery) (*queuewire.SubmissionRecord, error) {
			return records[q.ID], nil
		},
	})

	svc := &Service{ID: "shardpost"}

	job := func(id string, first time.Time) (*submissionv1.Begin, *queuewire.Submission) {
		b := &submissionv1.Begin{Job: &submissionv1.Job{Instance: "mx1", Account: "a", Id: id}, FirstDispatchMs: first.UnixMilli(), Length: uint64(len(body))}
		b.Sha256 = sumOf(body)

		return b, submissionOf(&Service{ID: "shardpost"}, b, time.Hour)
	}

	want := func(name, result string, b *submissionv1.Begin, id *queuewire.Submission, r jobRun) {
		t.Helper()

		if !s.begin(id.ID) {
			t.Fatal("the job is under way")
		}

		if s.begin(id.ID) {
			t.Fatal("two calls for one job")
		}

		g := SubmitGeneration{Settle: time.Minute, MaxBytes: 1000, MaxRecipients: 10, MaxLine: 1000, Open: func(context.Context, *Service) Submission { return r }}
		in := &parts[*submissionv1.SubmitRequest]{ctx: t.Context(), stream: oneChunk{[]byte(body)}, idle: time.Second}

		out, err := s.submit(t.Context(), g, svc, b, id, in)
		s.end(id.ID, !errors.Is(err, errOpen), g.Settle)

		got := resultOf(out)
		if errors.Is(err, errOpen) || errors.Is(err, errUnsettled) {
			got, err = "open", nil
		}

		if got != result || err != nil {
			t.Errorf("%s: %s %v, want %s", name, got, err, result)
		}
	}

	s.started = now.Add(-time.Hour)

	b, id := job("new", now.Add(time.Second))
	want("a new job", "refused", b, id, jobRun{admit: denial})

	want("queued meanwhile", "replayed", b, id, jobRun{admit: denial, during: func() { records[id.ID] = &queuewire.SubmissionRecord{Binding: id.Binding, QueueID: "q"} }})

	b, id = job("lost", now.Add(time.Second))
	want("unresolved publication", "open", b, id, jobRun{})

	want("a refusal right after it", "open", b, id, jobRun{admit: denial})

	// Asking again does not put the answer off.
	now = now.Add(40 * time.Second)

	want("a refusal still too early", "open", b, id, jobRun{admit: denial})

	now = now.Add(30 * time.Second)

	want("a refusal once it is over", "refused", b, id, jobRun{admit: denial})

	want("stale at the queue", "stale", b, id, jobRun{result: SubmitResult{Known: true, Stale: true, Reply: denial}})

	b, id = job("old", now.Add(-time.Hour))
	s.started = now.Add(-2 * time.Hour)

	want("an hour after the first dispatch", "stale", b, id, jobRun{})

	// The process before this one may have begun the job.
	s.started = now

	b, id = job("before", now.Add(2*time.Minute)) // by a clock that is ahead
	want("a refusal right after the start", "open", b, id, jobRun{admit: denial})
}
