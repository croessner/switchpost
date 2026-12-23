//go:build pgtest

package pgstore

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/clock"
	"github.com/croessner/switchpost/internal/queue"
	"github.com/croessner/switchpost/internal/queue/filestore"
)

// fill gives a store a job in every state a store can hold.
func fill(t *testing.T, s queue.Store, clk *clock.Manual) {
	t.Helper()

	ctx := context.Background()

	publish := func(edit func(*queue.Envelope)) queue.QueueID {
		t.Helper()

		env := queue.Envelope{From: "a@example.org", Sender: "b@example.org", EightBit: true, EnvID: "E+3D1", Ret: "FULL", Account: "acc", HookData: `{"traceId":"T"}`, Class: "bulk", ReturnRoutes: []string{"back"}}

		for i := range 4 {
			a := fmt.Sprintf("r%d@example.test", i)
			env.Recipients = append(env.Recipients, queue.Recipient{Original: "team@example.test", Effective: a, Route: "a", Via: []queue.Via{{Origin: i, Address: a, Notify: "SUCCESS,FAILURE,DELAY", ORCPT: "rfc822;" + a}}})
		}

		if edit != nil {
			edit(&env)
		}

		acc := queue.NewAcceptanceID()
		if _, err := s.Prepare(ctx, acc, clk.Now().Add(time.Hour)); err != nil {
			t.Fatal(err)
		}

		n, sum, err := s.WriteContent(ctx, acc, bytes.NewReader(bytes.Repeat([]byte("0123456789abcdef"), 200_000)))
		if err != nil {
			t.Fatal(err)
		}

		qid, err := s.Publish(ctx, acc, env, n, sum, policy)
		if err != nil {
			t.Fatal(err)
		}

		return qid
	}

	report := func(qid queue.QueueID, risk bool, res ...queue.Result) {
		t.Helper()

		var rcpts []int
		for _, r := range res {
			rcpts = append(rcpts, r.Recipient)
		}

		j, _, err := s.Job(ctx, qid)
		if err != nil {
			t.Fatal(err)
		}

		l, err := s.Lease(ctx, queue.Candidate{QID: qid, Route: "a", Rcpts: rcpts, Binding: "ehlo=a", Hidden: j.Env.Recipients[rcpts[0]].Hidden()})
		if err != nil {
			t.Fatal(err)
		}

		if risk {
			if err := s.MarkRisk(ctx, queue.Token(l.Token), rcpts); err != nil {
				t.Fatal(err)
			}
		}

		if err := s.Report(ctx, queue.Token(l.Token), res); err != nil {
			t.Fatal(err)
		}
	}

	doubted := publish(nil)
	report(doubted, true, queue.Result{Recipient: 0, Outcome: queue.OutcomeUncertain, Reason: "smtp.lost"})
	clk.Advance(6 * time.Hour)
	report(doubted, false, queue.Result{Recipient: 0, Outcome: queue.OutcomeDeferred, Code: 451, Reason: "smtp.rcpt"})

	publish(nil)

	mixed := publish(nil)
	report(mixed, true,
		queue.Result{Recipient: 0, Outcome: queue.OutcomeRelayed, Code: 250, Enhanced: "2.0.0", Reason: "smtp.final", Evidence: "host=a tls=1.3", DSN: true},
		queue.Result{Recipient: 1, Outcome: queue.OutcomeFailed, Code: 550, Enhanced: "5.1.1", Reason: "smtp.rcpt"},
		queue.Result{Recipient: 2, Outcome: queue.OutcomeDeferred, Code: 451, Enhanced: "4.7.1", Reason: "smtp.rcpt", DelayAt: clk.Now().Add(2 * time.Hour)},
		queue.Result{Recipient: 3, Outcome: queue.OutcomeUncertain, Reason: "smtp.lost"})

	bound := publish(nil)
	report(bound, false,
		queue.Result{Recipient: 0, Outcome: queue.OutcomeDeferred, Reason: queue.ReasonRouteSelected, Route: "b", Override: `{"port":2525}`},
		queue.Result{Recipient: 1, Outcome: queue.OutcomeDeferred, Reason: "connect.refused", Route: "a"})

	held := publish(func(e *queue.Envelope) { e.Hold = &queue.AcceptHold{Source: "rule:x", Reason: "looks odd"} })
	if _, err := s.HoldRecipients(ctx, held, []int{1}, "operator"); err != nil {
		t.Fatal(err)
	}

	done := publish(func(e *queue.Envelope) { e.Recipients = e.Recipients[:1] })
	report(done, false, queue.Result{Recipient: 0, Outcome: queue.OutcomeRelayed, Code: 250, DSN: true})

	copied := publish(func(e *queue.Envelope) {
		e.Prepared, e.Copy = true, &queue.Copy{ID: "0123456789abcdef0123456789abcdef", Binding: "b", Expires: clk.Now().Add(time.Hour)}
		e.Recipients = append(e.Recipients[:1], queue.Recipient{Original: "v@example.test", Effective: "v@example.test", Route: "a", Via: []queue.Via{{Origin: queue.NoOrigin, Rule: "bcc", RuleID: "archive", Hidden: true}}})
	})
	report(copied, false, queue.Result{Recipient: 1, Outcome: queue.OutcomeFailed, Code: 550, Enhanced: "5.0.0", Reason: "smtp.rcpt"})

	native := publish(func(e *queue.Envelope) {
		e.Submission = &queue.Submission{ID: "job", Binding: "b", FirstDispatch: clk.Now(), Retain: queue.SubmissionClaim}
	})
	report(native, false,
		queue.Result{Recipient: 1, Outcome: queue.OutcomeRelayed, Code: 250},
		queue.Result{Recipient: 0, Outcome: queue.OutcomeFailed, Code: 550, Enhanced: "5.1.1"})

	if err := s.Abort(ctx, queue.NewAcceptanceID(), clk.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}

	if _, err := s.MarkDelayed(ctx, clk.Now(), clk.Now(), 100); err != nil {
		t.Fatal(err)
	}
}

// TestMoveBothWays (M15.5): a queue with a job in every state moves from the file
// store to PostgreSQL and back; each job, its history, its content and what the
// store keeps beside the jobs arrive unchanged, and at no step can both stores
// be opened for service.
func TestMoveBothWays(t *testing.T) {
	ctx, clk := context.Background(), clock.NewManual(time.Unix(1_800_000_000, 123_456_789))
	quotas := []queue.QuotaProfile{{Key: queue.QuotaAccount, Limits: []queue.QuotaLimit{{Window: time.Hour, Messages: 100}}}}
	fc := filestore.Config{Dir: t.TempDir(), Clock: clk, Retry: policy, Rand: func() float64 { return 0.5 }, MaxMessages: 1000, MaxBytes: 1 << 30, Quotas: quotas}
	pc := baseConfig(t)
	pc.Clock, pc.Quotas = clk, quotas

	cutShort(t, pc, clk)

	f, err := filestore.Open(fc)
	if err != nil {
		t.Fatal(err)
	}

	fill(t, f.Contract(), clk)

	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	src, err := filestore.Source(fc)
	if err != nil {
		t.Fatal(err)
	}

	dst, err := Target(ctx, pc, "files", "")
	if err != nil {
		t.Fatal(err)
	}

	first := moveAll(t, src, dst)

	_, err = filestore.Open(fc)
	refused(t, "the source after the move", err)
	refused(t, "the target before it is activated", openPG(ctx, pc))

	keepsOnlyCopy(t, pc)

	if err := Activate(ctx, pc); err != nil {
		t.Fatal(err)
	}

	if _, err := Target(ctx, pc, "files", ""); err == nil {
		t.Error("a queue in service was taken as a target")
	}

	// And back, into the directory the queue came from.
	if src, err = Source(ctx, pc); err != nil {
		t.Fatal(err)
	}

	if dst, err = filestore.Target(fc, "pg", ""); err != nil {
		t.Fatal(err)
	}

	back := moveAll(t, src, dst)
	if back != first || first.Jobs != 8 || first.Finished != 1 || first.Damaged != 0 {
		t.Errorf("moved %+v, back %+v", first, back)
	}

	if err := filestore.Activate(fc); err != nil {
		t.Fatal(err)
	}

	goesOn(t, fc, clk)
	refused(t, "PostgreSQL after the move back", openPG(ctx, pc))
}

// keepsOnlyCopy: a complete copy is not given up for a move from elsewhere.
func keepsOnlyCopy(t *testing.T, pc Config) {
	t.Helper()

	if _, err := Target(context.Background(), pc, "another store", ""); err == nil || !strings.Contains(err.Error(), "m1") {
		t.Errorf("a complete copy was taken as a target: %v", err)
	}
}

// cutShort leaves what an interrupted move does: a target nobody serves, which the
// next one starts over.
func cutShort(t *testing.T, pc Config, clk *clock.Manual) {
	t.Helper()

	broken, err := Target(context.Background(), pc, "files", "")
	if err != nil {
		t.Fatal(err)
	}

	fill(t, broken, clk)
	closeStore(t, broken)
	refused(t, "an unfinished target", openPG(context.Background(), pc))
}

// goesOn: the queue serves where it was; the uncertain and deferred fall due.
func goesOn(t *testing.T, fc filestore.Config, clk *clock.Manual) {
	t.Helper()

	f, err := filestore.Open(fc)
	if err != nil {
		t.Fatal(err)
	}

	defer func() { _ = f.Close() }()

	// It goes on where it was: the uncertain and deferred ones fall due.
	clk.Advance(24 * time.Hour)

	if due, err := f.Contract().Select(context.Background(), 100, func(*queue.Candidate) bool { return true }); err != nil || len(due) < 4 {
		t.Errorf("%d groups due after the move: %v", len(due), err)
	}
}

func openPG(ctx context.Context, pc Config) error {
	s, err := Open(ctx, pc)
	if err == nil {
		err = s.Close()
	}

	return err
}

func refused(t *testing.T, what string, err error) {
	t.Helper()

	if !errors.Is(err, queue.ErrMoved) {
		t.Errorf("%s opens: %v", what, err)
	}
}

func closeStore(t *testing.T, s queue.Store) {
	t.Helper()

	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
}

// moveAll moves src to dst and compares what stands beside the jobs.
func moveAll(t *testing.T, src queue.Movable, dst queue.MoveTarget) queue.MoveCount {
	t.Helper()

	ctx := context.Background()

	n, err := queue.Move(ctx, src, dst, "m1", "files")
	if err != nil {
		t.Fatal(err)
	}

	a, err := src.Ledger(ctx)
	if err != nil {
		t.Fatal(err)
	}

	b, err := dst.Ledger(ctx)
	if err != nil {
		t.Fatal(err)
	}

	if a.Cursor != b.Cursor || a.Attempt != b.Attempt || len(a.Aborted) != len(b.Aborted) || len(a.Copies) != 1 || len(b.Copies) != 1 || len(a.Receipts) != 1 || len(b.Receipts) != 1 || len(a.Charges) == 0 || len(b.Charges) != len(a.Charges) {
		t.Errorf("beside the jobs:\n%+v\n%+v", a, b)
	}

	sameSubmissions(t, a.Submissions, b.Submissions)

	if err := src.Retire(ctx, "m1"); err != nil {
		t.Fatal(err)
	}

	closeStore(t, src)
	closeStore(t, dst)

	return n
}

func sameSubmissions(t *testing.T, a, b []queue.SubmissionRecord) {
	t.Helper()

	if len(a) != 1 || len(a[0].Statuses) != 2 || !reflect.DeepEqual(toMicro(a), toMicro(b)) {
		t.Errorf("submissions:\n%+v\n%+v", a, b)
	}
}

// toMicro cuts the times to what both stores keep.
func toMicro(list []queue.SubmissionRecord) []queue.SubmissionRecord {
	for _, r := range list {
		for i := range r.Statuses {
			r.Statuses[i].At = r.Statuses[i].At.Truncate(time.Microsecond)
		}
	}

	return list
}

// TestMoveSparesSubmissions (M17.1): a store whose last job is gone still knows its
// native submissions, so it is no empty target.
func TestMoveSparesSubmissions(t *testing.T) {
	ctx, clk := context.Background(), clock.NewManual(time.Unix(1_800_000_000, 0))
	fc := filestore.Config{Dir: t.TempDir(), Clock: clk, Retry: policy}
	pc := baseConfig(t)
	pc.Clock = clk

	f, err := filestore.Open(fc)
	if err != nil {
		t.Fatal(err)
	}

	for _, s := range []queue.Store{f.Contract(), open(t, pc)} {
		endSubmission(t, s, clk)
		closeStore(t, s)
	}

	if _, err := filestore.Target(fc, "elsewhere", ""); err == nil {
		t.Error("the file store takes another queue")
	}

	if _, err := Target(ctx, pc, "elsewhere", ""); err == nil {
		t.Error("PostgreSQL takes another queue")
	}
}

// endSubmission delivers one native submission and forgets its job.
func endSubmission(t *testing.T, s queue.Store, clk *clock.Manual) {
	t.Helper()

	ctx := context.Background()
	acc := queue.NewAcceptanceID()

	if _, err := s.Prepare(ctx, acc, clk.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}

	n, sum, err := s.WriteContent(ctx, acc, strings.NewReader("content"))
	if err != nil {
		t.Fatal(err)
	}

	env := queue.Envelope{From: "a@example.org", Recipients: []queue.Recipient{{Original: "b@example.test", Effective: "b@example.test", Route: "a"}},
		Submission: &queue.Submission{ID: "s", Binding: "b", FirstDispatch: clk.Now(), Retain: queue.SubmissionClaim}}

	qid, err := s.Publish(ctx, acc, env, n, sum, policy)
	if err != nil {
		t.Fatal(err)
	}

	l, err := s.Lease(ctx, queue.Candidate{QID: qid, Route: "a", Rcpts: []int{0}})
	if err != nil {
		t.Fatal(err)
	}

	if err := s.Report(ctx, queue.Token(l.Token), []queue.Result{{Outcome: queue.OutcomeDelivered, Code: 250}}); err != nil {
		t.Fatal(err)
	}

	clk.Advance(24 * time.Hour)

	for _, step := range []func(context.Context) (bool, error){s.Reclaim, s.Sweep} {
		if _, err := step(ctx); err != nil {
			t.Fatal(err)
		}
	}

	if _, ok, err := s.Job(ctx, qid); ok || err != nil {
		t.Fatalf("the job is still there: %v", err)
	}
}
