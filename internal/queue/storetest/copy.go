package storetest

import (
	"errors"
	"strconv"
	"sync"
	"time"

	"github.com/croessner/switchpost/internal/queue"
)

// tryPublish prepares, writes and publishes one message and returns
// Publish's answer.
func (f *fixture) tryPublish(env queue.Envelope, body []byte) (queue.AcceptanceID, queue.QueueID, error) {
	f.t.Helper()

	acc, _ := f.prepare()
	f.write(acc, body)

	qid, err := f.s.Publish(f.ctx, acc, env, int64(len(body)), sum(body), policy)

	return acc, qid, err
}

// refusedCopy publishes env, expects want without a queue ID and aborts the
// acceptance.
func (f *fixture) refusedCopy(env queue.Envelope, want error) {
	f.t.Helper()

	acc, qid, err := f.tryPublish(env, body)
	if !errors.Is(err, want) || qid != "" {
		f.t.Fatalf("copy: %q %v, want %v", qid, err, want)
	}

	if err := f.s.Abort(f.ctx, acc, f.now().Add(time.Hour)); err != nil {
		f.t.Fatal(err)
	}
}

func copyEnvelope(id, binding string, expires time.Time) queue.Envelope {
	env := envelope(1, "a")
	env.Prepared, env.Copy = true, &queue.Copy{ID: id, Binding: binding, Expires: expires}

	return env
}

// testCopyReplay (M6.1): the second submission of a prepared copy, stored
// with other trace fields, gets the first queue ID and leaves no job; its
// acceptance can be aborted. Another binding under the same ID is refused.
// The receipt survives a restart and the end of the job, and goes after
// the grant's expiry.
func testCopyReplay(f *fixture) {
	t := f.t
	expires := Start.Add(2 * time.Hour)

	_, first, err := f.tryPublish(copyEnvelope("c1", "b1", expires), body)
	if err != nil {
		t.Fatal(err)
	}

	if j := f.job(first); j.Env.Copy != nil || !j.Env.Prepared {
		t.Fatalf("job envelope %+v", j.Env)
	}

	jobs := 1

	replayed := func(when string) {
		t.Helper()

		acc, qid, err := f.tryPublish(copyEnvelope("c1", "b1", expires), append([]byte("Received: again\r\n"), body...))
		if !errors.Is(err, queue.ErrReplayed) || qid != first {
			t.Fatalf("%s: %q %v, want %q replayed", when, qid, err, first)
		}

		if err := f.s.Abort(f.ctx, acc, f.now().Add(time.Hour)); err != nil {
			t.Fatalf("%s: abort: %v", when, err)
		}

		if cs := f.selectAll(); len(cs) != jobs {
			t.Fatalf("%s: %d jobs, want %d", when, len(cs), jobs)
		}
	}

	replayed("at once")
	f.reopen()
	replayed("after a restart")

	f.refusedCopy(copyEnvelope("c1", "b2", expires), queue.ErrCopyConflict)

	if _, other, err := f.tryPublish(copyEnvelope("c2", "b1", expires), body); err != nil || other == first {
		t.Fatalf("other copy: %q %v", other, err)
	}

	jobs = 2

	f.advance(2*time.Hour + queue.CopyReceiptSlack - time.Second)
	replayed("just before the receipt ends")
	f.advance(2 * time.Second)
	f.reopen()

	// The ID is free again, but not for a grant that has ended.
	f.refusedCopy(copyEnvelope("c1", "b1", expires), queue.ErrCopyExpired)

	if _, again, err := f.tryPublish(copyEnvelope("c1", "b2", f.now().Add(time.Hour)), body); err != nil || again == first {
		t.Fatalf("after the receipt ended: %q %v", again, err)
	}
}

// testCopyRenewed: a repetition under a later grant extends the receipt,
// also across a restart, and one under an earlier grant does not shorten
// it. Many outlived receipts never keep a copy's own ID occupied.
func testCopyRenewed(f *fixture) {
	t := f.t

	_, first, err := f.tryPublish(copyEnvelope("r", "b", Start.Add(time.Hour)), body)
	if err != nil {
		t.Fatal(err)
	}

	for _, d := range []time.Duration{5 * time.Hour, 2 * time.Hour} {
		if _, qid, err := f.tryPublish(copyEnvelope("r", "b", Start.Add(d)), body); !errors.Is(err, queue.ErrReplayed) || qid != first {
			t.Fatalf("grant of %v: %q %v", d, qid, err)
		}
	}

	f.advance(5 * time.Hour)
	f.reopen()

	if _, qid, err := f.tryPublish(copyEnvelope("r", "b", Start.Add(7*time.Hour)), body); !errors.Is(err, queue.ErrReplayed) || qid != first {
		t.Fatalf("after the first grant: %q %v", qid, err)
	}

	const n = 70

	name := func(i int) string { return "old" + strconv.Itoa(i) }

	for i := range n {
		if _, _, err := f.tryPublish(copyEnvelope(name(i), "b", f.now().Add(time.Hour)), body); err != nil {
			t.Fatal(err)
		}
	}

	f.advance(time.Hour + queue.CopyReceiptSlack)

	if _, _, err := f.tryPublish(copyEnvelope(name(n-1), "other", f.now().Add(time.Hour)), body); err != nil {
		t.Fatalf("outlived receipt: %v", err)
	}
}

// testCopyRace: of concurrent publications of one copy exactly one
// releases a job, and every other one names it.
func testCopyRace(f *fixture) {
	t := f.t

	const n = 8

	env := copyEnvelope("race", "b", Start.Add(time.Hour))
	accs := make([]queue.AcceptanceID, n)

	for i := range accs {
		accs[i], _ = f.prepare()
		f.write(accs[i], body)
	}

	var (
		wg   sync.WaitGroup
		qids = make([]queue.QueueID, n)
		errs = make([]error, n)
	)

	for i := range accs {
		wg.Go(func() { qids[i], errs[i] = f.s.Publish(f.ctx, accs[i], env, int64(len(body)), sum(body), policy) })
	}

	wg.Wait()

	released := 0

	for i := range accs {
		switch {
		case errs[i] == nil:
			released++
		case !errors.Is(errs[i], queue.ErrReplayed):
			t.Errorf("publication %d: %v", i, errs[i])
		}

		if qids[i] != qids[0] || qids[i] == "" {
			t.Errorf("publication %d names %q, the first %q", i, qids[i], qids[0])
		}
	}

	if cs := f.selectAll(); released != 1 || len(cs) != 1 {
		t.Fatalf("%d released, %d jobs", released, len(cs))
	}
}
