package storetest

import (
	"bytes"
	"fmt"
	"slices"
	"time"

	"github.com/croessner/switchpost/internal/queue"
)

// testPrepareLate: a preparation cannot be published once its time is over, whether
// a sweep has seen it or not, and an ID that ended and was forgotten starts nothing
// new. A repeat with another queue ID or purpose is a conflict.
func testPrepareLate(f *fixture) {
	t := f.t

	acc, _ := f.prepare() // for an hour
	f.write(acc, body)

	_, err := f.s.PrepareAs(f.ctx, acc, queue.QueueID(queue.NewAcceptanceID()), f.now().Add(time.Hour))
	is(t, "another queue ID", err, queue.ErrConflict)

	_, err = f.s.PrepareReport(f.ctx, acc, f.now().Add(time.Hour))
	is(t, "another purpose", err, queue.ErrConflict)

	end := f.now().Add(time.Hour)
	f.advance(time.Hour + time.Minute)

	_, err = f.s.Publish(f.ctx, acc, envelope(1, "a"), int64(len(body)), sum(body), policy)
	is(t, "a late publication", err, queue.ErrAborted)

	f.sweepAll()
	f.reclaimAll()
	f.advance(queue.OrphanGrace + time.Minute)
	f.sweepAll()

	if st, _ := f.clarify(acc, ""); st != queue.ClarifyUnknown {
		t.Fatalf("the record is still there: %s", st)
	}

	_, err = f.s.Prepare(f.ctx, acc, end)
	is(t, "a forgotten ID", err, queue.ErrAborted)
}

// slowReader lets the clock pass while it is read.
type slowReader struct {
	r    *bytes.Reader
	then func()
}

func (s *slowReader) Read(p []byte) (int, error) {
	if s.then != nil {
		s.then()
		s.then = nil
	}

	return s.r.Read(p)
}

// testWriteLate: a sweep aborts a preparation whose time is over although its
// content is still being written, and nothing of it can be published.
func testWriteLate(f *fixture) {
	t := f.t
	acc, _ := f.prepare()

	_, _, err := f.s.WriteContent(f.ctx, acc, &slowReader{r: bytes.NewReader(body), then: func() {
		f.advance(time.Hour + time.Minute)
		f.sweepAll()
	}})
	is(t, "content after the end", err, queue.ErrAborted)

	if st, _ := f.clarify(acc, ""); st != queue.ClarifyAborted {
		t.Fatalf("the preparation is %s", st)
	}
}

// testSelectBehind: recipients that cannot go now never hide those behind them, new
// work and retries come apart, and the longest due go first.
func testSelectBehind(f *fixture) {
	t := f.t
	n := queue.MaxBundle + 3
	env := envelope(n, "a")

	for i := range n {
		env.Recipients[i].Effective = fmt.Sprintf("r%d@blocked.test", i)
		if i >= queue.MaxBundle {
			env.Recipients[i].Effective = fmt.Sprintf("r%d@open.test", i)
		}
	}

	_, qid := f.publish(env, body)

	open := func(c *queue.Candidate) bool {
		c.Keep(func(k int) bool { return queue.Domain(c.Addrs[k]) == "open.test" })

		return true
	}

	cs, err := f.s.Select(f.ctx, 10, open)
	if err != nil || len(cs) != 1 || !slices.Equal(cs[0].Rcpts, []int{n - 3, n - 2, n - 1}) || len(cs[0].Selected) != 3 {
		t.Fatalf("behind blocked recipients: %+v %v", cs, err)
	}

	if cs := f.selectAll(); len(cs) != 1 || len(cs[0].Rcpts) != queue.MaxBundle {
		t.Fatalf("a bundle: %+v", cs)
	}

	// The last but one is tried first and due again; then the last.
	for _, i := range []int{n - 2, n - 1} {
		f.report(f.leaseOf(qid, "a", i), i, queue.OutcomeDeferred)
		f.advance(time.Second)
	}

	f.advance(policy.MaxInterval)

	cs = f.selectAll()
	if len(cs) != 2 || cs[0].Retry == cs[1].Retry {
		t.Fatalf("new work and retries: %+v", cs)
	}

	retry := cs[0]
	if !retry.Retry {
		retry = cs[1]
	}

	if !slices.IsSortedFunc(retry.Dues, time.Time.Compare) || len(retry.Rcpts) != 2 {
		t.Errorf("retries out of due order: %+v", retry)
	}
}

// testHandedLifetime: a recipient another instance handed over ends with the time it
// had left there, the others with queue.max_age.
func testHandedLifetime(f *fixture) {
	env := envelope(2, "a")
	env.Recipients[1].Expires = f.now().Add(time.Minute)
	_, qid := f.publish(env, body)

	f.advance(2 * time.Minute)
	f.expireAll()

	if j := f.job(qid); j.Rcpts[0].State != queue.StateReady || j.Rcpts[1].State != queue.StateFailed || j.Rcpts[1].Reason != queue.ReasonExpired {
		f.t.Errorf("after the handed over lifetime: %+v", j.Rcpts)
	}
}
