package storetest

import (
	"time"

	"github.com/croessner/switchpost/internal/queue"
)

// testClass (M7.1): the class accepted at the first publication travels
// with candidates, leases and the job and survives a reopen; a repeated
// publication with another suggestion keeps it.
func testClass(f *fixture) {
	t := f.t
	acc, _ := f.prepare()
	f.write(acc, body)

	env := envelope(1, "a")
	env.Class = "bulk"

	qid, err := f.s.Publish(f.ctx, acc, env, int64(len(body)), sum(body), policy)
	if err != nil {
		t.Fatal(err)
	}

	env.Class = "transactional"

	if again, err := f.s.Publish(f.ctx, acc, env, int64(len(body)), sum(body), policy); err != nil || again != qid {
		t.Fatalf("repeated publication: %q %v", again, err)
	}

	f.reopen()

	if cs := f.selectAll(); len(cs) != 1 || cs[0].Class != "bulk" || f.job(qid).Env.Class != "bulk" {
		t.Fatalf("class of the candidate %+v and the job %q", cs, f.job(qid).Env.Class)
	}

	f.lease()

	if as, err := f.s.Active(f.ctx); err != nil || len(as) != 1 || as[0].Class != "bulk" {
		t.Fatalf("active leases %+v %v", as, err)
	}
}

// testRetryProfile (M7.1): an accepted profile spaces the next attempt
// more widely, never less, keeps the count of failures and attempts and
// has no effect on a known next time or without an attempt.
func testRetryProfile(f *fixture) {
	t := f.t
	wide := &queue.RetryProfile{InitialInterval: 30 * time.Minute, MaxInterval: 8 * time.Hour}
	short := &queue.RetryProfile{InitialInterval: time.Second, MaxInterval: time.Minute}

	normal, _ := policy.Delay(1, f.env.Rand)
	advised, _ := policy.Advised(wide, 1, f.env.Rand)

	if advised != 30*time.Minute || normal >= advised {
		t.Fatalf("advised %v, normal %v", advised, normal)
	}

	known := f.now().Add(20 * time.Minute)

	for name, tc := range map[string]struct {
		res  queue.Result
		want time.Duration
	}{
		"wide":       {queue.Result{Code: 451, Profile: wide}, advised},
		"shorter":    {queue.Result{Code: 451, Profile: short}, normal},
		"known time": {queue.Result{Code: 451, Profile: wide, NotBefore: known}, 20 * time.Minute},
		"no attempt": {queue.Result{Reason: queue.ReasonLuaDeferred, Profile: wide}, normal},
	} {
		_, qid := f.publish(envelope(1, "a"), body)

		l, err := f.s.Lease(f.ctx, queue.Candidate{QID: qid, Route: "a", Rcpts: []int{0}})
		if err != nil {
			t.Fatal(err)
		}

		tc.res.Outcome = queue.OutcomeDeferred

		if err := f.s.Report(f.ctx, queue.Token(l.Token), []queue.Result{tc.res}); err != nil {
			t.Fatal(err)
		}

		if r := f.job(qid).Rcpts[0]; !r.Due.Equal(f.now().Add(tc.want)) || r.State != queue.StateDeferred {
			t.Errorf("%s: due in %v, want %v", name, r.Due.Sub(f.now()), tc.want)
		}
	}
}
