// Package storetest pins the store-neutral queue.Store contract. Every
// store runs the same suite (M2.1): FileQueueStore in its package tests,
// PostgreSQLQueueStore against the isolated test database. Store-specific
// behavior (journal, fail-stop, locks, capacity accounting details) stays in
// each store's own tests.
package storetest

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"sync"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/clock"
	"github.com/croessner/switchpost/internal/queue"
)

// Start is the suite's fixed start time.
var Start = time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)

// Env is what a backend must configure its store with.
type Env struct {
	Clock *clock.Manual
	Retry queue.RetryPolicy
	// Rand is the jitter source.
	Rand func() float64
	// MaxMessages bounds the acceptances and jobs that hold content; zero
	// means the suite's default of 1000.
	MaxMessages int64
	// MaxBytes bounds the content bytes; zero means the suite's default
	// of 1 GiB.
	MaxBytes int64
	// Quotas are the admission quotas the store charges (M3.4 WP-8b).
	Quotas []queue.QuotaProfile
	// Hold bounds the messages held at acceptance (M13.1).
	Hold queue.HoldLimits
	// Tuning are the store's own settings (M15.1).
	Tuning queue.Tuning
	// CopyEnded receives the automatic copies Expire ends; the suite
	// sets it, and the backend passes it to the store.
	CopyEnded func(queue.EndedCopy)
}

// Backend creates one empty backing store for env and returns a function
// that opens it. The suite closes a store before it opens the same backing
// store again; it closes the last one itself.
type Backend func(t *testing.T, env Env) (open func() (queue.Store, error))

// manyAttempts is policy with room for more attempts than the history
// keeps.
var manyAttempts = queue.RetryPolicy{InitialInterval: 5 * time.Minute, MaxInterval: 4 * time.Hour, MaxAttempts: 100, MaxAge: 120 * time.Hour, JitterPercent: 50}

// policy is the suite's retry policy: 5 minutes doubling, 50 % jitter.
var policy = queue.RetryPolicy{InitialInterval: 5 * time.Minute, MaxInterval: 4 * time.Hour, MaxAttempts: 3, MaxAge: 120 * time.Hour, JitterPercent: 50}

// Run runs the contract suite against b.
func Run(t *testing.T, b Backend) {
	t.Helper()

	for _, tc := range []struct {
		name string
		f    func(*fixture)
		env  Env
	}{
		{"prepare", testPrepare, Env{}},
		{"the inventory counts open work", testInventory, Env{}},
		{"prepare clamps the deadline", testPrepareClamp, Env{}},
		{"a preparation ends with its time", testPrepareLate, Env{}},
		{"content still written when its time ends", testWriteLate, Env{}},
		{"a handed over lifetime ends earlier", testHandedLifetime, Env{}},
		{"blocked recipients hide none", testSelectBehind, Env{}},
		{"content retry", testContentRetry, Env{}},
		{"publish", testPublish, Env{}},
		{"publish refuses wrong data", testPublishRefusals, Env{}},
		{"publish keeps the account", testPublishAccount, Env{}},
		{"a chosen queue ID", testPrepareAs, Env{}},
		{"what hooks keep with a message", testHookData, Env{}},
		{"occupancy, staged limit and lease terms", testTuning, Env{MaxBytes: 1000, Tuning: queue.Tuning{MaxStagedBytes: 100, OrphanGrace: 2 * time.Minute, LeaseDuration: 30 * time.Second, LeaseMax: time.Minute}}},
		{"an operator retries, moves and cancels", testChange, Env{}},
		{"route properties bind with the route", testRouteOverride, Env{}},
		{"a removed recipient has a final state", testRemovedRecipient, Env{}},
		{"a hold at acceptance", testAcceptHold, Env{Hold: queue.HoldLimits{MaxMessages: 2, MaxBytes: 1000}}},
		{"a repeated prepared copy keeps its first queue ID", testCopyReplay, Env{}},
		{"concurrent publications of one prepared copy release one", testCopyRace, Env{}},
		{"the receipt of a prepared copy follows its latest grant", testCopyRenewed, Env{}},
		{"a repeated native submission keeps its first queue ID", testSubmission, Env{}},
		{"the record of a native submission outlives its job", testSubmissionWindow, Env{}},
		{"the record of a native submission outlives its claim", testSubmissionAhead, Env{}},
		{"concurrent publications of one native submission release one", testSubmissionRace, Env{}},
		{"the delivery class of the first publication stands", testClass, Env{}},
		{"a retry profile only widens the delay", testRetryProfile, Env{}},
		{"an expired automatic copy is reported", testCopyEnded, Env{}},
		{"a failed automatic copy leaves a durable record", testCopyFailures, Env{}},
		{"an archive copy fails after mailbox success", testArchiveAfterMailbox, Env{}},
		{"a report discharges its obligations", testReportDischarge, Env{}},
		{"NOTIFY decides the report obligation", testReportNotify, Env{}},
		{"a success report is owed where asked", testReportSuccess, Env{}},
		{"NOTIFY decides a failure at the attempt cap", testReportNotifyExpiry, Env{}},
		{"a local end keeps the last reply", testTermination, Env{}},
		{"a delay notice is recorded once", testDelayNotice, Env{}},
		{"a hook reschedules a delay notice", testDelayReschedule, Env{}},
		{"an expanded report is owed from publication", testExpandedReport, Env{}},
		{"a failed report owes the double-bounce alert", testDoubleBounce, Env{}},
		{"a report may use the headroom of a full queue", testReportHeadroom, Env{MaxMessages: 1, MaxBytes: 1000}},
		{"lease stores the egress binding", testLeaseBinding, Env{}},
		{"local egress deferrals cost no attempt", testNoAttempt, Env{}},
		{"publish keeps the origins", testPublishOrigins, Env{}},
		{"automatic copies never share a lease with visible recipients", testHiddenApart, Env{}},
		{"automatic copies carry no report obligation", testHiddenNoReport, Env{}},
		{"abort", testAbort, Env{}},
		{"abort of an unknown acceptance locks it", testAbortLock, Env{}},
		{"clarify", testClarify, Env{}},
		{"lease", testLease, Env{}},
		{"renew stops at the fixed end", testRenew, Env{}},
		{"stale tokens", testStale, Env{}},
		{"concurrent leases of one recipient", testLeaseRace, Env{}},
		{"concurrent leases respect the slots of a message", testSlotRace, Env{}},
		{"report racing its expiry", testReportExpireRace, Env{}},
		{"a stale result never changes a newer attempt", testStaleResult, Env{}},
		{"uncertainty stays with its recipient", testUncertaintyIsolated, Env{}},
		{"report changes only leased recipients", testReport, Env{}},
		{"expire", testExpire, Env{}},
		{"a possible handoff stays in doubt until final", testDoubt, Env{}},
		{"select in due order", testSelectOrder, Env{}},
		{"select keeps looking until limit kept", testSelectKept, Env{}},
		{"retry time from the random source", testRetryTime, Env{}},
		{"a hook's discard and next attempt time", testHookOutcomes, Env{}},
		{"a transaction a hook skipped is no attempt", testHookSkipped, Env{}},
		{"waiting for the egress budget is no failure", testBudgetWait, Env{}},
		{"a recipient left out by LIMITS is due at once", testLimited, Env{}},
		{"route selection binds a recipient to its route", testRouteSelected, Env{}},
		{"an attempted recipient keeps its route", testRouteAttempted, Env{}},
		{"a lost lease leaves the route unbound", testRouteLostLease, Env{}},
		{"a risk marker binds the route", testRouteRisk, Env{}},
		{"publications competing for the last quota slot admit one", testQuotaRace, Env{Quotas: []queue.QuotaProfile{
			{Key: queue.QuotaClientIP, Limits: []queue.QuotaLimit{{Window: time.Minute, Messages: 1}}},
		}}},
		{"a service's bytes are charged with the release", testServiceQuota, Env{Quotas: []queue.QuotaProfile{
			{Key: queue.QuotaService, Limits: []queue.QuotaLimit{{Window: time.Minute, Bytes: int64(2*len(body) + 1)}}},
		}}},
		{"admission quotas are charged with the release", testQuota, Env{Quotas: []queue.QuotaProfile{
			{Key: queue.QuotaClientIP, Limits: []queue.QuotaLimit{{Window: time.Minute, Messages: 2}, {Window: time.Hour, Accepted: 5}}},
			{Key: queue.QuotaAccount, Limits: []queue.QuotaLimit{{Window: time.Hour, Final: 4}}},
		}}},
		{"content", testContent, Env{}},
		{"sweep", testSweep, Env{}},
		{"maintenance passes rows it must keep", testMaintenanceProgress, Env{}},
		{"capacity", testCapacity, Env{MaxMessages: 1}},
		{"hold pauses the lifetime", testHoldPausesLifetime, Env{}},
		{"hold locks", testHoldLocks, Env{}},
		{"hold keeps completed branches", testHoldCompletedBranches, Env{}},
		{"release never retries early", testHoldNoPrematureRetry, Env{}},
		{"hold stops an ongoing attempt before the terminator", testHoldOngoingAttempt, Env{}},
		{"attempt cap under a hold", testHoldAttemptCap, Env{}},
		{"a hold that stops the last attempt never ends the recipient", testHoldStopsLastAttempt, Env{}},
		{"hold narrows selection", testHoldSelection, Env{}},
		{"hold racing leases", testHoldLeaseRace, Env{}},
		{"held rows never hide work", testHoldStarvation, Env{}},
		{"hold refusals", testHoldRefusals, Env{}},
		{"checked hold", testHoldChecked, Env{}},
		{"job listing", testJobListing, Env{}},
		{"attempt history", testAttemptHistory, Env{}},
		{"a new retry schedule", testSetRetry, Env{}},
		{"attempt history bound", testAttemptHistoryBound, Env{Retry: manyAttempts}},
		{"integrity hold", testIntegrityHold, Env{}},
		{"a changed lifetime reaches only new mail", testLifetimeNewMailOnly, Env{}},
		{"a hold after the lifetime keeps no budget", testHoldAfterLifetime, Env{}},
		{"the cursor steps with successful leases only", testCursor, Env{}},
		{"completion marks content for bounded deletion", testReclaim, Env{}},
		{"a marked message leaves the message count", testReclaimCapacity, Env{MaxMessages: 1}},
		{"an aborted preparation's content is reclaimed", testReclaimAbort, Env{}},
		{"a stale reader never reads other bytes", testStaleReader, Env{}},
		{"a pending report keeps content out of deletion", testReclaimReportPending, Env{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.f(newFixture(t, b, tc.env))
		})
	}
}

type fixture struct {
	t    *testing.T
	ctx  context.Context
	env  Env
	open func() (queue.Store, error)
	s    queue.Store

	mu     sync.Mutex
	copies []queue.EndedCopy
}

// endedCopies returns and clears the copies the store reported ended.
func (f *fixture) endedCopies() []queue.EndedCopy {
	f.mu.Lock()
	defer f.mu.Unlock()

	out := f.copies
	f.copies = nil

	return out
}

func newFixture(t *testing.T, b Backend, env Env) *fixture {
	t.Helper()

	env.Clock = clock.NewManual(Start)
	if env.Retry.MaxAttempts == 0 {
		env.Retry = policy
	}

	env.Rand = func() float64 { return 0.5 }

	if env.MaxBytes == 0 {
		env.MaxBytes = 1 << 30
	}

	if env.MaxMessages == 0 {
		env.MaxMessages = 1000
	}

	f := &fixture{t: t, ctx: context.Background()}
	env.CopyEnded = func(c queue.EndedCopy) {
		f.mu.Lock()
		defer f.mu.Unlock()

		f.copies = append(f.copies, c)
	}
	f.env, f.open = env, b(t, env)
	f.reopenFresh()

	t.Cleanup(func() {
		if f.s != nil {
			_ = f.s.Close()
		}
	})

	return f
}

func (f *fixture) reopenFresh() {
	f.t.Helper()

	s, err := f.open()
	if err != nil {
		f.t.Fatalf("open: %v", err)
	}

	f.s = s
}

// reopen closes the store and opens the same backing store again.
func (f *fixture) reopen() {
	f.t.Helper()

	if err := f.s.Close(); err != nil {
		f.t.Fatalf("close: %v", err)
	}

	f.s = nil
	f.reopenFresh()
}

func (f *fixture) now() time.Time { return f.env.Clock.Now() }

func (f *fixture) advance(d time.Duration) { f.env.Clock.Advance(d) }

func sum(b []byte) string {
	h := sha256.Sum256(b)

	return hex.EncodeToString(h[:])
}

func envelope(n int, route string) queue.Envelope {
	env := queue.Envelope{From: "sender@example.test"}

	for i := range n {
		a := fmt.Sprintf("rcpt%d@example.test", i)
		env.Recipients = append(env.Recipients, queue.Recipient{Original: a, Effective: a, Route: route})
	}

	return env
}

func (f *fixture) prepare() (queue.AcceptanceID, queue.QueueID) {
	f.t.Helper()

	acc := queue.NewAcceptanceID()

	qid, err := f.s.Prepare(f.ctx, acc, f.now().Add(time.Hour))
	if err != nil || qid == "" {
		f.t.Fatalf("prepare: %q %v", qid, err)
	}

	return acc, qid
}

func (f *fixture) write(acc queue.AcceptanceID, body []byte) {
	f.t.Helper()

	n, s, err := f.s.WriteContent(f.ctx, acc, bytes.NewReader(body))
	if err != nil || n != int64(len(body)) || s != sum(body) {
		f.t.Fatalf("write content: %d %q %v", n, s, err)
	}
}

// publish prepares, writes and publishes one message.
func (f *fixture) publish(env queue.Envelope, body []byte) (queue.AcceptanceID, queue.QueueID) {
	f.t.Helper()

	acc, qid := f.prepare()
	f.write(acc, body)

	got, err := f.s.Publish(f.ctx, acc, env, int64(len(body)), sum(body), f.env.Retry)
	if err != nil || got != qid {
		f.t.Fatalf("publish: %q %v (prepared %q)", got, err, qid)
	}

	return acc, qid
}

func (f *fixture) job(qid queue.QueueID) queue.Job {
	f.t.Helper()

	j, ok, err := f.s.Job(f.ctx, qid)
	if err != nil || !ok {
		f.t.Fatalf("job %s: %v %v", qid, ok, err)
	}

	return j
}

func (f *fixture) selectAll() []queue.Candidate {
	f.t.Helper()

	cs, err := f.s.Select(f.ctx, 100, func(*queue.Candidate) bool { return true })
	if err != nil {
		f.t.Fatalf("select: %v", err)
	}

	return cs
}

// lease selects and leases the first candidate.
func (f *fixture) lease() (queue.Candidate, queue.Lease) {
	f.t.Helper()

	cs := f.selectAll()
	if len(cs) == 0 {
		f.t.Fatal("nothing due")
	}

	l, err := f.s.Lease(f.ctx, cs[0])
	if err != nil {
		f.t.Fatalf("lease: %v", err)
	}

	return cs[0], l
}

func (f *fixture) expireAll() {
	f.t.Helper()

	for round := 0; ; round++ {
		if round == maxRounds {
			f.t.Fatalf("expire: still more after %d calls", maxRounds)
		}

		more, err := f.s.Expire(f.ctx)
		if err != nil {
			f.t.Fatalf("expire: %v", err)
		}

		if !more {
			return
		}
	}
}

// maxRounds bounds the calls of one maintenance pass; a store that keeps
// reporting more work without progress fails instead of hanging.
const maxRounds = 100

func (f *fixture) sweepAll() {
	f.t.Helper()

	for round := 0; ; round++ {
		if round == maxRounds {
			f.t.Fatalf("sweep: still more after %d calls", maxRounds)
		}

		more, err := f.s.Sweep(f.ctx)
		if err != nil {
			f.t.Fatalf("sweep: %v", err)
		}

		if !more {
			return
		}
	}
}

func (f *fixture) clarify(acc queue.AcceptanceID, s string) (queue.Clarification, queue.QueueID) {
	f.t.Helper()

	st, qid, err := f.s.Clarify(f.ctx, acc, s)
	if err != nil {
		f.t.Fatalf("clarify: %v", err)
	}

	return st, qid
}

func is(t *testing.T, what string, err, want error) {
	t.Helper()

	if !errors.Is(err, want) {
		t.Fatalf("%s: %v, want %v", what, err, want)
	}
}

func readAll(t *testing.T, rc io.ReadCloser) []byte {
	t.Helper()

	defer rc.Close()

	b, err := io.ReadAll(rc)
	if err != nil {
		t.Fatal(err)
	}

	return b
}
