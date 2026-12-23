package service

import (
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/ipc"
	"github.com/croessner/switchpost/internal/ipc/queuewire"
	"github.com/croessner/switchpost/internal/queue"
)

// TestResultsDelayAt (M3.5 WP-7): a hook's nextDsnAt travels with a
// deferral only; with another outcome the report is malformed.
func TestResultsDelayAt(t *testing.T) {
	at := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

	out, err := results([]queuewire.Result{{Recipient: 0, Outcome: queuewire.OutcomeDeferred, Code: 451, Enhanced: "4.7.1", Reason: "hook.deferred", DelayAt: at}})
	if err != nil || !out[0].DelayAt.Equal(at) {
		t.Fatalf("deferral: %+v %v", out, err)
	}

	for _, o := range []string{queuewire.OutcomeDelivered, queuewire.OutcomeFailed, queuewire.OutcomeDiscarded} {
		if _, err := results([]queuewire.Result{{Recipient: 0, Outcome: o, DelayAt: at}}); !errors.Is(err, ipc.ErrMalformed) {
			t.Errorf("%s with a delay time: %v", o, err)
		}
	}
}

// TestWireLeaseReport (M3.5 WP-7b): a generated report
// names its original in the lease, so deliver runs the dsn stage; an
// administrative alert does not, and passes the ordinary stages.
// TestSigned: only submitted mail is signed, never a report, an alert
// or automatic copies, and only with dkim2.sign; a signed candidate
// keeps one recipient (M3.5 WP-7c2).
func TestSigned(t *testing.T) {
	on, off := &Service{cfg: Config{SignSubmitted: true, SignNullSender: []string{"mailbox"}}}, &Service{cfg: Config{SignNullSender: []string{"mailbox"}}}
	sub := queue.Job{Env: queue.Envelope{Account: "acct-1", From: "a@x.test"}}
	auto := queue.Job{Env: queue.Envelope{Account: "mailbox"}}
	rep := queue.Job{Env: queue.Envelope{Account: "acct-1", Report: &queue.ReportOf{QueueID: "Q0", Alert: true}}}

	switch {
	case !on.signed(sub, queue.Candidate{}):
		t.Error("submitted mail not signed")
	case off.signed(sub, queue.Candidate{}):
		t.Error("signed without dkim2.sign")
	case !on.signed(auto, queue.Candidate{}), off.signed(auto, queue.Candidate{}):
		t.Error("automatic mail of a trusted account")
	case on.signed(queue.Job{Env: queue.Envelope{Account: "acct-1"}}, queue.Candidate{}):
		t.Error("a null sender of any account signed")
	case on.signed(queue.Job{Env: queue.Envelope{From: "a@x.test"}}, queue.Candidate{}):
		t.Error("mail nobody submitted signed")
	case on.signed(rep, queue.Candidate{}):
		t.Error("a generated report or alert signed")
	case on.signed(sub, queue.Candidate{Hidden: true}):
		t.Error("automatic copies signed")
	}

	c := queue.Candidate{Rcpts: []int{2, 5}, Addrs: []string{"a@x.test", "b@x.test"}, Selected: []bool{true, false}, Bound: []string{"e1", "e1"}}
	if capRecipients(&c, 1); !slices.Equal(c.Rcpts, []int{2}) || len(c.Addrs) != 1 || len(c.Selected) != 1 || len(c.Bound) != 1 {
		t.Fatalf("one recipient: %+v", c)
	}
}

func TestWireLeaseReport(t *testing.T) {
	for _, tc := range []struct {
		rep  *queue.ReportOf
		want string
	}{
		{nil, ""},
		{&queue.ReportOf{QueueID: "Q0", Recipients: []int{0}}, "Q0"},
		{&queue.ReportOf{QueueID: "Q0", Recipients: []int{0}, Delayed: true}, "Q0"},
		{&queue.ReportOf{QueueID: "Q0", Recipients: []int{0}, Alert: true}, ""},
	} {
		j := queue.Job{Env: queue.Envelope{Report: tc.rep, Recipients: []queue.Recipient{{Original: "a@example.test", Effective: "a@example.test", Route: "relay"}}}}

		if got := wireLease(j, queue.Candidate{QID: "Q1", Route: "relay"}, queue.Lease{Rcpts: []int{0}}).Report; got != tc.want {
			t.Errorf("%+v: report %q, want %q", tc.rep, got, tc.want)
		}
	}
}
