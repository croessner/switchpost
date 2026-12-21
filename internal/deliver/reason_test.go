package deliver

import (
	"context"
	"errors"
	"net"
	"syscall"
	"testing"

	"github.com/croessner/switchpost/internal/ipc/queuewire"
)

// A dial that fails says something about the endpoint only when the name
// resolved and the attempt was still running.
func TestDialReason(t *testing.T) {
	live := context.Background()
	ended, cancel := context.WithCancel(live)
	cancel()

	refused := &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED}
	dns := &net.OpError{Op: "dial", Net: "tcp", Err: &net.DNSError{Err: "no such host", Name: "mx.example.test", IsNotFound: true}}

	for _, c := range []struct {
		ctx  context.Context
		err  error
		want string
	}{
		{live, refused, queuewire.ReasonConnect},
		{live, errors.New("i/o timeout"), queuewire.ReasonConnect},
		{live, dns, queuewire.ReasonResolve},
		{ended, refused, queuewire.ReasonCancelled},
		{ended, dns, queuewire.ReasonCancelled},
	} {
		if got := dialReason(c.ctx, c.err); got != c.want {
			t.Errorf("dialReason(%v): %s, want %s", c.err, got, c.want)
		}
	}
}

// A deferral at the greeting or EHLO after the attempt ended is the
// sender's, not the endpoint's.
func TestStopReason(t *testing.T) {
	live := context.Background()
	ended, cancel := context.WithCancel(live)
	cancel()

	for _, c := range []struct {
		ctx     context.Context
		held    bool
		outcome string
		reason  string
		want    string
	}{
		{live, false, queuewire.OutcomeDeferred, queuewire.ReasonGreeting, queuewire.ReasonGreeting},
		{ended, false, queuewire.OutcomeDeferred, queuewire.ReasonGreeting, queuewire.ReasonCancelled},
		{ended, false, queuewire.OutcomeDeferred, queuewire.ReasonHello, queuewire.ReasonCancelled},
		{ended, false, queuewire.OutcomeDeferred, "smtp.rcpt", "smtp.rcpt"},
		{ended, false, queuewire.OutcomeFailed, queuewire.ReasonGreeting, queuewire.ReasonGreeting},
		{live, true, queuewire.OutcomeDeferred, "smtp.data", queuewire.ReasonHeld},
		{live, true, queuewire.OutcomeRelayed, "smtp.final", "smtp.final"},
	} {
		r := queuewire.Result{Outcome: c.outcome, Reason: c.reason}
		if stopReason(c.ctx, c.held, &r); r.Reason != c.want {
			t.Errorf("%+v: %s, want %s", c, r.Reason, c.want)
		}
	}
}
