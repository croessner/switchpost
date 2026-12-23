package deliver

import (
	"bytes"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/ipc/queuewire"
	"github.com/croessner/switchpost/internal/metrics"
	"github.com/croessner/switchpost/smtp"
)

func render(t *testing.T, reg *metrics.Registry) string {
	t.Helper()

	var b bytes.Buffer
	if err := reg.WriteText(&b); err != nil {
		t.Fatal(err)
	}

	return b.String()
}

func wantLines(t *testing.T, text string, lines ...string) {
	t.Helper()

	for _, l := range lines {
		if !strings.Contains(text, l+"\n") {
			t.Errorf("missing %q in\n%s", l, text)
		}
	}
}

// TestTelemetrySession (M4.5 WP-4b): every RCPT written to the peer
// counts, refusals and retries included; local decisions and recipients
// never sent do not; replies count by class; a service login that did
// not complete counts by route and class.
func TestTelemetrySession(t *testing.T) {
	reg := metrics.New(0)
	tel := NewTelemetry(reg, "MX.Kunde.example")

	tel.session("relay", false, smtp.Result{RcptWritten: []bool{true, true, true, false, true, false}, Recipients: []smtp.RecipientResult{
		{Outcome: smtp.OutcomeAccepted, Phase: smtp.PhaseFinal, Reply: smtp.Reply{Code: 250}},
		{Outcome: smtp.OutcomeTemporary, Phase: smtp.PhaseRcpt, Reply: smtp.Reply{Code: 451}},
		{Outcome: smtp.OutcomePermanent, Phase: smtp.PhaseRcpt, Reply: smtp.Reply{Code: 550}},
		{Outcome: smtp.OutcomeTemporary, Phase: smtp.PhaseRcpt, Local: true},
		{Outcome: smtp.OutcomeTemporary, Phase: smtp.PhaseMail, Reply: smtp.Reply{Code: 421}},
		{Outcome: smtp.OutcomeTemporary, Phase: smtp.PhaseRcpt, Local: true, Hooked: true},
	}})

	tel.session("submit", true, smtp.Result{Recipients: []smtp.RecipientResult{
		{Outcome: smtp.OutcomeTemporary, Phase: smtp.PhaseRcpt, Local: true, Hooked: true},
		{Outcome: smtp.OutcomePermanent, Phase: smtp.PhaseAuth, Reply: smtp.Reply{Code: 535}},
	}})
	tel.session("submit", true, smtp.Result{Recipients: []smtp.RecipientResult{
		{Outcome: smtp.OutcomeTemporary, Phase: smtp.PhaseAuth},
	}})
	// A local decision at AUTH, such as a mechanism the profile cannot
	// use, is no refused login.
	tel.session("submit", true, smtp.Result{Recipients: []smtp.RecipientResult{
		{Outcome: smtp.OutcomePermanent, Phase: smtp.PhaseAuth, Reply: smtp.Reply{Code: 530}, Local: true},
	}})
	// A login that succeeded is no failure.
	tel.session("submit", true, smtp.Result{RcptWritten: []bool{true}, Recipients: []smtp.RecipientResult{
		{Outcome: smtp.OutcomeAccepted, Phase: smtp.PhaseFinal, Reply: smtp.Reply{Code: 250}},
	}})

	tel.attempt("relay", 2*time.Second, []queuewire.Result{{Outcome: queuewire.OutcomeRelayed}, {Outcome: queuewire.OutcomeDeferred}})

	tel.attempt("relay", time.Second, []queuewire.Result{{Outcome: queuewire.OutcomeDeferred, Reason: "budget.wait"}})

	text := render(t, reg)
	wantLines(t, text,
		`switchpost_delivery_cycles_total{route="relay"} 2`,
		`switchpost_egress_recipient_attempts_total{egress="mx.kunde.example"} 5`,
		`switchpost_egress_smtp_replies_total{egress="mx.kunde.example",class="2xx"} 2`,
		`switchpost_egress_smtp_replies_total{egress="mx.kunde.example",class="4xx"} 2`,
		`switchpost_egress_smtp_replies_total{egress="mx.kunde.example",class="5xx"} 2`,
		`switchpost_smtp_auth_failures_total{route="submit",class="5xx"} 1`,
		`switchpost_smtp_auth_failures_total{route="submit",class="none"} 1`,
		`switchpost_delivery_attempts_total{route="relay"} 1`,
		`switchpost_recipient_results_total{route="relay",outcome="relayed"} 1`,
		`switchpost_recipient_results_total{route="relay",outcome="deferred"} 2`,
	)

	var nilTel *Telemetry
	nilTel.session("relay", true, smtp.Result{})
	nilTel.attempt("relay", 0, nil)
	nilTel.blocked("ip", 1, time.Second)
	nilTel.window(nil)
}

// TestBudgetScopesAndPeaks (M4.5 WP-4b): a claim held back by the
// source total carries scope ip, one held back by its destination limit
// domain; the window gauges show the window closest to its limit, keep
// a multi-hour destination window across compaction and read 0 of 0
// once it expired (S3).
func TestBudgetScopesAndPeaks(t *testing.T) {
	clk := &budgetClock{t: time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)}

	b, err := OpenBudgets(budgetDir(t), map[netip.Addr][]Limit{egressIP: perMinute(5)}, 4*time.Hour, clk.now)
	if err != nil {
		t.Fatal(err)
	}

	defer func() { _ = b.Close() }()

	reg := metrics.New(0)
	tel := NewTelemetry(reg, "mx1")
	threeHours := []Limit{{Window: 3 * time.Hour, Max: 2}}

	// Two to a domain limited to 2 in three hours: the third waits.
	c := claims("partner.example", 3, threeHours)

	_, _, r, err := b.Reserve(egressIP, c)
	if err != nil {
		t.Fatal(err)
	}

	if err := b.Settle(r, nil); err != nil {
		t.Fatal(err)
	}

	if c[0].Scope != "" || c[2].Scope != "domain" {
		t.Fatalf("scopes %q %q", c[0].Scope, c[2].Scope)
	}

	// Three more fit the source total of 5, the fourth waits for it.
	c = claims("shop.example", 4, perMinute(100))

	_, _, r, err = b.Reserve(egressIP, c)
	if err != nil {
		t.Fatal(err)
	}

	if err := b.Settle(r, nil); err != nil {
		t.Fatal(err)
	}

	if c[3].Scope != "ip" {
		t.Fatalf("scope %q", c[3].Scope)
	}

	// The check before dialing blocks a session that has no room at all.
	c = claims("shop.example", 2, perMinute(100))
	if _, blocked := b.Peek(egressIP, c); !blocked || c[0].Scope != "ip" {
		t.Fatalf("peek: %v %q", blocked, c[0].Scope)
	}

	gauges := func(lines ...string) {
		t.Helper()

		tel.window(b.Peaks())
		wantLines(t, render(t, reg), lines...)
	}

	gauges(
		`switchpost_egress_window_used{egress="mx1",scope="ip"} 5`,
		`switchpost_egress_window_limit{egress="mx1",scope="ip"} 5`,
		`switchpost_egress_window_used{egress="mx1",scope="domain"} 2`,
		`switchpost_egress_window_limit{egress="mx1",scope="domain"} 2`,
	)

	// Past the hour a reservation compacts the journal: the domain's
	// three-hour window still shows.
	clk.add(90 * time.Minute)

	if _, _, r, err = b.Reserve(egressIP, claims("other.example", 1, nil)); err != nil {
		t.Fatal(err)
	}

	if err := b.Settle(r, nil); err != nil {
		t.Fatal(err)
	}

	gauges(
		`switchpost_egress_window_used{egress="mx1",scope="domain"} 2`,
		`switchpost_egress_window_limit{egress="mx1",scope="domain"} 2`,
	)

	// After the window and another compaction nothing is left of it.
	clk.add(3 * time.Hour)

	if _, _, r, err = b.Reserve(egressIP, claims("other.example", 1, nil)); err != nil {
		t.Fatal(err)
	}

	if err := b.Settle(r, nil); err != nil {
		t.Fatal(err)
	}

	gauges(
		`switchpost_egress_window_used{egress="mx1",scope="domain"} 0`,
		`switchpost_egress_window_limit{egress="mx1",scope="domain"} 0`,
	)
}

// TestTelemetryPrime: the counters the alert rules
// watch exist at zero before the first failure, login failures only for
// routes with a service login.
func TestTelemetryPrime(t *testing.T) {
	reg := metrics.New(0)
	tel := NewTelemetry(reg, "mx1")
	tel.prime(map[string]Route{"relay": {Auth: &smtp.ClientAuth{}}, "mx": {}})

	text := render(t, reg)
	wantLines(t, text,
		`switchpost_egress_rate_blocks_total{egress="mx1",scope="ip"} 0`,
		`switchpost_egress_rate_blocks_total{egress="mx1",scope="domain"} 0`,
		`switchpost_egress_rate_blocks_total{egress="mx1",scope="unavailable"} 0`,
		`switchpost_smtp_auth_failures_total{route="relay",class="4xx"} 0`,
		`switchpost_smtp_auth_failures_total{route="relay",class="5xx"} 0`,
		`switchpost_smtp_auth_failures_total{route="relay",class="none"} 0`,
	)

	if strings.Contains(text, `route="mx"`) {
		t.Fatalf("a route without a login was primed:\n%s", text)
	}

	(*Telemetry)(nil).prime(nil)
}
