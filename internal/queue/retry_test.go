package queue

import (
	"testing"
	"time"
)

func TestRetryCalculationExample(t *testing.T) {
	// ARCHITECTURE §5 "Calculation example".
	p := RetryPolicy{InitialInterval: 5 * time.Minute, MaxInterval: 4 * time.Hour, JitterPercent: 10}
	want := []time.Duration{5, 10, 20, 40, 80, 160, 240, 240, 240}

	for i, w := range want {
		if got := p.Base(int64(i + 1)); got != w*time.Minute {
			t.Fatalf("failure %d: base %v, want %v", i+1, got, w*time.Minute)
		}
	}

	if d, base := p.Delay(1, func() float64 { return 0.999999 }); base != 5*time.Minute || d < 5*time.Minute || d > 5*time.Minute+30*time.Second {
		t.Fatalf("first retry %v", d)
	}

	if d, _ := p.Delay(1, nil); d != 5*time.Minute {
		t.Fatalf("no jitter %v", d)
	}

	if d, _ := p.Delay(20, func() float64 { return 0.99 }); d != 4*time.Hour {
		t.Fatalf("capped %v", d)
	}

	// Saturation: a huge failure count never overflows.
	if got := p.Base(1 << 40); got != 4*time.Hour {
		t.Fatalf("saturated %v", got)
	}

	huge := RetryPolicy{InitialInterval: time.Duration(1 << 62), MaxInterval: time.Duration(1<<63 - 1)}
	if got := huge.Base(5); got != huge.MaxInterval {
		t.Fatalf("overflow guard %v", got)
	}
}

func TestValidID(t *testing.T) {
	if !ValidID(string(NewAcceptanceID())) || ValidID("ABC") || ValidID("0123456789abcdef0123456789abcdeg") {
		t.Fatal("ValidID")
	}
}

// TestSuccessReportOrigins: a path no single RCPT caused asks for a success report
// only when it took that wish over (M13.2), and never counts as a split.
func TestSuccessReportOrigins(t *testing.T) {
	added, plain := Via{Origin: NoOrigin, Notify: "SUCCESS"}, Via{Origin: NoOrigin}
	env := Envelope{Recipients: []Recipient{
		{Via: []Via{added}},
		{Via: []Via{added, {Origin: 0, Notify: "SUCCESS"}}},
		{Via: []Via{plain}},
	}}

	split := env.SplitOrigins()
	if len(split) != 0 || env.Recipients[2].WantsSuccessReport(split) || env.Recipients[2].WantsDelayReport() || !env.Recipients[0].WantsSuccessReport(split) || !env.Recipients[1].WantsSuccessReport(split) {
		t.Fatalf("split %v", split)
	}
}

// TestDelayReportLegacy: a recipient published before
// origins were kept asks for the default FAILURE,DELAY.
func TestDelayReportLegacy(t *testing.T) {
	if !(Recipient{}).WantsDelayReport() || (Recipient{Via: []Via{{Origin: 0, Notify: "FAILURE"}}}).WantsDelayReport() {
		t.Fatal("legacy delay obligation")
	}
}

// TestExpandedOrigins (M3.5 WP-3c): a split origin asking for SUCCESS is
// carried by its first visible target only; an unsplit, hidden or quiet
// origin and a null reverse-path carry none.
func TestExpandedOrigins(t *testing.T) {
	team := Via{Origin: 0, Address: "team@x.test", Notify: "SUCCESS"}
	quiet := Via{Origin: 1, Address: "q@x.test", Notify: "FAILURE"}
	copyOf := Via{Origin: 0, Address: "team@x.test", Notify: "SUCCESS", Hidden: true}
	env := Envelope{From: "a@x.test", Recipients: []Recipient{
		{Via: []Via{copyOf}},
		{Via: []Via{quiet, team}},
		{Via: []Via{team, quiet}},
		{Via: []Via{{Origin: 2, Address: "solo@x.test", Notify: "SUCCESS"}}},
		{Via: []Via{{Origin: 3, Notify: "SUCCESS"}}}, // no address: nothing to name
		{Via: []Via{{Origin: 3, Notify: "SUCCESS"}}},
	}}

	got := env.ExpandedOrigins()
	if len(got) != 1 || len(got[1]) != 1 || got[1][0].Address != "team@x.test" {
		t.Fatalf("expanded origins %+v", got)
	}

	env.From = ""
	if len(env.ExpandedOrigins()) != 0 {
		t.Fatal("a null reverse-path owes an expanded report")
	}
}

// TestValidReportOf: a link names distinct recipients of the original
// and at most one report kind (M3.5 WP-3c).
func TestValidReportOf(t *testing.T) {
	for _, tc := range []struct {
		r    *ReportOf
		want bool
	}{
		{&ReportOf{QueueID: "q", Recipients: []int{0, 1}}, true},
		{&ReportOf{QueueID: "q", Recipients: []int{1}, Expanded: true}, true},
		{&ReportOf{QueueID: "q", Recipients: []int{1}, Delayed: true, Expanded: true}, false},
		{&ReportOf{QueueID: "q", Recipients: []int{1}, Alert: true}, true},
		{&ReportOf{QueueID: "q", Recipients: []int{1}, Delayed: true, Alert: true}, false},
		{&ReportOf{QueueID: "q", Recipients: []int{1}, Expanded: true, Alert: true}, false},
		{&ReportOf{QueueID: "q", Recipients: []int{1, 1}}, false},
		{&ReportOf{QueueID: "q", Recipients: []int{2}}, false},
		{&ReportOf{Recipients: []int{0}}, false},
		{nil, false},
	} {
		if got := ValidReportOf(tc.r, 2); got != tc.want {
			t.Errorf("%+v: %v", tc.r, got)
		}
	}
}

// TestLifetimeBeforeAttempts (ARCHITECTURE §5 "Calculation example"): at five minutes
// doubling to four hours and five days of lifetime, the attempts a recipient gets
// without and with the full jitter, both below the limit of 48.
func TestLifetimeBeforeAttempts(t *testing.T) {
	p := RetryPolicy{InitialInterval: 5 * time.Minute, MaxInterval: 4 * time.Hour, JitterPercent: 10}

	for name, rnd := range map[string]func() float64{"none": func() float64 { return 0 }, "full": func() float64 { return 1 }} {
		attempts, at := int64(1), time.Duration(0)

		for {
			d, _ := p.Delay(attempts, rnd)
			if at += d; at >= 120*time.Hour {
				break
			}

			attempts++
		}

		if attempts != 35 {
			t.Errorf("%s jitter: %d attempts", name, attempts)
		}
	}
}
