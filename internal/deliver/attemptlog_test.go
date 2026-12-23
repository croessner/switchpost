package deliver

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/ipc/queuewire"
	"github.com/croessner/switchpost/internal/queue/filestore"
	"github.com/croessner/switchpost/internal/timing"
	"github.com/croessner/switchpost/smtp"
)

// TestAttemptLog (M16.4): each recipient of an attempt gets one line with the
// envelope and the peer's words as they were, and what took how long.
func TestAttemptLog(t *testing.T) {
	var out bytes.Buffer

	s := New(Config{Log: slog.New(slog.NewJSONHandler(&out, nil))})
	start := time.Date(2026, 12, 23, 5, 0, 0, 0, time.UTC)
	a := &run{s: s, link: "c1", linkUse: "reused", totals: &timing.Totals{}, g: gen{routes: map[string]Route{"relay": {NextHop: "hub.example.test:25"}}}, l: queuewire.Lease{
		QueueID: "q1", Attempt: 7, Provenance: `{"accepted":{"session":"S1"}}`, From: "Mixed.Case+ü@example.test", Length: 42, Route: "relay",
		Recipients: []queuewire.LeaseRecipient{{Index: 3, Address: "a@remote.test", Original: "alias@example.test", Attempts: 2, Due: start.Add(-3 * time.Second)}, {Index: 4, Address: "b@remote.test", Hidden: true}},
	}}

	ctx := timing.WithTotals(t.Context(), a.totals)
	timing.Record(ctx, timing.Connect, 20*time.Millisecond, "tcp", "ok")
	timing.Record(ctx, timing.Transport, 5*time.Millisecond, "smtp", "mail", "2xx")
	timing.Record(ctx, timing.Transport, 7*time.Millisecond, "smtp", "rcpt", "5xx")

	const words = "5.7.1 said \"no\"\nresult=forged msg=\"x\""

	a.noteReply(0, smtp.RecipientResult{Reply: smtp.Reply{Code: 550, Lines: []string{"5.7.1 said \"no\"", "result=forged msg=\"x\""}}})
	a.logAttempt(ctx, []queuewire.Result{
		{Recipient: 3, Outcome: queuewire.OutcomeFailed, Code: 550, Enhanced: "5.7.1", Reason: "smtp.rcpt", Evidence: "host=mx1.remote.test addr=192.0.2.9 tls=1.3 port=25 source=198.51.100.2 config=abc"},
		{Recipient: 4, Outcome: queuewire.OutcomeDeferred, Reason: "route.unknown"},
	}, start, time.Second, nil)

	dec := json.NewDecoder(&out)

	var one, two map[string]any
	if err := dec.Decode(&one); err != nil {
		t.Fatal(err)
	}

	if err := dec.Decode(&two); err != nil || dec.More() {
		t.Fatalf("%v, more %t", err, dec.More())
	}

	for k, want := range map[string]any{
		"msg": "delivery attempt", "queue_id": "q1", "attempt_id": 7.0, "session": "S1", "connection": "c1", "connection_use": "reused", "from": "Mixed.Case+ü@example.test", "to": "a@remote.test", "original_to": "alias@example.test", "recipient": 3.0, "attempt": 2.0,
		"size": 42.0, "route": "relay", "next_hop": "hub.example.test:25", "relay": "mx1.remote.test", "relay_ip": "192.0.2.9", "relay_port": "25", "source_ip": "198.51.100.2", "tls": "1.3", "revision": "abc",
		"outcome": "failed", "code": 550.0, "enhanced": "5.7.1", "reason": "smtp.rcpt", "reply": words, "waited": 3e9, "duration": 1e9, "connect": 20e6, "replies": 12e6, "started": "2026-12-23T05:00:00Z",
	} {
		if one[k] != want {
			t.Errorf("%s: %v, want %v", k, one[k], want)
		}
	}

	if _, dns := one["dns"]; dns {
		t.Error("a phase that did not run has a time")
	}

	if two["to"] != "b@remote.test" || two["automatic_copy"] != true || two["reply"] != nil || two["code"] != nil {
		t.Errorf("second recipient %v", two)
	}
}

// TestRevisionWithoutPeer: an attempt that reached no peer names its configuration in
// the history, too.
func TestRevisionWithoutPeer(t *testing.T) {
	f := newFixture(t)
	qid := f.publish("a@example.test", message, "gone", "b@remote.test")

	f.delivererCfg(map[string]Route{}, func(c *Config) { c.Revision = "r7" })
	f.waitFinal(qid, func(j filestore.Job) bool { return j.Rcpts[0].Reason != "" })

	if ev, err := f.st.Contract().Events(t.Context(), qid, 0, 1); err != nil || len(ev) == 0 || ev[0].Evidence != "config=r7" {
		t.Errorf("history %+v %v", ev, err)
	}
}
