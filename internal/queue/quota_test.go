package queue

import (
	"testing"
	"time"
)

// TestCharges (ARCHITECTURE "Acceptance tests for inbound quotas",
// second test): an accepted alias with ten final destinations counts one
// message, one accepted RCPT and ten final recipients; an automatic copy
// counts for nobody; a key the envelope lacks charges nothing.
func TestCharges(t *testing.T) {
	env := Envelope{Account: "u1", Client: "192.0.2.7"}
	for range 10 {
		env.Recipients = append(env.Recipients, Recipient{Via: []Via{{Origin: 0}}})
	}

	env.Recipients = append(env.Recipients, Recipient{Via: []Via{{Origin: 1}}}, Recipient{Via: []Via{{Origin: 0, Hidden: true}}})

	profiles := []QuotaProfile{{Key: QuotaClientIP}, {Key: QuotaAccount}}

	got := Charges(profiles, env, 700)
	if len(got) != 2 || got[0] != (Charge{Key: "ip 192.0.2.7", Messages: 1, Accepted: 2, Final: 11, Bucket: MinBucket}) || got[1].Key != "account u1" {
		t.Fatalf("charges %+v", got)
	}

	env.Account = ""
	if got := Charges(profiles, env, 700); len(got) != 1 {
		t.Fatalf("without an account: %+v", got)
	}

	// A service is charged the message's size too; the other keys are not.
	env.Service = "west"

	if got := Charges([]QuotaProfile{{Key: QuotaClientIP}, {Key: QuotaService}}, env, 700); len(got) != 2 || got[0].Bytes != 0 || got[1] != (Charge{Key: "service west", Messages: 1, Accepted: 2, Final: 11, Bytes: 700, Bucket: MinBucket}) {
		t.Fatalf("service charges %+v", got)
	}

	// All limits apply together: the hour has room, the minute not.
	p := []QuotaProfile{{Key: QuotaClientIP, Limits: []QuotaLimit{{Window: time.Hour, Messages: 100}, {Window: time.Minute, Final: 10}}}}
	if Admits(p, got[0], func(time.Duration) Usage { return Usage{} }) {
		t.Fatal("eleven final recipients admitted under ten")
	}
}

// TestRecordBucket: charges merge only within a
// thousandth of the shortest window, so a one-second window still
// slides below the second.
func TestRecordBucket(t *testing.T) {
	p := QuotaProfile{Key: QuotaClientIP, Limits: []QuotaLimit{{Window: time.Second, Messages: 2}, {Window: time.Hour, Messages: 100}}}
	env := Envelope{Client: "192.0.2.1", Recipients: []Recipient{{Original: "a@example.test", Effective: "a@example.test"}}}

	c := Charges([]QuotaProfile{p}, env, 700)[0]
	if c.Bucket != time.Millisecond {
		t.Fatalf("bucket %v, want 1ms", c.Bucket)
	}

	t0 := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)

	var ev []QuotaEvent

	ev = Record(ev, c, t0.Add(100*time.Millisecond))
	ev = Record(ev, c, t0.Add(900*time.Millisecond))

	if u := UsageOf(ev, time.Second, t0.Add(1200*time.Millisecond)); u.Messages != 1 {
		t.Fatalf("at 1.2s the 0.1s charge still counts: %+v", u)
	}

	// Within one bucket the charges share an event, dated by the last.
	ev = Record(ev, c, t0.Add(900*time.Millisecond+500*time.Microsecond))
	if len(ev) != 2 || ev[1].Messages != 2 {
		t.Fatalf("events %+v", ev)
	}

	// A chain of charges never stretches a bucket beyond its first.
	for i := range 10 {
		ev = Record(ev, c, t0.Add(901*time.Millisecond+time.Duration(i)*200*time.Microsecond))
	}

	if len(ev) < 3 {
		t.Fatalf("a bucket grew past its length: %+v", ev)
	}
}
