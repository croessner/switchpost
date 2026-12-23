package receive

import (
	"slices"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/ipc/cleanupwire"
	"github.com/croessner/switchpost/internal/ipc/queuewire"
	"github.com/croessner/switchpost/internal/lookup"
	"github.com/croessner/switchpost/internal/relay/relayv1"
	"github.com/croessner/switchpost/smtp"
)

// TestMailParams: an envelope gives the parameters its MAIL command would
// have had.
func TestMailParams(t *testing.T) {
	got := mailParams(&relayv1.Begin{Ret: "HDRS", Envid: "e+20x", Size: 1234, EightBit: true, RequireTls: true})

	want, err := smtp.ParseMailFrom("FROM:<a@b.test> RET=HDRS ENVID=e+20x SIZE=1234 BODY=8BITMIME REQUIRETLS", smtp.MailOptions{})
	if err != nil || !slices.Equal(got, want.Params) {
		t.Errorf("parameters %+v, want %+v %v", got, want.Params, err)
	}

	if got := mailParams(&relayv1.Begin{}); len(got) != 0 {
		t.Errorf("empty envelope: %+v", got)
	}
}

// TestHandoffFacts: what the source instance recorded goes on with the message, and its
// recipients live no longer than they would have there.
func TestHandoffFacts(t *testing.T) {
	b := &relayv1.Begin{SourceInstance: "sub", QueueId: "Q1", Provenance: &relayv1.Provenance{Origin: "system", MessageKind: "report", Session: "S0", Ingress: "submission", AcceptedAtMs: 7}}
	s := newSession(&Policy{}, "192.0.2.1", false)
	s.source, s.listener, s.ingress, s.txGen = sourceOf(b), "grpc", "relay", &generation{revision: "r1"}

	p, ok := queuewire.DecodeProvenance(s.provenance())
	if !ok || *p.Source != (queuewire.Accepted{Instance: "sub", QueueID: "Q1", Session: "S0", Ingress: "submission", Origin: "system", Kind: "report", AtMs: 7}) ||
		*p.Accepted != (queuewire.Accepted{Session: s.sid, Listener: "grpc", Ingress: "relay", Origin: "system", Kind: "report", Revision: "r1"}) {
		t.Errorf("%+v %+v", p.Accepted, p.Source)
	}

	s.rcpts = make([]cleanupwire.Recipient, 3)
	h := &handoffSession{s: s}
	h.handed(handoffMark{rcpts: 1}, &relayv1.Recipient{RemainingMs: 60_000})
	h.handed(handoffMark{rcpts: 2}, &relayv1.Recipient{RemainingMs: 1 << 62})

	if left := time.Until(s.rcpts[1].Expires); !s.rcpts[0].Expires.IsZero() || left < 50*time.Second || left > time.Minute || time.Until(s.rcpts[2].Expires) < 300*24*time.Hour {
		t.Errorf("lifetimes %v", s.rcpts)
	}
}

// TestHandoffCopy: an automatic copy another instance hands over stays one: hidden, and
// not copied again.
func TestHandoffCopy(t *testing.T) {
	s := newSession(&Policy{Rules: &rules{bcc: []bccRule{{id: "all"}}}}, "192.0.2.1", false)
	s.rcpts = []cleanupwire.Recipient{{Original: "archive@example.test", Effective: "archive@example.test"}}

	(&handoffSession{s: s}).handed(handoffMark{}, &relayv1.Recipient{Address: "archive@example.test", Hidden: true})

	if v := s.rcpts[0].Via; len(v) != 1 || !v[0].Hidden || !queuewire.ValidVias(v) {
		t.Errorf("path %+v", v)
	}

	if c, ok := s.copies(t.Context()); !ok || len(c) != 0 {
		t.Errorf("copied again: %v %t", c, ok)
	}
}

// TestHandoffMerged: recipients handed over that reach one mailbox get one copy, for the
// longer of their lifetimes, and hidden ones stay hidden and apart.
func TestHandoffMerged(t *testing.T) {
	s := newSession(&Policy{Rules: &rules{}}, "192.0.2.1", false)
	h := &handoffSession{s: s}

	add := func(address string, hidden bool, left time.Duration) {
		m := h.mark()

		s.addRecipient(cleanupwire.Recipient{Original: address, Effective: "box@example.test", Route: "r"}, s.via(smtp.RcptTo{}, address, ""))
		h.handed(m, &relayv1.Recipient{Address: address, Hidden: hidden, RemainingMs: left.Milliseconds()})
	}

	add("a@example.test", false, time.Hour)
	add("b@example.test", false, time.Minute)
	add("archive1@example.test", true, time.Minute)
	add("archive2@example.test", true, time.Hour)
	add("archive3@example.test", true, time.Minute)

	vias := make([][]queuewire.Via, 0, 2)

	for _, r := range s.rcpts {
		vias = append(vias, r.Via)

		if left := time.Until(r.Expires); left < 50*time.Minute {
			t.Errorf("%v ends in %v", r.Via, left)
		}
	}

	if len(vias) != 2 || len(vias[0]) != 2 || !vias[1][0].Hidden || !queuewire.ConsistentOrigins(vias) || s.sources[1].hidden || !s.sources[2].hidden {
		t.Fatalf("%+v, sources %+v", vias, s.sources)
	}

	s.p.Rules.bcc = []bccRule{{id: "all", source: "recipient", m: lookup.Static{"@example.test": {"copy@example.test"}}, allowed: []string{"example.test"}, route: "r"}}

	if c, ok := s.copies(t.Context()); !ok || len(c) != 1 || len(c[0].Via) != 2 {
		t.Errorf("copies of the copies: %+v %t", c, ok)
	}

	add("c@example.test", false, 0)

	if !s.rcpts[0].Expires.IsZero() {
		t.Errorf("a recipient without a limit ends at %v", s.rcpts[0].Expires)
	}
}
