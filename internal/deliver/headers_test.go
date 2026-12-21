package deliver

import (
	"fmt"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/queue"
	"github.com/croessner/switchpost/internal/queue/filestore"
	"github.com/croessner/switchpost/internal/queue/service"
)

// headerContent carries an existing Return-Path and Delivered-To, both
// folded, and a body line that looks like a header field.
const headerContent = "Return-Path: <old@example.test>\r\nDelivered-To:\r\n other@example.test\r\nSubject: synthetic\r\n\r\nDelivered-To: box@example.test\r\nbody\r\n"

// headerFixture runs a queue that leases one recipient on the route
// "mbox" when one is set, and an LMTP peer that answers final with the
// replies of final.
func headerFixture(t *testing.T, one bool, final func([]string) []string) (*fixture, *peer, string) {
	t.Helper()

	f := newQueueFixture(t, func(s queue.Store) queue.Store { return s }, func(c *service.Config) {
		if one {
			c.OneRecipient = map[string]bool{"mbox": true}
		}
	})
	sock := filepath.Join(f.dir, "lmtp.sock")
	p := &peer{lmtp: true, rcpt: func(string) string { return "250 2.1.5 ok" }, final: final}
	p.listen(t, "unix", sock)

	return f, p, "unix:" + sock
}

// headerFixtureRetry is headerFixture with a retry after one second.
func headerFixtureRetry(t *testing.T, final func([]string) []string) (*fixture, *peer, string) {
	t.Helper()

	f := newQueueFixture(t, func(s queue.Store) queue.Store { return s }, func(c *service.Config) {
		c.OneRecipient = map[string]bool{"mbox": true}
		c.Retry = fastRetry
	})
	f.retry = &fastRetry
	sock := filepath.Join(f.dir, "lmtp.sock")
	p := &peer{lmtp: true, size: true, rcpt: func(string) string { return "250 2.1.5 ok" }, final: final}
	p.listen(t, "unix", sock)

	return f, p, "unix:" + sock
}

// fastRetry makes a deferred recipient due again after a second.
var fastRetry = queue.RetryPolicy{InitialInterval: time.Second, MaxInterval: time.Second, MaxAttempts: 3, MaxAge: time.Hour}

// publishAliases publishes headerContent from sender to recipients given
// as original=effective pairs.
func publishAliases(f *fixture, sender, content string, pairs ...string) queue.QueueID {
	f.t.Helper()

	e := queue.Envelope{From: sender}

	for _, p := range pairs {
		o, eff, _ := strings.Cut(p, "=")
		e.Recipients = append(e.Recipients, queue.Recipient{Original: o, Effective: eff, Route: "mbox"})
	}

	return f.publishEnv(e, content, "")
}

// copies returns the messages the peer got.
func (p *peer) copies() []string {
	p.mu.Lock()
	defer p.mu.Unlock()

	return append([]string(nil), p.messages...)
}

// ARCHITECTURE "Final delivery and delivery headers per route",
// acceptance tests (M4.1 WP-1): each switch alone and all together; two
// aliases of one mailbox and a third recipient each get a copy of their
// own without the others' addresses; Return-Path replaces the old one.
func TestDeliveryHeaders(t *testing.T) {
	tests := []struct {
		name string
		h    config.DeliveryHeaders
		want []string // the added fields of the copy for b1@
	}{
		{"none", config.DeliveryHeaders{}, nil},
		{"delivered_to", config.DeliveryHeaders{DeliveredTo: true}, []string{"Delivered-To: box@example.test"}},
		{"x_original_to", config.DeliveryHeaders{XOriginalTo: true}, []string{"X-Original-To: b1@example.test"}},
		{"return_path", config.DeliveryHeaders{ReturnPath: true}, []string{"Return-Path: <a@example.test>"}},
		// A folded field goes whole, by name in any case; the body keeps
		// its line of that name.
		{"remove", config.DeliveryHeaders{Remove: []string{"delivered-to", "X-Absent"}}, nil},
		{"all", config.DeliveryHeaders{DeliveredTo: true, XOriginalTo: true, ReturnPath: true},
			[]string{"Return-Path: <a@example.test>", "X-Original-To: b1@example.test", "Delivered-To: box@example.test"}},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f, p, hop := headerFixture(t, tc.h.PerRecipient(), all("250 2.1.5 stored"))
			qid := publishAliases(f, "a@example.test", headerContent,
				"b1@example.test=box@example.test", "b2@example.test=box@example.test", "c@example.test=c@example.test")
			f.deliverer(map[string]Route{"mbox": {LMTP: true, FinalDelivery: true, NextHop: hop, Headers: tc.h}})

			j := f.waitFinal(qid, func(j filestore.Job) bool {
				return j.Rcpts[0].State.Final() && j.Rcpts[1].State.Final() && j.Rcpts[2].State.Final()
			})
			for _, r := range j.Rcpts {
				if r.State != queue.StateDelivered {
					t.Fatalf("states %+v", j.Rcpts)
				}
			}

			got := p.copies()

			wantCopies := 1
			if tc.h.PerRecipient() {
				wantCopies = 3
			}

			if len(got) != wantCopies {
				t.Fatalf("%d copies: %q", len(got), got)
			}

			orig := expectedOriginal(tc.h)

			want := map[string]int{}

			for _, r := range [][2]string{{"b1", "box"}, {"b2", "box"}, {"c", "c"}} {
				added := ""

				for _, w := range tc.want {
					w = strings.Replace(w, "b1@", r[0]+"@", 1)
					added += strings.Replace(w, "box@", r[1]+"@", 1) + "\r\n"
				}

				want[added]++
			}

			for _, c := range got {
				added, rest, ok := strings.Cut(c, orig)
				if !ok || rest != "" {
					t.Fatalf("copy does not end in the original: %q", c)
				}

				// Each copy has the fields of one recipient and names no
				// other (blind) recipient.
				if want[added] == 0 {
					t.Errorf("added %q, want one of %v", added, want)
				}

				want[added]--
			}
		})
	}
}

// A recipient already named in a Delivered-To field fails with 5.4.6 and
// gets no copy; the other recipient is delivered. A Delivered-To in the
// body is not a field and does not count.
func TestDeliveryHeadersLoop(t *testing.T) {
	f, p, hop := headerFixture(t, true, all("250 2.1.5 stored"))
	qid := publishAliases(f, "a@example.test", headerContent, "x@example.test=OTHER@example.test", "y@example.test=box@example.test")
	f.deliverer(map[string]Route{"mbox": {LMTP: true, FinalDelivery: true, NextHop: hop, Headers: config.DeliveryHeaders{DeliveredTo: true}}})

	j := f.waitFinal(qid, func(j filestore.Job) bool { return j.Rcpts[0].State.Final() && j.Rcpts[1].State.Final() })
	if r := j.Rcpts[0]; r.State != queue.StateFailed || r.Code != 554 || r.Enhanced != "5.4.6" || r.Reason != reasonDeliveryLoop {
		t.Fatalf("looping recipient %+v", r)
	}

	if j.Rcpts[1].State != queue.StateDelivered {
		t.Fatalf("other recipient %+v", j.Rcpts[1])
	}

	if got := p.copies(); len(got) != 1 || !strings.HasPrefix(got[0], "Delivered-To: box@example.test\r\n") {
		t.Fatalf("copies %q", got)
	}
}

// A null reverse-path is written as "<>"; a retry after a temporary
// failure rebuilds the copy from the original, so the fields are not
// added twice.
func TestDeliveryHeadersNullSenderRetry(t *testing.T) {
	var n atomic.Int32

	f, p, hop := headerFixtureRetry(t, func(acc []string) []string {
		if n.Add(1) == 1 {
			return []string{"451 4.2.0 try again"}
		}

		return all("250 2.1.5 stored")(acc)
	})
	qid := publishAliases(f, "", message, "b@example.test=box@example.test")
	f.deliverer(map[string]Route{"mbox": {LMTP: true, FinalDelivery: true, NextHop: hop,
		Headers: config.DeliveryHeaders{DeliveredTo: true, XOriginalTo: true, ReturnPath: true}}})

	j := f.waitFinal(qid, func(j filestore.Job) bool { return j.Rcpts[0].State.Final() })
	if j.Rcpts[0].State != queue.StateDelivered {
		t.Fatalf("state %+v", j.Rcpts[0])
	}

	want := "Return-Path: <>\r\nX-Original-To: b@example.test\r\nDelivered-To: box@example.test\r\n" + message
	if got := p.copies(); len(got) != 2 || got[0] != want || got[1] != want {
		t.Fatalf("copies %q", got)
	}

	// SIZE declares the copy, added fields included.
	p.mu.Lock()
	defer p.mu.Unlock()

	if len(p.mails) == 0 || !strings.Contains(p.mails[0], fmt.Sprintf("SIZE=%d", len(want))) {
		t.Fatalf("MAIL %q, copy %d octets", p.mails, len(want))
	}
}

// A lease with several recipients on a route with per-recipient fields
// (a queue that does not split) sends the first and leaves the others
// due: every recipient still gets a copy of its own.
func TestDeliveryHeadersUnsplitLease(t *testing.T) {
	f, p, hop := headerFixture(t, false, all("250 2.1.5 stored"))
	qid := publishAliases(f, "a@example.test", message, "b@example.test=b@example.test", "c@example.test=c@example.test")
	f.deliverer(map[string]Route{"mbox": {LMTP: true, FinalDelivery: true, NextHop: hop, Headers: config.DeliveryHeaders{DeliveredTo: true}}})

	j := f.waitFinal(qid, func(j filestore.Job) bool { return j.Rcpts[0].State.Final() && j.Rcpts[1].State.Final() })
	if j.Rcpts[0].State != queue.StateDelivered || j.Rcpts[1].State != queue.StateDelivered {
		t.Fatalf("states %+v", j.Rcpts)
	}

	got := p.copies()
	if len(got) != 2 || got[0] == got[1] {
		t.Fatalf("copies %q", got)
	}
}

// A blind copy on a route with per-recipient fields leaves with the null
// reverse-path and names only its own address; the other copy does not
// name it (ARCHITECTURE "Isolated copies").
func TestDeliveryHeadersBlindCopy(t *testing.T) {
	f, p, hop := headerFixture(t, true, all("250 2.1.5 stored"))
	e := queue.Envelope{From: "a@example.test", Recipients: []queue.Recipient{
		{Original: "b@example.test", Effective: "b@example.test", Route: "mbox"},
		{Original: "bcc@example.test", Effective: "bcc@example.test", Route: "mbox",
			Via: []queue.Via{{Origin: queue.NoOrigin, Address: "bcc@example.test", Hidden: true}}},
	}}
	qid := f.publishEnv(e, message, "")
	f.deliverer(map[string]Route{"mbox": {LMTP: true, FinalDelivery: true, NextHop: hop,
		Headers: config.DeliveryHeaders{DeliveredTo: true, XOriginalTo: true, ReturnPath: true}}})

	j := f.waitFinal(qid, func(j filestore.Job) bool { return j.Rcpts[0].State.Final() && j.Rcpts[1].State.Final() })
	if j.Rcpts[0].State != queue.StateDelivered || j.Rcpts[1].State != queue.StateDelivered {
		t.Fatalf("states %+v", j.Rcpts)
	}

	want := map[string]bool{
		"Return-Path: <a@example.test>\r\nX-Original-To: b@example.test\r\nDelivered-To: b@example.test\r\n" + message: true,
		"Return-Path: <>\r\nX-Original-To: bcc@example.test\r\nDelivered-To: bcc@example.test\r\n" + message:           true,
	}

	got := p.copies()
	if len(got) != 2 || !want[got[0]] || !want[got[1]] || got[0] == got[1] {
		t.Fatalf("copies %q", got)
	}
}

// A header section beyond maxHeaderPeek fails the recipient with 554
// 5.3.4 before any transaction.
func TestDeliveryHeadersTooLong(t *testing.T) {
	f, p, hop := headerFixture(t, true, all("250 2.1.5 stored"))
	pad := "X-Pad: " + strings.Repeat("a", 990) + "\r\n"
	qid := publishAliases(f, "a@example.test", strings.Repeat(pad, maxHeaderPeek/len(pad)+2)+"\r\nbody\r\n", "b@example.test=b@example.test")
	f.deliverer(map[string]Route{"mbox": {LMTP: true, FinalDelivery: true, NextHop: hop, Headers: config.DeliveryHeaders{DeliveredTo: true}}})

	j := f.waitFinal(qid, func(j filestore.Job) bool { return j.Rcpts[0].State.Final() })
	if r := j.Rcpts[0]; r.State != queue.StateFailed || r.Enhanced != "5.3.4" || r.Reason != reasonHeaderTooLong {
		t.Fatalf("recipient %+v", r)
	}

	if got := p.copies(); len(got) != 0 {
		t.Fatalf("%d copies sent", len(got))
	}
}

func TestDeliveredToSpellings(t *testing.T) {
	head := []byte("Delivered-To: <Box@Example.test> (comment)\r\nDelivered-To: \"x y\"@example.test\r\n")
	for addr, want := range map[string]bool{
		"box@example.test": true, "\"box\"@example.test": true, "\"x y\"@example.test": true, "x\\ y@example.test": false, "other@example.test": false, "\"b\\ox\"@example.test": true,
	} {
		if got := deliveredTo(head, addr); got != want {
			t.Errorf("%s: %v", addr, got)
		}
	}
}

func TestHeaderSectionParsing(t *testing.T) {
	for _, tc := range []struct {
		in   string
		end  int
		drop string
	}{
		{"\r\nbody", 0, "\r\nbody"},
		{"A: 1\r\n\r\nB: 2\r\n", 6, "A: 1\r\n\r\nB: 2\r\n"},
		{"Return-Path: <x>\r\n\tmore\r\nA: 1\r\n\r\n", 31, "A: 1\r\n\r\n"},
		{"A: 1\nreturn-path: <x>\n\nbody", 22, "A: 1\n\nbody"},
		{"A: 1\r\n", -1, "A: 1\r\n"},
		// No separator: the first line that is not a field starts the
		// body, as in cleanup.
		{"Subject: x\r\nbody line\r\nReturn-Path: <y>\r\n\r\n", 12, "Subject: x\r\nbody line\r\nReturn-Path: <y>\r\n\r\n"},
		{"Subject : x\r\n\r\n", 0, "Subject : x\r\n\r\n"},
		{" cont\r\nA: 1\r\n\r\n", 0, " cont\r\nA: 1\r\n\r\n"},
	} {
		end := headerEnd([]byte(tc.in))
		if end != tc.end {
			t.Errorf("%q: end %d, want %d", tc.in, end, tc.end)
		}

		head := tc.in
		if end >= 0 {
			head = tc.in[:end]
		}

		if got := string(dropFields([]byte(head), "Return-Path")) + strings.TrimPrefix(tc.in, head); got != tc.drop {
			t.Errorf("%q: dropped %q, want %q", tc.in, got, tc.drop)
		}
	}
}

// expectedOriginal is headerContent as the copy carries it below the
// added fields.
func expectedOriginal(h config.DeliveryHeaders) string {
	orig := headerContent
	if h.ReturnPath {
		orig = strings.Replace(orig, "Return-Path: <old@example.test>\r\n", "", 1)
	}

	if len(h.Remove) > 0 {
		orig = strings.Replace(orig, "Delivered-To:\r\n other@example.test\r\n", "", 1)
	}

	return orig
}

// TestPreparedUnchanged (M6.1): a copy srsmail prepared keeps the fields
// smtp.remove names, since its signatures may cover them, but gets the
// final-delivery fields above them, its own Return-Path replaced; an
// ordinary message on the same route loses the removed field too.
func TestPreparedUnchanged(t *testing.T) {
	content := "Return-Path: <wrong@origin.test>\r\nReceived: from srsmail by egress\r\nX-Remove: signed\r\nSubject: s\r\n\r\nbody\r\n"
	kept := strings.TrimPrefix(content, "Return-Path: <wrong@origin.test>\r\n")
	want := map[bool]string{
		true:  "Return-Path: <>\r\nDelivered-To: x@remote.test\r\n" + kept,
		false: "Return-Path: <>\r\nDelivered-To: x@remote.test\r\n" + strings.Replace(kept, "X-Remove: signed\r\n", "", 1),
	}

	for _, prepared := range []bool{true, false} {
		f := newFixture(t)
		p := &peer{rcpt: func(string) string { return "250 2.1.5 ok" }, final: func([]string) []string { return []string{"250 2.0.0 queued"} }}
		addr := p.listen(t, "tcp", "127.0.0.1:0")

		qid := f.publishEnv(queue.Envelope{Prepared: prepared}, content, "out", "x@remote.test")
		f.deliverer(map[string]Route{"out": {NextHop: addr, Headers: config.DeliveryHeaders{ReturnPath: true, DeliveredTo: true, Remove: []string{"x-remove"}}}})

		if j := f.waitFinal(qid, settled(1)); j.Rcpts[0].State != queue.StateRelayed {
			t.Fatalf("prepared=%v: %+v", prepared, j.Rcpts[0])
		}

		p.mu.Lock()
		got := p.messages[0]
		p.mu.Unlock()

		if got != want[prepared] {
			t.Errorf("prepared=%v: %q", prepared, got)
		}
	}

	// The Delivered-To loop check still reads a prepared copy.
	f := newFixture(t)
	qid := f.publishEnv(queue.Envelope{From: "sender@origin.test", Prepared: true}, "Delivered-To: x@remote.test\r\n"+content, "out", "x@remote.test")
	f.deliverer(map[string]Route{"out": {NextHop: "127.0.0.1:1", Headers: config.DeliveryHeaders{DeliveredTo: true}}})

	if j := f.waitFinal(qid, settled(1)); j.Rcpts[0].State != queue.StateFailed || j.Rcpts[0].Reason != reasonDeliveryLoop {
		t.Fatalf("loop: %+v", j.Rcpts[0])
	}
}
