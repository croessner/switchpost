package deliver

import (
	"strings"
	"testing"

	"github.com/croessner/switchpost/internal/queue"
	"github.com/croessner/switchpost/internal/queue/filestore"
)

// TestDeliverSMTPUTF8 (RFC 6531 §3.2, M3.6 WP-3b): a job with SMTPUTF8
// goes with the parameter to a peer that offers it; to one that does
// not, an ASCII local part goes with its domain as an A-label and a
// UTF-8 local part fails with 553 5.6.7, without an attempt at the peer.
func TestDeliverSMTPUTF8(t *testing.T) {
	for _, offer := range []bool{true, false} {
		f := newFixture(t)
		p := &peer{utf8: offer, rcpt: func(string) string { return "250 2.1.5 ok" }, final: func([]string) []string { return []string{"250 2.0.0 queued"} }}
		addr := p.listen(t, "tcp", "127.0.0.1:0")

		qid := f.publishEnv(queue.Envelope{From: "a@example.test", SMTPUTF8: true}, message, "relay", "x@b\u00fccher.test", "\u00f6@remote.test")
		f.deliverer(map[string]Route{"relay": {NextHop: addr}})

		j := f.waitFinal(qid, func(j filestore.Job) bool { return j.Rcpts[0].State.Final() && j.Rcpts[1].State.Final() })

		p.mu.Lock()
		mails, rcpts := strings.Join(p.mails, "|"), strings.Join(p.rcpts, "|")
		p.mu.Unlock()

		if offer {
			if j.Rcpts[0].State != queue.StateRelayed || j.Rcpts[1].State != queue.StateRelayed || !strings.Contains(mails, " SMTPUTF8") || !strings.Contains(rcpts, "b\u00fccher.test") {
				t.Fatalf("offered: %+v mails %q rcpts %q", j.Rcpts, mails, rcpts)
			}

			continue
		}

		if j.Rcpts[0].State != queue.StateRelayed || j.Rcpts[1].State != queue.StateFailed || j.Rcpts[1].Code != 553 || j.Rcpts[1].Enhanced != "5.6.7" ||
			strings.Contains(mails, "SMTPUTF8") || !strings.Contains(strings.ToLower(rcpts), "x@xn--bcher-kva.test") || strings.Contains(rcpts, "remote.test") {
			t.Fatalf("not offered: %+v mails %q rcpts %q", j.Rcpts, mails, rcpts)
		}
	}
}
