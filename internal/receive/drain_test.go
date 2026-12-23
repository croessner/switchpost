package receive

import (
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/smtp"
)

// TestDrainTimeout (M18): a session admitted under a configuration that was replaced
// longer than core.drain_timeout ago starts no transaction any more; until then it
// goes on, and one under the active configuration always does.
func TestDrainTimeout(t *testing.T) {
	first, second := &generation{id: 1, p: &Policy{}, lk: nil}, &generation{id: 2, p: &Policy{}, drain: time.Minute}
	s := &gens{cur: first}

	if s.overdue(first) || s.overdue(nil) {
		t.Error("the active generation is overdue")
	}

	first.refs = 1

	s.swap(second)

	if s.overdue(first) || len(s.draining()) != 1 {
		t.Error("overdue at once")
	}

	first.since = time.Now().Add(-2 * time.Minute)

	if !s.overdue(first) || s.overdue(second) {
		t.Error("not overdue after its time")
	}

	from := smtp.MailFrom{Path: smtp.Path{Local: "a", Domain: "example.org"}}
	lc := config.Listener{Protocol: "smtp"}
	second.cfg.Listeners = map[string]config.Listener{"mx": lc}

	sess := newSession(first.p, "192.0.2.1", false)
	sess.gens, sess.home, sess.listener, sess.admitted = s, first, "mx", lc

	if rp := sess.Mail(t.Context(), from); rp.Code != 421 {
		t.Errorf("MAIL answers %v", rp)
	}

	sess.home = second

	if rp := sess.Mail(t.Context(), from); rp.Code != 0 {
		t.Errorf("MAIL under the active one answers %v", rp)
	}
}
