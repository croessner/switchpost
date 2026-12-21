package receive

import (
	"errors"
	"maps"
	"sync/atomic"
	"testing"

	"github.com/croessner/switchpost/internal/config"
)

// TestGenerationLifetime: a replaced generation closes only after its
// last user released it; one without users closes at once.
func TestGenerationLifetime(t *testing.T) {
	var closed atomic.Int32

	mk := func(id uint64) *generation {
		return &generation{id: id, lk: &lookups{closers: []func(){func() { closed.Add(1) }}}}
	}

	s := &gens{cur: mk(1)}
	a := s.acquire()
	s.swap(mk(2))

	if closed.Load() != 0 || s.current() != 2 {
		t.Fatal("generation in use closed")
	}

	b := s.acquire()
	s.release(a)

	if closed.Load() != 1 {
		t.Fatal("unused replaced generation not closed")
	}

	s.swap(mk(3)) // b still pins 2
	s.release(b)
	s.swap(mk(4)) // 3 has no users

	if closed.Load() != 3 {
		t.Fatalf("closed %d", closed.Load())
	}

	s.stop()

	if closed.Load() != 4 {
		t.Fatalf("stop closed %d", closed.Load())
	}
}

// TestReload: a valid candidate takes effect at the next MAIL of an open
// session; a candidate that fails to load, fails to build or changes a
// restart-bound setting is refused and the active generation stays.
func TestReload(t *testing.T) {
	var (
		next     func(*config.Instance)
		loadErr  error
		reload   = make(chan struct{})
		reloaded = make(chan [2]any, 1)
		closed   = make(chan uint64, 8)
		levels   = make(chan string, 8)
		tlsNext  map[string]config.TLSProfile
	)

	addrs, _ := pipelineOpts(t, func(ic *config.Instance) {
		ic.MailFromRules = []config.MailFromRule{{ID: "old", Mode: "enforce", When: config.MailCondition{SenderAddresses: []string{"old@example.org"}}, Action: "reject"}}
	}, func(o *RoleOptions) {
		base := o.Config
		o.Reload = reload
		o.Reloaded = func(id uint64, err error) { reloaded <- [2]any{id, err} }
		o.closed = func(id uint64) { closed <- id }
		o.Activated = func(c Candidate) { levels <- c.LogLevel }
		o.Candidates = func() (Candidate, error) {
			c := base
			c.Listeners = maps.Clone(base.Listeners)
			next(&c)

			return Candidate{Config: c, TLS: tlsNext, LogLevel: "debug"}, loadErr
		}
	})

	try := func(mutate func(*config.Instance), lerr error) (uint64, error) {
		next, loadErr = mutate, lerr

		reload <- struct{}{}

		r := <-reloaded
		err, _ := r[1].(error)

		return r[0].(uint64), err
	}

	c := dial(t, addrs["mx"])
	c.ehlo()
	expect(t, c.cmd("MAIL FROM:<old@example.org>"), "553 ")

	id, err := try(func(ic *config.Instance) {
		ic.MailFromRules = []config.MailFromRule{{ID: "new", Mode: "enforce", When: config.MailCondition{SenderAddresses: []string{"new@example.org"}}, Action: "reject"}}
	}, nil)
	if id != 2 || err != nil {
		t.Fatalf("reload: %d %v", id, err)
	}

	if lv := <-levels; lv != "debug" {
		t.Fatalf("activation: %q", lv)
	}

	// The open session still pins generation 1 for its listener, TLS and
	// AUTH settings, so it stays open.
	select {
	case id := <-closed:
		t.Fatalf("generation %d closed while in use", id)
	default:
	}

	// The open session's next transaction uses the new rules.
	expect(t, c.cmd("MAIL FROM:<old@example.org>"), "250 ")
	expect(t, c.cmd("RSET"), "250 ")
	expect(t, c.cmd("MAIL FROM:<new@example.org>"), "553 ")

	refusals := map[string]struct {
		mutate func(*config.Instance)
		err    error
	}{
		"load error": {func(*config.Instance) {}, errors.New("synthetic compile failure")},
		"build error": {func(ic *config.Instance) {
			ic.Connections = map[string]config.LookupConnection{"x": {Type: "bogus"}}
		}, nil},
		"runtime directory": {func(ic *config.Instance) { ic.RuntimeDirectory += "-other" }, nil},
		"listener port": {func(ic *config.Instance) {
			l := ic.Listeners["mx"]
			l.Port++
			ic.Listeners["mx"] = l
		}, nil},
		"listener added": {func(ic *config.Instance) { ic.Listeners["extra"] = ic.Listeners["mx"] }, nil},
		"listener tls": {func(ic *config.Instance) {
			l := ic.Listeners["mx"]
			l.TLSMode = "starttls"
			ic.Listeners["mx"] = l
		}, nil},
		"listener proxy": {func(ic *config.Instance) {
			l := ic.Listeners["mx"]
			l.ProxyProtocol = config.ProxyProtocol{Version: "v2", TrustedPeers: []string{"127.0.0.0/8"}}
			ic.Listeners["mx"] = l
		}, nil},
	}

	for name, r := range refusals {
		if id, err := try(r.mutate, r.err); id != 2 || err == nil {
			t.Errorf("%s: generation %d, %v", name, id, err)
		}
	}

	tlsNext = map[string]config.TLSProfile{"p": {MinVersion: "1.3"}}

	if id, err := try(func(*config.Instance) {}, nil); id != 2 || err == nil {
		t.Errorf("tls profiles: generation %d, %v", id, err)
	}

	tlsNext = nil

	// Refused candidates closed whatever they built; none was active.
	select {
	case id := <-closed:
		t.Fatalf("generation %d closed by a refusal", id)
	default:
	}

	// Still the second generation.
	expect(t, c.cmd("RSET"), "250 ")
	expect(t, c.cmd("MAIL FROM:<new@example.org>"), "553 ")

	// Ending the session releases generation 1.
	expect(t, c.cmd("QUIT"), "221 ")

	if id := <-closed; id != 1 {
		t.Fatalf("closed %d, want 1", id)
	}
}
