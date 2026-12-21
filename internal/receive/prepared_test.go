package receive

import (
	"bufio"
	"io"
	"net"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/ipc/cleanupwire"
	"github.com/croessner/switchpost/internal/ipc/queuewire"
	"github.com/croessner/switchpost/internal/queue"
)

// TestPreparedInput (M6.1): a listener with smtpd.prepared queues a copy
// with its envelope as received: no canonical rewriting, alias
// expansion or automatic copy, which the ordinary listener applies.
func TestPreparedInput(t *testing.T) {
	addrs, st := pipelineWith(t, func(ic *config.Instance) {
		ic.Listeners["prepared"] = config.Listener{Protocol: "smtp", Addresses: []string{"127.0.0.1"}, Port: 26, MaxConnections: 10, Prepared: true, PreparedClients: []string{"127.0.0.1/32"}}
		ic.Maps = map[string]config.LookupMap{
			"rcpt-names": {Type: "static", Entries: map[string][]string{"old@example.test": {"new@example.test"}}},
			"from-names": {Type: "static", Entries: map[string][]string{"sender@origin.test": {"renamed@origin.test"}}},
			"aliases":    {Type: "static", Entries: map[string][]string{"team@example.test": {"user@example.test", "anna@example.test"}}},
		}
		ic.InboundDomains = []config.InboundDomain{{Domain: "example.test", Route: "mailbox"}}
		ic.CanonicalClasses, ic.CanonicalRcptMap, ic.CanonicalSenderMap = []string{"envelope_sender", "envelope_recipient"}, "rcpt-names", "from-names"
		ic.AliasMap = "aliases"
		ic.AliasLimits = config.AliasLimits{MaxDepth: 4, MaxDirectTargets: 10, MaxReferences: 50, MaxCalls: 50, Timeout: config.Duration(5 * time.Second)}
		ic.BccRules = []config.BccRule{{ID: "records", Source: "always", Target: "records@company.test", AllowedDomains: []string{"company.test"}, Route: "hub"}}
	}, nil)

	effective := func(addr string) (string, map[string]bool) {
		qid, got := sendMail(t, addr, "sender@origin.test", "old@example.test", "team@example.test")
		if qid == "" {
			t.Fatalf("refused: %s", got)
		}

		j, _ := st.Job(queue.QueueID(qid))
		out := map[string]bool{}

		for _, r := range j.Env.Recipients {
			out[r.Effective] = true
		}

		return j.Env.Sender, out
	}

	if from, got := effective(addrs["prepared"]); from != "" || len(got) != 2 || !got["old@example.test"] || !got["team@example.test"] {
		t.Fatalf("prepared: %s %v", from, got)
	}

	// The same configuration rewrites, expands and copies elsewhere.
	if from, got := effective(addrs["mx"]); from != "renamed@origin.test" || !got["new@example.test"] || !got["user@example.test"] || !got["records@company.test"] || got["team@example.test"] {
		t.Fatalf("ordinary: %s %v", from, got)
	}
}

// TestPreparedClients (M6.1): a prepared listener refuses a client
// outside smtpd.prepared_client_ip_in at the greeting, so the
// exemptions never reach it.
func TestPreparedClients(t *testing.T) {
	addrs, _ := pipelineWith(t, func(ic *config.Instance) {
		ic.Listeners["prepared"] = config.Listener{Protocol: "smtp", Addresses: []string{"127.0.0.1"}, Port: 26, MaxConnections: 10, Prepared: true, PreparedClients: []string{"192.0.2.0/24"}}
	}, nil)

	c, err := net.Dial("tcp", addrs["prepared"])
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	_ = c.SetDeadline(time.Now().Add(5 * time.Second))

	line, err := bufio.NewReader(c).ReadString('\n')
	if err != nil || !strings.HasPrefix(line, "554 5.7.1 ") {
		t.Fatalf("greeting %q %v", line, err)
	}
}

// TestRefusePreparedImplicitTLS: on an implicit TLS port an excluded
// client gets no plaintext reply, only the close (RFC 8314 §3.3).
func TestRefusePreparedImplicitTLS(t *testing.T) {
	lc := config.Listener{Prepared: true, PreparedClients: []string{"192.0.2.0/24"}}

	for _, implicit := range []bool{false, true} {
		srv, cli := net.Pipe()
		got := make(chan string, 1)

		go func() {
			b, _ := io.ReadAll(cli)
			got <- string(b)
		}()

		if !refusePrepared(srv, lc, "127.0.0.1", "mx.test", implicit) {
			t.Fatalf("implicit=%v: not refused", implicit)
		}

		_ = srv.Close()

		if b := <-got; (b == "") != implicit {
			t.Errorf("implicit=%v: wrote %q", implicit, b)
		}
	}

	if refusePrepared(nil, lc, "192.0.2.7", "mx.test", true) {
		t.Fatal("listed client refused")
	}
}

// TestPreparedNoVerification: a prepared copy is never verified; the
// forwarding service already verified and revised its chain.
func TestPreparedNoVerification(t *testing.T) {
	s := &session{p: &Policy{DKIM2: &Verifier{}}}
	if !s.verifies() {
		t.Fatal("ordinary session not verified")
	}

	if s.prepared = true; s.verifies() {
		t.Fatal("prepared copy verified")
	}
}

// TestPreparedCleanup: cleanup's before_queue rules pass a prepared copy
// and meet the same message from the ordinary listener.
func TestPreparedCleanup(t *testing.T) {
	addrs, _ := pipelineWith(t, func(ic *config.Instance) {
		ic.Listeners["prepared"] = config.Listener{Protocol: "smtp", Addresses: []string{"127.0.0.1"}, Port: 26, MaxConnections: 10, Prepared: true, PreparedClients: []string{"127.0.0.1/32"}}
		ic.BeforeQueueDefault, ic.Staging.MaxBytes = "permit", 1<<24
		ic.BeforeQueueRules = []config.CleanupRule{{Action: "defer", When: config.CleanupCondition{MessageKinds: []string{"dsn"}}}}
	}, nil)

	report := "Content-Type: multipart/report; report-type=delivery-status; boundary=b\r\n\r\n--b--\r\n"

	for name, want := range map[string]string{"prepared": "250 ", "mx": "451 "} {
		c := dial(t, addrs[name])
		c.ehlo()
		expect(t, c.cmd("MAIL FROM:<>"), "250 ")
		expect(t, c.cmd("RCPT TO:<user@example.test>"), "250 ")
		expect(t, sendMessage(t, c, report), want)
	}
}

// TestRedirectInput (M6.1): only a message a redirect account submits
// after its own login is recorded as a redirect input; another account,
// the same service acting for a user, and a client without a login are
// not.
func TestRedirectInput(t *testing.T) {
	addrs, ca, _, _, st := authPipelineStore(t, "none", func(ic *config.Instance) {
		l := ic.Listeners["s587"]
		// The listed account here is anna's, so that the service acting
		// for her is the only difference.
		l.RedirectAccounts = []string{"u-anna"}
		ic.RoutingDefaults.RelayHost = "srs-out"
		l.AuthProxyAccounts, l.AuthProxyDomains = []string{"svc-relay"}, []string{"example.test"}
		ic.Listeners["s587"] = l

		// A PREPEND field could pose as the marker: none from a
		// redirect account.
		if ic.Maps == nil {
			ic.Maps = map[string]config.LookupMap{}
		}

		ic.Maps["pre"] = config.LookupMap{Type: "static", Entries: map[string][]string{"user@example.test": {"PREPEND X-Sieve-Redirected-From: <owner@example.test>"}}}
		ic.RcptRules = append([]config.RcptRule{{ID: "pre", Use: "access_map", MapRef: "pre"}}, ic.RcptRules...)
	})

	for name, c := range map[string]struct {
		auth string
		want bool
	}{
		"listed":     {plain("anna@example.test", marker), true},
		"unlisted":   {plain("relay@example.test", marker), false},
		"for listed": {plainAs("anna@example.test", "relay@example.test", marker), false},
	} {
		cl := dial(t, addrs["s587"])
		cl.ehlo()
		cl.startTLS(ca, nil)
		cl.ehlo()
		expect(t, cl.cmd("AUTH PLAIN "+c.auth), "235")

		qid := send(t, cl)
		if j, ok := st.Job(queue.QueueID(qid)); !ok || j.Env.RedirectInput != c.want || (j.Env.RedirectMarker == "X-Sieve-Redirected-From") != c.want || (j.Env.RedirectRoute == "srs-out") != c.want {
			t.Errorf("%s: redirect input %v marker %q", name, j.Env.RedirectInput, j.Env.RedirectMarker)
		}

		// Receive names the srsmail return route its recipient takes.
		if j, _ := st.Job(queue.QueueID(qid)); !slices.Equal(j.Env.ReturnRoutes, []string{"mailbox"}) || j.Env.ForwardRoutes != nil ||
			len(j.Env.ReturnBindings) != 1 || !strings.HasPrefix(j.Env.ReturnBindings[0], "route=mailbox srsmail=") {
			t.Errorf("%s: srsmail routes %v %v", name, j.Env.ReturnRoutes, j.Env.ForwardRoutes)
		}

		if strings.Contains(readStored(t, st, qid), "X-Sieve-Redirected-From") == c.want {
			t.Errorf("%s: PREPEND field kept from a redirect account, or dropped elsewhere", name)
		}
	}

	if qid, got := sendMail(t, addrs["mx"], "sender@origin.test", "user@example.test"); qid == "" {
		t.Fatalf("mx refused: %s", got)
	} else if j, _ := st.Job(queue.QueueID(qid)); j.Env.RedirectInput {
		t.Errorf("mx: redirect input")
	}
}

// TestPreparedNoPrepend: a static PREPEND access action adds no field
// to a prepared copy, which gains only its Received field; elsewhere the
// field is added.
func TestPreparedNoPrepend(t *testing.T) {
	addrs, st := pipelineWith(t, func(ic *config.Instance) {
		ic.Listeners["prepared"] = config.Listener{Protocol: "smtp", Addresses: []string{"127.0.0.1"}, Port: 26, MaxConnections: 10, Prepared: true, PreparedClients: []string{"127.0.0.1/32"}}
		ic.Maps = map[string]config.LookupMap{"pre": {Type: "static", Entries: map[string][]string{"user@example.test": {"PREPEND X-Tag: added"}}}}
		ic.RcptRules = append([]config.RcptRule{{ID: "pre", Use: "access_map", MapRef: "pre"}}, ic.RcptRules...)
	}, nil)

	for name, want := range map[string]bool{"prepared": false, "mx": true} {
		qid, got := sendMail(t, addrs[name], "sender@origin.test", "user@example.test")
		if qid == "" {
			t.Fatalf("%s refused: %s", name, got)
		}

		if b := readStored(t, st, qid); strings.Contains(b, "X-Tag: added") != want {
			t.Errorf("%s: field added %v", name, !want)
		}

		// The job records a prepared copy, so delivery leaves it as queued.
		if j, _ := st.Job(queue.QueueID(qid)); j.Env.Prepared == want {
			t.Errorf("%s: prepared %v", name, j.Env.Prepared)
		}
	}
}

// TestSRSRoutes: Begin names each srsmail return route once, sorted, and
// a redirect route only for an alias forward (M6.1).
func TestSRSRoutes(t *testing.T) {
	alias := []queuewire.Via{{Rule: "alias"}}
	rs := []cleanupwire.Recipient{{Route: "ret-b"}, {Route: "ret-a"}, {Route: "ret-b"}, {Route: "fwd", Via: alias}, {Route: "fwd", Via: alias},
		{Route: "direct", Via: []queuewire.Via{{Origin: 0}}}, {Route: "mailbox"}}

	ret, fwd := srsRoutes(rs, map[string]string{"ret-a": "return", "ret-b": "return", "fwd": "redirect", "direct": "redirect"})
	if !slices.Equal(ret, []string{"ret-a", "ret-b"}) || !slices.Equal(fwd, []string{"fwd"}) {
		t.Fatalf("%v %v", ret, fwd)
	}
}

// TestPinForwarding (M6.1): each transaction records the relay host,
// marker field and srsmail modes of the generation it was pinned to, as
// RCPT routes with it, also on a connection opened before a reload.
func TestPinForwarding(t *testing.T) {
	mk := func(id uint64, relay, marker string) *generation {
		g := &generation{id: id, lk: &lookups{}, p: &Policy{}, redirectMarker: marker, srsModes: map[string]string{relay: "redirect"}}
		g.cfg.RoutingDefaults.RelayHost = config.Ref(relay)

		return g
	}

	s := &gens{cur: mk(1, "fwd-a", "X-A")}
	sess := &session{gens: s, dnsMemo: &dnsMemo{}}

	sess.pinTransaction()
	s.swap(mk(2, "fwd-b", "X-B"))
	sess.pinTransaction()

	if sess.redirectRoute != "fwd-b" || sess.redirectMarker != "X-B" || sess.srsModes["fwd-b"] != "redirect" {
		t.Fatalf("route %q marker %q modes %v", sess.redirectRoute, sess.redirectMarker, sess.srsModes)
	}

	sess.releaseTransaction()
	s.stop()
}

// TestSpoolDKIM2 (M6.1): DKIM2 fields of the spooled message as received
// are reported, in any case of the name; no spool reports none, since
// cleanup reads the unchanged content itself.
func TestSpoolDKIM2(t *testing.T) {
	for msg, want := range map[string]bool{
		"Subject: s\r\n\r\nbody\r\n":                          false,
		"dkim2-signature: i=1\r\nSubject: s\r\n\r\nbody\r\n":  true,
		"Subject: s\r\nMessage-Instance: v=1\r\n\r\nbody\r\n": true,
		"Subject: s\r\n\r\nDKIM2-Signature: in body\r\n":      false,
	} {
		f, err := os.CreateTemp(t.TempDir(), "spool")
		if err != nil {
			t.Fatal(err)
		}

		if _, err := f.WriteString(msg); err != nil {
			t.Fatal(err)
		}

		if got := spoolDKIM2(&spool{f: f, n: int64(len(msg))}); got != want {
			t.Errorf("%q: %v", msg, got)
		}

		_ = f.Close()
	}

	if spoolDKIM2(nil) {
		t.Fatal("no spool reported fields")
	}
}
