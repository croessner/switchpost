package receive

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/config"
)

// TestStageDecide: list order, observed rules, defaults and the
// conditions each stage can see.
func TestStageDecide(t *testing.T) {
	r := &rules{log: slog.New(slog.NewTextHandler(io.Discard, nil)), obs: newObserver()}
	defer r.obs.close()

	local := netip.MustParseAddr("192.0.2.10")

	st := compileStage("before_data", "permit", []config.StageRule{
		{ID: "watch", Mode: "observe", When: config.StageCondition{AcceptedRcptGT: -1}, Action: "reject"},
		{ID: "bounce", Mode: "enforce", When: config.StageCondition{SenderIsNull: true, AcceptedRcptGT: 1}, Action: "reject"},
		{ID: "internal", Mode: "enforce", When: config.StageCondition{ClientIPs: []string{"192.0.2.0/24"}, AcceptedRcptGT: -1}, Action: "permit"},
		{ID: "late", Mode: "enforce", When: config.StageCondition{AcceptedRcptGT: -1}, Action: "defer"},
	}, config.Instance{}, &lookups{})

	f := func(addr netip.Addr, sender string, rcpts int) stageFacts {
		return stageFacts{sessionFacts: sessionFacts{listener: "mx", client: addr}, inMail: true, sender: sender, rcpts: rcpts}
	}

	cases := map[string]struct {
		f    stageFacts
		want string
	}{
		"null sender, two rcpts": {f(local, "", 2), "reject"},
		"null sender, one rcpt":  {f(local, "", 1), "permit"},
		"sender, two rcpts":      {f(local, "a@x.test", 2), "permit"},
		"outside, reaches defer": {f(netip.MustParseAddr("198.51.100.1"), "a@x.test", 1), "defer"},
	}

	for name, c := range cases {
		if got := st.decide(context.Background(), r, c.f, extRequest{}).action; got != c.want {
			t.Errorf("%s: %s, want %s", name, got, c.want)
		}
	}

	none := compileStage("connect", "reject", nil, config.Instance{}, &lookups{})
	if got := none.decide(context.Background(), r, stageFacts{}, extRequest{}).action; got != "reject" {
		t.Fatalf("default: %s", got)
	}

	for name, want := range map[string]string{"[192.0.2.1]": "address_literal", "localhost": "single_label", "mx.example.test": ""} {
		if got := heloKind(name); got != want {
			t.Errorf("helo kind %s: %q", name, got)
		}
	}
}

// TestStageSessions: connect, EHLO, before-DATA and end-of-message
// lists in real sessions.
func TestStageSessions(t *testing.T) {
	addrs, st := pipelineWith(t, func(ic *config.Instance) {
		ic.HeloRules = []config.StageRule{{ID: "single", When: config.StageCondition{HeloNameKind: "single_label", AcceptedRcptGT: -1}, Action: "reject"}}
		ic.BeforeDataRules = []config.StageRule{{ID: "bounce", When: config.StageCondition{SenderIsNull: true, AcceptedRcptGT: 1}, Action: "reject"}}
		ic.EndOfMessageRules = []config.StageRule{{ID: "later", When: config.StageCondition{SenderIsNull: true, AcceptedRcptGT: -1}, Action: "defer"}}
	}, nil)

	c := dial(t, addrs["mx"])
	expect(t, c.cmd("EHLO client.example.test"), "250 ")
	expect(t, c.cmd("EHLO localhost"), "550 Hello rejected")
	expect(t, c.cmd("MAIL FROM:<>"), "250 ")
	expect(t, c.cmd("RCPT TO:<user@example.test>"), "250 ")
	expect(t, c.cmd("RCPT TO:<anna@example.test>"), "250 ")
	expect(t, c.cmd("DATA"), "554 5.7.1")
	expect(t, c.cmd("RSET"), "250 ")
	expect(t, c.cmd("MAIL FROM:<>"), "250 ")
	expect(t, c.cmd("RCPT TO:<user@example.test>"), "250 ")
	expect(t, c.cmd("DATA"), "354")
	expect(t, c.cmd("Subject: t\r\n\r\nbody\r\n."), "451 4.7.1")

	if n := len(st.Candidates(100)); n != 0 {
		t.Fatalf("%d jobs after refusals", n)
	}

	expect(t, c.cmd("MAIL FROM:<a@example.org>"), "250 ")
	expect(t, c.cmd("RCPT TO:<user@example.test>"), "250 ")
	expect(t, c.cmd("DATA"), "354")
	expect(t, c.cmd("Subject: t\r\n\r\nbody\r\n."), "250 ")

	// The refused hello did not replace the accepted one (RFC 5321 §4.1.4).
	q := st.Candidates(10)
	if len(q) != 1 {
		t.Fatalf("%d jobs", len(q))
	}

	readContent(t, st, string(q[0].QID))
}

// TestConnectRefused: a connect reject answers 554 and serves only QUIT;
// a defer answers 421 and closes.
func TestConnectRefused(t *testing.T) {
	for action, want := range map[string]string{"reject": "554 Service refused", "defer": "421 Service not available"} {
		addrs, _ := pipelineWith(t, func(ic *config.Instance) {
			ic.ConnectRules = []config.StageRule{{ID: "all", When: config.StageCondition{PeerIPs: []string{"127.0.0.0/8"}, AcceptedRcptGT: -1}, Action: action}}
		}, nil)

		conn, err := net.Dial("tcp", addrs["mx"])
		if err != nil {
			t.Fatal(err)
		}

		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
		r := bufio.NewReader(conn)

		line, _ := r.ReadString('\n')
		if !strings.HasPrefix(line, want) {
			t.Fatalf("%s: greeting %q", action, line)
		}

		if action == "reject" {
			_, _ = conn.Write([]byte("EHLO c.test\r\nQUIT\r\n"))
			a, _ := r.ReadString('\n')
			b, _ := r.ReadString('\n')

			if !strings.HasPrefix(a, "503") || !strings.HasPrefix(b, "221") {
				t.Fatalf("after 554: %q %q", a, b)
			}
		}

		_ = conn.Close()
	}
}

// TestAcceptedRecipients (ARCHITECTURE "Client, HELO and session rules"): the count is
// of accepted RCPT commands: an alias of ten targets is one, a refused one is none, RSET
// starts anew, DATA and the first BDAT ask alike, and an observed rule refuses nothing.
func TestAcceptedRecipients(t *testing.T) {
	for _, mode := range []string{"enforce", "observe"} {
		addrs, _ := pipelineWith(t, func(ic *config.Instance) {
			ten := make([]string, 0, 10)
			for i := range cap(ten) {
				ten = append(ten, fmt.Sprintf("t%d@example.test", i))
			}

			ic.Extensions = []string{"SIZE", "PIPELINING", "ENHANCEDSTATUSCODES", "CHUNKING"}

			users := map[string][]string{"user@example.test": {"x"}}
			for _, a := range ten {
				users[a] = []string{"x"}
			}

			ic.Maps = map[string]config.LookupMap{
				"users":   {Type: "static", Entries: users},
				"aliases": {Type: "static", Entries: map[string][]string{"team@example.test": ten}},
			}
			ic.InboundDomains[0].RecipientsMap, ic.AliasMap = "users", "aliases"
			ic.AliasLimits = config.AliasLimits{MaxDepth: 4, MaxDirectTargets: 10, MaxReferences: 50, MaxCalls: 50, Timeout: config.Duration(5 * time.Second)}
			ic.BeforeDataRules = []config.StageRule{{ID: "one", Mode: mode, When: config.StageCondition{AcceptedRcptGT: 1}, Action: "reject"}}
		}, nil)

		refused := map[string]string{"enforce": "554 5.7.1", "observe": "354"}[mode]

		c := dial(t, addrs["mx"])
		c.ehlo()

		begin := func(rcpts ...string) {
			t.Helper()
			expect(t, c.cmd("MAIL FROM:<a@example.org>"), "250 ")

			for _, r := range rcpts {
				want := "250 "
				if r == "nobody" {
					want = "550 "
				}

				expect(t, c.cmd("RCPT TO:<"+r+"@example.test>"), want)
			}
		}

		begin("team", "nobody")
		expect(t, c.cmd("DATA"), "354")
		expect(t, c.cmd("Subject: t\r\n\r\nbody\r\n."), "250 ")

		begin("user")
		expect(t, c.cmd("RSET"), "250 ")
		begin("team")
		expect(t, c.cmd("BDAT 8 LAST\r\nX: y\r\n"), "250 ")

		begin("team", "user")
		expect(t, c.cmd("BDAT 8 LAST\r\nX: y\r\n"), map[string]string{"enforce": "554 5.7.1", "observe": "250 "}[mode])

		if mode == "enforce" {
			expect(t, c.cmd("RSET"), "250 ")
		}

		begin("team", "user")
		expect(t, c.cmd("DATA"), refused)
	}
}

// TestHeloVerbs: a hello rule holds for HELO as for EHLO, for the names it lists and
// its listener only, and is asked again after STARTTLS.
func TestHeloVerbs(t *testing.T) {
	ca, profiles := tlsProfiles(t, "none")

	addrs, _ := pipelineWith(t, func(ic *config.Instance) {
		ic.MaxConnections = 100
		mx := ic.Listeners["mx"]
		mx.MaxConnections = 100
		mx.TLSMode, mx.TLSProfile = "starttls", "mail"
		other := mx
		other.Port = 26
		ic.Listeners["mx"], ic.Listeners["other"] = mx, other
		ic.HeloRules = []config.StageRule{
			{ID: "own", When: config.StageCondition{Listeners: []string{"mx"}, HeloNames: []string{"mx1.example.test", "mx2.example.test"}, AcceptedRcptGT: -1}, Action: "reject"},
			{ID: "single", When: config.StageCondition{Listeners: []string{"mx"}, HeloNameKind: "single_label", AcceptedRcptGT: -1}, Action: "reject"},
		}
	}, profiles)

	for _, verb := range []string{"HELO", "EHLO"} {
		for _, name := range []string{"mx1.example.test", "mx2.example.test", "localhost"} {
			expect(t, dial(t, addrs["mx"]).cmd(verb+" "+name), "550 Hello rejected")
			expect(t, dial(t, addrs["other"]).cmd(verb+" "+name), "250")
		}

		expect(t, dial(t, addrs["mx"]).cmd(verb+" client.example.test"), "250")
	}

	c := dial(t, addrs["mx"])
	c.ehlo()
	c.startTLS(ca, nil)
	expect(t, c.cmd("EHLO mx1.example.test"), "550 Hello rejected")
	expect(t, c.cmd("EHLO client.example.test"), "250")
}

// TestVrfyTellsNothing: a known and an unknown address get the same answer to VRFY and
// their own at RCPT.
func TestVrfyTellsNothing(t *testing.T) {
	addrs, _ := pipelineWith(t, func(ic *config.Instance) {
		ic.Maps = map[string]config.LookupMap{"users": {Type: "static", Entries: map[string][]string{"user@example.test": {"x"}}}}
		ic.InboundDomains[0].RecipientsMap = "users"
	}, nil)

	c := dial(t, addrs["mx"])
	c.ehlo()

	known, unknown := c.cmd("VRFY user@example.test"), c.cmd("VRFY nobody@example.test")
	if known != unknown || !strings.HasPrefix(known, "252 ") {
		t.Fatalf("%q and %q", known, unknown)
	}

	expect(t, c.cmd("MAIL FROM:<a@example.org>"), "250 ")
	expect(t, c.cmd("RCPT TO:<user@example.test>"), "250 ")
	expect(t, c.cmd("RCPT TO:<nobody@example.test>"), "550 ")
}
