package receive

import (
	"bufio"
	"context"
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
