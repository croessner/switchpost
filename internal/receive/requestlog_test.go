package receive

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"strings"
	"sync"
	"testing"

	"github.com/croessner/switchpost/internal/config"
)

// TestRequestLog (M16.4): every RCPT and every message leaves one line that says who
// asked, for what, and with which answer, the envelope as it was sent; a refusal
// before RCPT has its own, and the end of the session is noted.
func TestRequestLog(t *testing.T) {
	logs := &bytes.Buffer{}
	logger := pipelineLog(logs)

	addrs, _ := pipelineOpts(t, func(ic *config.Instance) {
		ic.MailFromRules = []config.MailFromRule{{ID: "no", Mode: "enforce", When: config.MailCondition{SenderAddresses: []string{"bad@example.org"}}, Action: "reject"}}
	}, func(o *RoleOptions) { o.Log = logger })

	c := dial(t, addrs["mx"])
	expect(t, c.cmd("EHLO client.example.org"), "250")
	expect(t, c.cmd("MAIL FROM:<bad@example.org>"), "553 ")
	expect(t, c.cmd("MAIL FROM:<Mixed.Case@example.org>"), "250 ")
	expect(t, c.cmd("RCPT TO:<User@Example.TEST>"), "250 ")
	expect(t, c.cmd("RCPT TO:<x@elsewhere.example>"), "550 ")
	expect(t, c.cmd("DATA"), "354 ")

	queued := c.cmd("Subject: private words\r\n\r\nbody\r\n.")
	expect(t, queued, "250 ")
	expect(t, c.cmd("QUIT"), "221 ")
	waitLog(t, logs, "session ended")

	lines := map[string][]map[string]any{}

	for l := range strings.Lines(logText(logs)) {
		var v map[string]any
		if err := json.Unmarshal([]byte(l), &v); err != nil {
			t.Fatal(err)
		}

		msg, _ := v["msg"].(string)
		lines[msg] = append(lines[msg], v)
	}

	check := func(v map[string]any, want map[string]any) {
		t.Helper()

		for k, w := range want {
			if v[k] != w {
				t.Errorf("%v: %s is %v, want %v", v["msg"], k, v[k], w)
			}
		}

		for _, k := range []string{"session", "client_port", "server", "duration"} {
			if v[k] == nil {
				t.Errorf("%v lacks %s", v["msg"], k)
			}
		}
	}

	if len(lines["request refused"]) != 1 || len(lines["recipient"]) != 2 || len(lines["message"]) != 1 || len(lines["session ended"]) != 1 {
		t.Fatalf("lines %v", lines)
	}

	qid := strings.TrimSpace(queued[strings.LastIndexByte(strings.TrimSpace(queued), ' ')+1:])

	check(lines["request refused"][0], map[string]any{"command": "mail", "from": "<bad@example.org>", "code": 553.0, "client": "127.0.0.1", "listener": "mx", "helo": "client.example.org"})
	check(lines["recipient"][0], map[string]any{"queue_id": qid, "from": "Mixed.Case@example.org", "to": "<User@Example.TEST>", "code": 250.0})
	check(lines["recipient"][1], map[string]any{"to": "<x@elsewhere.example>", "code": 550.0, "reply": "Relaying denied", "effective": nil})
	check(lines["message"][0], map[string]any{"queue_id": qid, "from": "Mixed.Case@example.org", "recipients": 1.0, "code": 250.0, "reply": "Queued as " + qid})
	check(lines["session ended"][0], map[string]any{"messages": 1.0, "reason": nil})

	if strings.Contains(logText(logs), "private words") {
		t.Error("the log holds content")
	}
}

// pipelineLog writes JSON lines to b, which waitLog and logText read.
func pipelineLog(b *bytes.Buffer) *slog.Logger {
	var mu sync.Mutex

	logLocks.Store(b, &mu)

	return slog.New(slog.NewJSONHandler(&lockedWriter{w: b, mu: &mu}, nil))
}
