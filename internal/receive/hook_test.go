package receive

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/hooks/hookstest"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/dnsres"
	"github.com/croessner/switchpost/internal/hooks"
	"github.com/croessner/switchpost/internal/queue"
	"github.com/croessner/switchpost/internal/queue/filestore"
	"github.com/croessner/switchpost/internal/receive/milter"
	"github.com/croessner/switchpost/internal/receive/milter/miltertest"
)

// hookScanner is a synthetic MTA Hooks scanner on loopback: it echoes
// the requested subscriptions and answers each hook request with the
// patch its answer function returns ("" for 204).
type hookScanner struct {
	srv    *httptest.Server
	mu     sync.Mutex
	bodies []map[string]any
	answer func(body map[string]any) (int, string)
}

func startHookScanner(t *testing.T, answer func(body map[string]any) (int, string)) *hookScanner {
	t.Helper()

	s := &hookScanner{answer: answer}
	mux := http.NewServeMux()

	mux.HandleFunc("POST /registrations", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer synthetic-hook-token" {
			w.WriteHeader(http.StatusUnauthorized)

			return
		}

		var req map[string]any

		_ = json.NewDecoder(r.Body).Decode(&req)

		w.Header().Set("Location", "/registrations/r1")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{"id": "r1", "hookEndpoint": "/hooks/r1", "serialization": "application/json", "subscriptions": req["subscriptions"]})
	})
	mux.HandleFunc("DELETE /registrations/r1", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	mux.HandleFunc("POST /hooks/r1", func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any

		_ = json.NewDecoder(r.Body).Decode(&body)

		s.mu.Lock()
		s.bodies = append(s.bodies, body)
		answer := s.answer
		s.mu.Unlock()

		code, patch := answer(body)
		if patch == "" {
			w.WriteHeader(code)

			return
		}

		w.Header().Set("Content-Type", "application/json-patch+json")
		w.WriteHeader(code)
		_, _ = io.WriteString(w, patch)
	})

	s.srv = httptest.NewServer(hookstest.CBOR(mux))
	t.Cleanup(s.srv.Close)

	return s
}

func (s *hookScanner) requests() []map[string]any {
	s.mu.Lock()
	defer s.mu.Unlock()

	return append([]map[string]any(nil), s.bodies...)
}

// hookRegistration registers with the scanner over loopback HTTP.
func hookRegistration(t *testing.T, s *hookScanner, subs ...config.HookSub) config.HookRegistration {
	t.Helper()

	token := filepath.Join(t.TempDir(), "hook-token")
	if err := os.WriteFile(token, []byte("synthetic-hook-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	return config.HookRegistration{
		Label: "scan", RegistrationURL: s.srv.URL + "/registrations", LoopbackPlaintext: true, Bearer: config.SecretFile(token),
		Timeout: config.Duration(2 * time.Second), TTL: config.Duration(time.Hour), RenewBefore: config.Duration(time.Minute),
		MaxReplyBytes: 65536, MaxRetries: 1, RetryInterval: config.Duration(20 * time.Millisecond), Subscriptions: subs,
		MaxMessageBytes: 1 << 20, WorkingSetBytes: 1 << 26, Serialization: scannerSpeaks,
	}
}

func grants(paths ...string) []config.HookGrant {
	out := make([]config.HookGrant, len(paths))
	for i, p := range paths {
		out[i] = config.HookGrant{Path: p, Max: -1}
	}

	return out
}

func rcptOf(body map[string]any) (string, []any) {
	env, _ := body["envelope"].(map[string]any)
	to, _ := env["to"].([]any)

	if len(to) == 0 {
		return "", nil
	}

	last, _ := to[len(to)-1].(map[string]any)
	addr, _ := last["address"].(string)

	return addr, to
}

// TestHookStages: one registration at connect, rcpt and data. Extension
// data written at connect reaches the transaction; RCPT reject, defer
// and disconnect come from the scanner's action and response class;
// rejected recipients appear with their status; header changes reach the
// queue with untouched fields octet for octet (draft-03 §§5.4, 5.5, 5.8,
// 6.4).
func TestHookStages(t *testing.T) {
	s := startHookScanner(t, func(body map[string]any) (int, string) {
		switch body["stage"] {
		case "connect":
			return 200, `[{"op":"add","path":"/ext/org.example.scan","value":{"seen":"connect"}}]`
		case "rcpt":
			addr, _ := rcptOf(body)

			switch addr {
			case "bad@example.test":
				return 200, `[{"op":"replace","path":"/action","value":"reject"},{"op":"replace","path":"/response","value":{"code":550,"enhancedCode":"5.7.1","message":"no"}}]`
			case "later@example.test":
				return 200, `[{"op":"replace","path":"/action","value":"reject"},{"op":"replace","path":"/response","value":{"code":451,"enhancedCode":"4.7.1","message":"later"}}]`
			}
		case "data":
			return 200, `[{"op":"add","path":"/message/headers/0","value":{"name":"X-Scan","value":" clean"}},` +
				`{"op":"replace","path":"/message/headers/2/value","value":" changed"}]`
		}

		return 204, ""
	})

	reg := hookRegistration(t, s,
		config.HookSub{Stages: []string{"connect", "ehlo"}, Filter: config.HookFilter{HookCondition: config.HookCondition{ClientIP: "127.0.0.0/8"}}, Grants: append(grants("/ext", "/action", "/response"), config.HookGrant{Path: "/response/delayMs", Max: 0}), OnFailure: "tempfail"},
		config.HookSub{Stages: []string{"rcpt"}, Properties: []string{"/envelope", "/ext", "/session"}, Grants: append(grants("/action", "/response"), config.HookGrant{Path: "/response/delayMs", Max: 0}), OnFailure: "tempfail"},
		config.HookSub{Stages: []string{"data"}, Properties: []string{"/message/headers"}, Grants: grants("/message/headers"), OnFailure: "tempfail"},
	)

	addrs, st := pipelineWith(t, func(ic *config.Instance) {
		ic.HookRegistrations = map[string]config.HookRegistration{"scanner": reg}
		ic.ConnectRules = []config.StageRule{{ID: "hook", Mode: "enforce", When: config.StageCondition{AcceptedRcptGT: -1}, HookRef: "scanner"}}
		ic.HeloRules = []config.StageRule{{ID: "hook", Mode: "enforce", When: config.StageCondition{AcceptedRcptGT: -1}, HookRef: "scanner"}}
		ic.RcptRules = []config.RcptRule{{ID: "hook", Mode: "enforce", HookRef: "scanner"}}
		ic.RcptDefault = "permit"
		ic.EndOfMessageRules = []config.StageRule{{ID: "hook", Mode: "enforce", When: config.StageCondition{AcceptedRcptGT: -1}, HookRef: "scanner"}}
		// A disconnect has no catalog key, so no footer.
		ic.RejectFooters = []config.RejectFooter{{ReplyKey: "*", Text: "W"}}
	}, nil)

	c := dial(t, addrs["mx"])
	expect(t, c.cmd("EHLO client.example.test"), "250 ")
	expect(t, c.cmd("MAIL FROM:<a@example.org>"), "250 ")
	expect(t, c.cmd("RCPT TO:<bad@example.test>"), "550 5.7.1")
	expect(t, c.cmd("RCPT TO:<later@example.test>"), "451 4.7.1 later")
	expect(t, c.cmd("RCPT TO:<good@example.test>"), "250 ")

	got := sendMessage(t, c, "From:  a@example.org\r\nSubject: hi\r\n folded\r\n\r\nbody\r\n")

	qid := strings.TrimPrefix(got, "250 2.0.0 Queued as ")
	if qid == got {
		t.Fatalf("end of message: %q", got)
	}

	stored := readContent(t, st, qid)
	if !strings.Contains(stored, "X-Scan: clean\r\nFrom:  a@example.org\r\nSubject: changed\r\n\r\nbody\r\n") {
		t.Fatalf("stored message: %q", stored)
	}

	checkHookRequests(t, s.requests())

	// A disconnect closes the session with 421.
	s.mu.Lock()
	s.answer = func(body map[string]any) (int, string) {
		if body["stage"] == "rcpt" {
			return 200, `[{"op":"replace","path":"/action","value":"disconnect"},{"op":"replace","path":"/response","value":{"code":421,"enhancedCode":"4.7.0","message":"bye"}}]`
		}

		return 204, ""
	}
	s.mu.Unlock()

	c = dial(t, addrs["mx"])
	expect(t, c.cmd("EHLO client.example.test"), "250 ")
	expect(t, c.cmd("MAIL FROM:<a@example.org>"), "250 ")
	expect(t, c.cmd("RCPT TO:<x@example.test>"), "421 4.7.0")

	if _, err := c.r.ReadString('\n'); err == nil {
		t.Error("session open after disconnect")
	}

	// At connect the disconnect's 421 equals the deferral but carries no
	// footer.
	s.mu.Lock()
	s.answer = func(body map[string]any) (int, string) {
		if body["stage"] == "connect" {
			return 200, `[{"op":"replace","path":"/action","value":"disconnect"},{"op":"replace","path":"/response","value":{"code":421,"enhancedCode":"4.7.0","message":"bye"}}]`
		}

		return 204, ""
	}
	s.mu.Unlock()

	conn, err := net.Dial("tcp", addrs["mx"])
	if err != nil {
		t.Fatal(err)
	}

	defer func() { _ = conn.Close() }()

	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))

	if line, _ := bufio.NewReader(conn).ReadString('\n'); line != "421 bye\r\n" {
		t.Errorf("connect disconnect: %q", line)
	}

	// The same at EHLO.
	s.mu.Lock()
	s.answer = func(body map[string]any) (int, string) {
		if body["stage"] == "ehlo" {
			return 200, `[{"op":"replace","path":"/action","value":"disconnect"},{"op":"replace","path":"/response","value":{"code":421,"enhancedCode":"4.7.0","message":"bye"}}]`
		}

		return 204, ""
	}
	s.mu.Unlock()

	c = dial(t, addrs["mx"])
	if got := c.cmd("EHLO client.example.test"); got != "421 bye" {
		t.Errorf("ehlo disconnect: %q", got)
	}
}

// checkHookRequests checks the RCPT request for the accepted recipient
// and that data requests carry only subscribed properties.
func checkHookRequests(t *testing.T, reqs []map[string]any) {
	t.Helper()

	var good map[string]any

	for _, r := range reqs {
		if addr, _ := rcptOf(r); r["stage"] == "rcpt" && addr == "good@example.test" {
			good = r
		}
	}

	if good == nil {
		t.Fatal("no rcpt request for good@example.test")
	}

	_, to := rcptOf(good)

	var got []string

	for _, r := range to {
		m, _ := r.(map[string]any)
		got = append(got, fmt.Sprintf("%v/%v", m["status"], m["decidedBy"]))
	}

	if strings.Join(got, " ") != "failed/scan deferred/scan pending/mta" {
		t.Errorf("recipients: %v", got)
	}

	if ext, _ := good["ext"].(map[string]any); ext["org.example.scan"] == nil {
		t.Errorf("extension data from connect missing: %v", good["ext"])
	}

	if sess, _ := good["session"].(map[string]any); sess["id"] == "" || sess["client"].(map[string]any)["ip"] != "127.0.0.1" {
		t.Errorf("session: %v", good["session"])
	}

	// Properties outside the subscription stay out (§5.2).
	for _, r := range reqs {
		if r["stage"] == "data" && (r["envelope"] != nil || r["session"] != nil) {
			t.Errorf("data request carries unsubscribed properties: %v", r)
		}
	}
}

// TestHookFailures: an invalid patch or an unreachable scanner follows
// the subscription's onFailure: tempfail defers with 451, continue goes
// on (§7.3); an observed entry's changes are dropped.
func TestHookFailures(t *testing.T) {
	for name, tc := range map[string]struct {
		onFailure, mode string
		down            bool
		want            string
	}{
		"invalid tempfail":  {onFailure: "tempfail", mode: "enforce", want: "451 4.3.0"},
		"invalid continue":  {onFailure: "continue", mode: "enforce", want: "250 2.0.0"},
		"down tempfail":     {onFailure: "tempfail", mode: "enforce", down: true, want: "451 4.3.0"},
		"down continue":     {onFailure: "continue", mode: "enforce", down: true, want: "250 2.0.0"},
		"observed rejected": {onFailure: "tempfail", mode: "observe", want: "250 2.0.0"},
	} {
		t.Run(name, func(t *testing.T) {
			s := startHookScanner(t, func(map[string]any) (int, string) {
				if name == "observed rejected" {
					return 200, `[{"op":"add","path":"/message/headers/0","value":{"name":"X-Observed","value":" yes"}},{"op":"replace","path":"/action","value":"reject"}]`
				}

				// No grant covers /stage: the patch is invalid.
				return 200, `[{"op":"replace","path":"/stage","value":"rcpt"}]`
			})

			reg := hookRegistration(t, s, config.HookSub{Stages: []string{"data"}, Properties: []string{"/message/headers"}, Grants: grants("/message/headers", "/action"), OnFailure: tc.onFailure})
			if tc.down {
				s.srv.Close()
			}

			addrs, st := pipelineWith(t, func(ic *config.Instance) {
				ic.HookRegistrations = map[string]config.HookRegistration{"scanner": reg}
				ic.EndOfMessageRules = []config.StageRule{{ID: "hook", Mode: tc.mode, When: config.StageCondition{AcceptedRcptGT: -1}, HookRef: "scanner"}}
			}, nil)

			c := dial(t, addrs["mx"])
			expect(t, c.cmd("EHLO client.example.test"), "250 ")
			expect(t, c.cmd("MAIL FROM:<a@example.org>"), "250 ")
			expect(t, c.cmd("RCPT TO:<x@example.test>"), "250 ")

			got := sendMessage(t, c, "Subject: hi\r\n\r\nbody\r\n")
			expect(t, got, tc.want)

			if qid := strings.TrimPrefix(got, "250 2.0.0 Queued as "); qid != got && strings.Contains(readContent(t, st, qid), "X-Observed") {
				t.Error("observed change applied")
			}
		})
	}
}

// TestHookThenMilter: a Milter filter after a hook entry sees the
// hook's header section, so its index-based change addresses the field
// the hook inserted.
func TestHookThenMilter(t *testing.T) {
	s := startHookScanner(t, func(map[string]any) (int, string) {
		return 200, `[{"op":"add","path":"/message/headers/0","value":{"name":"X-Tag","value":" hook"}}]`
	})
	reg := hookRegistration(t, s, config.HookSub{Stages: []string{"data"}, Properties: []string{"/message/headers"}, Grants: grants("/message/headers"), OnFailure: "tempfail"})

	var saw atomic.Bool

	f := miltertest.Start(t, miltertest.Options{
		Actions: milter.ActAddHeaders | milter.ActChgHeaders,
		Answer: func(e miltertest.Event) []miltertest.Packet {
			if e.Cmd == 'L' && len(e.Args) > 0 && e.Args[0] == "X-Tag" {
				saw.Store(true)
			}

			if e.Cmd == 'E' {
				return []miltertest.Packet{miltertest.ChgHeader(1, "X-Tag", "milter"), miltertest.Continue}
			}

			return []miltertest.Packet{miltertest.Continue}
		},
	})

	addrs, st := pipelineWith(t, func(ic *config.Instance) {
		ic.HookRegistrations = map[string]config.HookRegistration{"scanner": reg}
		ic.MilterFilters = map[string]config.MilterFilter{"m": milterConfig(f)}
		ic.EndOfMessageRules = []config.StageRule{
			{ID: "hook", Mode: "enforce", When: config.StageCondition{AcceptedRcptGT: -1}, HookRef: "scanner"},
			{ID: "milter", Mode: "enforce", When: config.StageCondition{AcceptedRcptGT: -1}, MilterRef: "m"},
		}
	}, nil)

	c := dial(t, addrs["mx"])
	expect(t, c.cmd("EHLO client.example.test"), "250 ")
	expect(t, c.cmd("MAIL FROM:<a@example.org>"), "250 ")
	expect(t, c.cmd("RCPT TO:<x@example.test>"), "250 ")

	got := sendMessage(t, c, "Subject: hi\r\n\r\nbody\r\n")
	expect(t, got, "250 2.0.0")

	content := readContent(t, st, strings.TrimPrefix(got, "250 2.0.0 Queued as "))
	if !saw.Load() || strings.Count(content, "X-Tag:") != 1 || !strings.Contains(content, "X-Tag: milter\r\n") {
		t.Errorf("filter saw the hook's field %v; queued header %q", saw.Load(), content[:strings.Index(content, "\r\n\r\n")])
	}
}

// TestHookOversizedHeader: a header section above the limit is refused,
// so onFailure continue cannot be used to skip the scanner.
func TestHookOversizedHeader(t *testing.T) {
	s := startHookScanner(t, func(map[string]any) (int, string) { return 204, "" })
	reg := hookRegistration(t, s, config.HookSub{Stages: []string{"data"}, Properties: []string{"/message/headers"}, OnFailure: "continue"})

	addrs, st := pipelineWith(t, func(ic *config.Instance) {
		ic.HookRegistrations = map[string]config.HookRegistration{"scanner": reg}
		ic.EndOfMessageRules = []config.StageRule{{ID: "hook", Mode: "enforce", When: config.StageCondition{AcceptedRcptGT: -1}, HookRef: "scanner"}}
	}, nil)

	var b strings.Builder
	for b.Len() <= maxMilterHeader {
		b.WriteString("X-Pad: " + strings.Repeat("a", 900) + "\r\n")
	}

	c := dial(t, addrs["mx"])
	c.ehlo()
	expect(t, c.cmd("MAIL FROM:<a@example.org>"), "250 ")
	expect(t, c.cmd("RCPT TO:<user@example.test>"), "250 ")

	if rp := sendMessage(t, c, b.String()+"\r\nbody\r\n"); !strings.HasPrefix(rp, "5") {
		t.Fatalf("oversized header: %s", rp)
	}

	if n := len(st.Candidates(100)); n != 0 {
		t.Fatalf("%d jobs", n)
	}
}

// TestHookMailStage: a registration in smtpd.mail_from_rules decides
// MAIL FROM: reject, a 4xx reject defers, disconnect closes with 421;
// extension data written at mail reaches the RCPT request of the same
// transaction; the scanner sees the received sender once, not its
// canonical form (draft-03 §§5.8, 6.4; M3.3).
func TestHookMailStage(t *testing.T) {
	s := startHookScanner(t, func(body map[string]any) (int, string) {
		env, _ := body["envelope"].(map[string]any)
		from, _ := env["from"].(map[string]any)

		switch body["stage"] {
		case "mail":
			switch from["address"] {
			case "bad@example.org":
				return 200, `[{"op":"replace","path":"/action","value":"reject"},{"op":"replace","path":"/response","value":{"code":550,"enhancedCode":"5.7.1","message":"no"}}]`
			case "later@example.org":
				return 200, `[{"op":"replace","path":"/action","value":"reject"},{"op":"replace","path":"/response","value":{"code":451,"enhancedCode":"4.7.1","message":"later"}}]`
			case "bye@example.org":
				return 200, `[{"op":"replace","path":"/action","value":"disconnect"},{"op":"replace","path":"/response","value":{"code":421,"enhancedCode":"4.7.0","message":"bye"}}]`
			}

			return 200, `[{"op":"add","path":"/ext/org.example.mail","value":{"seen":"mail"}}]`
		}

		return 204, ""
	})

	reg := hookRegistration(t, s,
		config.HookSub{Stages: []string{"mail"}, Filter: config.HookFilter{HookCondition: config.HookCondition{EnvelopeFrom: "*@example.org"}}, Properties: []string{"/envelope"}, Grants: grants("/action", "/response", "/ext"), OnFailure: "tempfail"},
		config.HookSub{Stages: []string{"rcpt"}, Properties: []string{"/ext"}, OnFailure: "continue"},
	)

	addrs, _ := pipelineWith(t, func(ic *config.Instance) {
		ic.HookRegistrations = map[string]config.HookRegistration{"scanner": reg}
		ic.MailFromRules = []config.MailFromRule{{ID: "hook", Mode: "enforce", HookRef: "scanner"}}
		ic.RcptRules = []config.RcptRule{{ID: "hook", Mode: "enforce", HookRef: "scanner"}}
		ic.RcptDefault = "permit"
	}, nil)

	c := dial(t, addrs["mx"])
	expect(t, c.cmd("EHLO client.example.test"), "250 ")
	expect(t, c.cmd("MAIL FROM:<bad@example.org>"), "550 5.7.1 no")
	expect(t, c.cmd("MAIL FROM:<later@example.org>"), "451 4.7.1")
	expect(t, c.cmd("MAIL FROM:<other@example.net>"), "250 ")
	expect(t, c.cmd("RSET"), "250 ")
	expect(t, c.cmd("MAIL FROM:<good@example.org>"), "250 ")
	expect(t, c.cmd("RCPT TO:<x@example.test>"), "250 ")

	var mails, withExt int

	for _, r := range s.requests() {
		env, _ := r["envelope"].(map[string]any)
		from, _ := env["from"].(map[string]any)

		switch r["stage"] {
		case "mail":
			mails++

			if from["address"] == "other@example.net" {
				t.Error("filter did not exclude other@example.net")
			}
		case "rcpt":
			if ext, _ := r["ext"].(map[string]any); ext["org.example.mail"] != nil {
				withExt++
			}
		}
	}

	if mails != 3 || withExt != 1 {
		t.Fatalf("mail requests %d, rcpt requests with mail extension data %d", mails, withExt)
	}

	c = dial(t, addrs["mx"])
	expect(t, c.cmd("EHLO client.example.test"), "250 ")
	expect(t, c.cmd("MAIL FROM:<bye@example.org>"), "421 4.7.0")

	if _, err := c.r.ReadString('\n'); err == nil {
		t.Error("session open after disconnect")
	}
}

// TestHookMailExtPerTransaction: extension data a scanner writes at a
// refused MAIL never reaches the next MAIL of the session (draft-03 §5.8).
func TestHookMailExtPerTransaction(t *testing.T) {
	s := startHookScanner(t, func(body map[string]any) (int, string) {
		if body["stage"] != "mail" {
			return 204, ""
		}

		env, _ := body["envelope"].(map[string]any)
		from, _ := env["from"].(map[string]any)

		patch := `[{"op":"add","path":"/ext/org.example.mail","value":{"seen":"` + fmt.Sprint(from["address"]) + `"}}`
		if from["address"] == "first@example.org" {
			patch += `,{"op":"replace","path":"/action","value":"reject"}`
		}

		return 200, patch + "]"
	})

	reg := hookRegistration(t, s, config.HookSub{Stages: []string{"mail"}, Properties: []string{"/envelope", "/ext"}, Grants: grants("/action", "/ext"), OnFailure: "tempfail"})

	addrs, _ := pipelineWith(t, func(ic *config.Instance) {
		ic.HookRegistrations = map[string]config.HookRegistration{"scanner": reg}
		ic.MailFromRules = []config.MailFromRule{
			{ID: "hook", Mode: "enforce", HookRef: "scanner"},
			{ID: "blocked", Mode: "enforce", When: config.MailCondition{SenderAddresses: []string{"blocked@example.org"}}, Action: "reject"},
		}
	}, nil)

	c := dial(t, addrs["mx"])
	expect(t, c.cmd("EHLO client.example.test"), "250 ")
	expect(t, c.cmd("MAIL FROM:<first@example.org>"), "553 ")
	expect(t, c.cmd("MAIL FROM:<blocked@example.org>"), "553 ")
	expect(t, c.cmd("MAIL FROM:<third@example.org>"), "250 ")

	reqs := s.requests()
	if len(reqs) != 3 {
		t.Fatalf("%d mail requests", len(reqs))
	}

	for i, r := range reqs[1:] {
		if ext, _ := r["ext"].(map[string]any); len(ext) != 0 {
			t.Errorf("mail request %d carries extension data of a refused MAIL: %v", i+2, ext)
		}
	}
}

// TestHookContent (M14.2, draft-03 §5.5): a data scanner that reads the message
// gets it as the entries before it left it and changes a text, a part or the
// whole message; what it leaves alone keeps its octets. A change that is no
// message, one above the size limit and a message above the scanner's limit
// take the failure policy.
func TestHookContent(t *testing.T) {
	const content = "Subject: t\r\nX-Odd :  kept \r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\nContent-Type: text/plain\r\n\r\nold\r\n--b\r\nContent-Type: image/png\r\nContent-Transfer-Encoding: base64\r\n\r\nAAAA\r\n--b--\r\n"

	var (
		mu    sync.Mutex
		patch string
		seen  map[string]any
	)

	s := startHookScanner(t, func(body map[string]any) (int, string) {
		mu.Lock()
		defer mu.Unlock()

		seen, _ = body["message"].(map[string]any)

		return 200, patch
	})

	// The filter behind the scanner reads the changed body.
	var footer atomic.Bool

	f := miltertest.Start(t, miltertest.Options{
		Actions: milter.ActAddHeaders | milter.ActChgBody,
		Answer: func(e miltertest.Event) []miltertest.Packet {
			if e.Cmd == 'B' {
				footer.Store(strings.Contains(string(e.Raw), "footer"))
			}

			if e.Cmd == 'E' && footer.Load() {
				return []miltertest.Packet{miltertest.AddHeader("X-Footer", "seen"), miltertest.Continue}
			}

			return []miltertest.Packet{miltertest.Continue}
		},
	})

	run := func(max int64, onFailure string) (string, *filestore.Store) {
		reg := hookRegistration(t, s, config.HookSub{Stages: []string{"data"}, OnFailure: onFailure,
			Filter:     config.HookFilter{Operator: "not", Conditions: []config.HookFilterGroup{{HookCondition: config.HookCondition{Subject: "other"}}}},
			Properties: []string{"/message/bodyValues", "/message/bodyStructure"}, Grants: grants("/message", "/rawMessage")})
		reg.MaxMessageBytes = max

		addrs, st := pipelineWith(t, func(ic *config.Instance) {
			ic.Limits.MaxMessageBytes = 4096
			ic.HookRegistrations = map[string]config.HookRegistration{"scanner": reg}
			m := milterConfig(f)
			m.Permissions = config.MilterPermissions{AddHeaders: true}
			ic.MilterFilters = map[string]config.MilterFilter{"m": m}
			ic.EndOfMessageRules = []config.StageRule{
				{ID: "hook", Mode: "enforce", When: config.StageCondition{AcceptedRcptGT: -1}, HookRef: "scanner"},
				{ID: "milter", Mode: "enforce", When: config.StageCondition{AcceptedRcptGT: -1}, MilterRef: "m"},
			}
		}, nil)

		return addrs["mx"], st
	}

	addr, st := run(1<<20, "tempfail")

	send := func(addr, p string) string {
		t.Helper()

		mu.Lock()
		patch = p
		mu.Unlock()

		c := dial(t, addr)
		defer func() { _ = c.c.Close() }()

		c.ehlo()
		expect(t, c.cmd("MAIL FROM:<a@example.org>"), "250 ")
		expect(t, c.cmd("RCPT TO:<user@example.test>"), "250 ")

		return sendMessage(t, c, content)
	}

	queued := func(got string) string {
		t.Helper()
		expect(t, got, "250 2.0.0 Queued as ")

		return readContent(t, st, strings.TrimPrefix(got, "250 2.0.0 Queued as "))
	}

	if got := queued(send(addr, "[]")); !strings.HasSuffix(got, content) {
		t.Errorf("an unchanged message: %q", got)
	}

	values, _ := seen["bodyValues"].(map[string]any)

	text, _ := values["1"].(map[string]any)
	if text["value"] != "old" || seen["attachments"] != nil {
		t.Errorf("shown %v", seen)
	}

	got := queued(send(addr, `[{"op":"replace","path":"/message/bodyValues/1/value","value":"new\nfooter"},{"op":"add","path":"/message/headers/0","value":{"name":"X-First","value":" 1"}}]`))
	want := strings.Replace(strings.Replace(content, "Content-Type: text/plain\r\n\r\nold", "Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 7bit\r\n\r\nnew\r\nfooter", 1), "\r\n\r\n--b", "\r\nX-Footer: seen\r\n\r\n--b", 1)

	if !strings.HasSuffix(got, "X-First: 1\r\n"+want) {
		t.Errorf("a changed text: %q\nwant %q", got, want)
	}

	if got := queued(send(addr, `[{"op":"remove","path":"/message/bodyStructure/subParts/1"}]`)); strings.Contains(got, "image/png") || !strings.HasSuffix(got, "\r\n\r\nold\r\n--b--\r\n") {
		t.Errorf("a removed part: %q", got)
	}

	if got := queued(send(addr, `[{"op":"replace","path":"/rawMessage","value":"QTogYg0KDQpjDQo="}]`)); !strings.HasSuffix(got, "A: b\r\n\r\nc\r\n") {
		t.Errorf("a new message: %q", got)
	}

	for name, p := range map[string]string{
		"no message": `[{"op":"replace","path":"/rawMessage","value":"QUFB"}]`,
		"derived":    `[{"op":"add","path":"/message/subject","value":"x"}]`,
		"too large":  `[{"op":"replace","path":"/message/bodyValues/1/value","value":"` + strings.Repeat("x", 5000) + `"}]`,
	} {
		if got := send(addr, p); !strings.HasPrefix(got, "451 ") {
			t.Errorf("%s: %q", name, got)
		}
	}

	for policy, want := range map[string]string{"tempfail": "451 ", "continue": "250 "} {
		small, _ := run(1024/8, policy)
		expect(t, send(small, "[]"), want)
	}
}

// TestHookCapabilities (M14.1, draft-03 §5.10): at ehlo a scanner sees the offer
// and withholds extensions, which are then not served; it cannot add one.
func TestHookCapabilities(t *testing.T) {
	var (
		mu    sync.Mutex
		patch string
		shown map[string]any
	)

	s := startHookScanner(t, func(body map[string]any) (int, string) {
		mu.Lock()
		defer mu.Unlock()

		shown, _ = body["capabilities"].(map[string]any)

		return 200, patch
	})

	reg := hookRegistration(t, s, config.HookSub{Stages: []string{"ehlo"}, OnFailure: "tempfail", Properties: []string{"/capabilities"}, Grants: grants("/capabilities")})

	addrs, _ := pipelineWith(t, func(ic *config.Instance) {
		ic.HookRegistrations = map[string]config.HookRegistration{"scanner": reg}
		ic.HeloRules = []config.StageRule{{ID: "hook", Mode: "enforce", When: config.StageCondition{AcceptedRcptGT: -1}, HookRef: "scanner"}}
	}, nil)

	hello := func(p string) string {
		t.Helper()

		mu.Lock()
		patch = p
		mu.Unlock()

		c := dial(t, addrs["mx"])
		defer func() { _ = c.c.Close() }()

		return c.ehlo() + "\n" + c.cmd("MAIL FROM:<a@example.org> SIZE=2000")
	}

	all := hello("[]")
	if !strings.Contains(all, "PIPELINING") || !strings.Contains(all, "250 2.1.0") || shown["PIPELINING"] != nil || shown["SIZE"] == nil {
		t.Errorf("offer %v:\n%s", shown, all)
	}

	if got := hello(`[{"op":"remove","path":"/capabilities/PIPELINING"},{"op":"replace","path":"/capabilities/SIZE","value":"1000"}]`); strings.Contains(got, "PIPELINING") || !strings.Contains(got, "SIZE 1000") || !strings.Contains(got, "552 ") {
		t.Errorf("withheld:\n%s", got)
	}

	if got := hello(`[{"op":"remove","path":"/capabilities/SIZE"}]`); strings.Contains(got, "SIZE") || !strings.Contains(got, "\n555 ") {
		t.Errorf("without SIZE:\n%s", got)
	}

	if got := hello(`[{"op":"add","path":"/capabilities/X-MORE","value":null}]`); !strings.HasPrefix(got, "421 ") {
		t.Errorf("added:\n%s", got)
	}
}

// TestHookSession (M14.2, draft-03 §§5.3, 5.4, 5.7): a scanner sees the
// counters, the parameters, the reply each recipient got, what an alias
// resolves to, and the queue ID the client is told in the end.
func TestHookSession(t *testing.T) {
	var (
		mu   sync.Mutex
		last map[string]any
	)

	s := startHookScanner(t, func(body map[string]any) (int, string) {
		mu.Lock()
		defer mu.Unlock()

		last = body

		return 204, ""
	})

	reg := hookRegistration(t, s, config.HookSub{Stages: []string{"data"}, OnFailure: "tempfail", Properties: []string{"/session", "/envelope", "/queue", "/senderAuth"}})

	addrs, _ := pipelineWith(t, func(ic *config.Instance) {
		removalConfig(ic)

		ic.HookRegistrations = map[string]config.HookRegistration{"scanner": reg}
		ic.EndOfMessageRules = []config.StageRule{{ID: "hook", Mode: "enforce", When: config.StageCondition{AcceptedRcptGT: -1}, HookRef: "scanner"}}
	}, nil)

	c := dial(t, addrs["mx"])
	c.ehlo()
	expect(t, c.cmd("BOGUS"), "500 ")
	expect(t, c.cmd("MAIL FROM:<a@example.org>"), "250 ")
	expect(t, c.cmd("RSET"), "250 ")
	expect(t, c.cmd("MAIL FROM:<a@example.org> SIZE=100 ENVID=a+2Bb RET=HDRS"), "250 ")
	expect(t, c.cmd("RCPT TO:<team@example.test> NOTIFY=NEVER ORCPT=rfc822;x+2By@example.test"), "250 ")
	expect(t, c.cmd("RCPT TO:<nobody@example.test>"), "550 ")

	got := sendMessage(t, c, "Subject: t\r\n\r\nbody\r\n")
	expect(t, got, "250 2.0.0 Queued as ")

	mu.Lock()
	defer mu.Unlock()

	at := func(path string) string {
		ptr, _ := hooks.ParsePointer(path)
		v, _ := hooks.Get(last, ptr)
		b, _ := json.Marshal(v)

		return string(b)
	}

	for path, want := range map[string]string{
		"/session/counters/commands": "8", "/session/counters/errors": "2", "/session/counters/invalidCommands": "1", "/session/counters/rsets": "1",
		"/session/counters/transactions": "2", "/session/counters/messagesAccepted": "0", "/session/client/proxy": "null", "/session/tls": "null",
		"/envelope/from/parameters": `{"ENVID":"a+b","RET":"HDRS","SIZE":"100"}`, "/envelope/to/0/parameters": `{"NOTIFY":"NEVER","ORCPT":"rfc822;x+y@example.test"}`,
		"/envelope/to/0/response/code": "250", "/envelope/to/1/response/code": "550", "/envelope/to/1/response/enhancedCode": `"5.0.0"`,
		"/envelope/to/0/expansion": `["user@example.test","extra@example.test"]`, "/envelope/to/1/expansion": "null",
		"/queue/id": `"` + strings.TrimPrefix(got, "250 2.0.0 Queued as ") + `"`, "/senderAuth/iprev": "null",
	} {
		if at(path) != want {
			t.Errorf("%s: %s, want %s", path, at(path), want)
		}
	}
}

// TestScannerReply: a scanner's reply is sent where it suits the action and is
// plain text (§6.4), else SwitchPost's own.
func TestScannerReply(t *testing.T) {
	r := func(code, enhanced, text string) map[string]any {
		m := map[string]any{"code": json.Number(code), "message": text, "enhancedCode": nil}
		if enhanced != "" {
			m["enhancedCode"] = enhanced
		}

		return m
	}

	for _, tc := range []struct {
		stage, action string
		response      map[string]any
		want          string
	}{
		{"data", "reject", r("550", "5.7.1", "Virus found"), "550 5.7.1 Virus found"},
		{"data", "reject", r("452", "", "Busy"), "452 4.0.0 Busy"},
		{"data", "reject", r("250", "2.0.0", "OK"), ""},
		{"data", "reject", r("421", "4.3.0", "Bye"), ""},
		{"data", "reject", r("550", "4.7.1", "Mixed"), ""},
		{"data", "reject", r("550", "5.7", "Short"), ""},
		{"data", "reject", r("550", "5.7.1", "a\r\n250 ok"), ""},
		{"data", "reject", r("550", "5.7.1", strings.Repeat("x", 401)), ""},
		{"data", "reject", r("550", "5.7.1", ""), ""},
		{"connect", "reject", r("554", "", "Go away"), "554 5.0.0 Go away"},
		{"connect", "reject", r("550", "", "Go away"), ""},
		{"rcpt", "disconnect", r("421", "4.7.0", "Bye"), "421 4.7.0 Bye"},
		{"rcpt", "disconnect", r("550", "5.7.1", "Bye"), ""},
	} {
		rp, ok := scannerReply(tc.stage, tc.action, tc.response)

		got := ""
		if ok {
			got = fmt.Sprintf("%d %s %s", rp.Code, rp.Enhanced, rp.Lines[0])
		}

		if got != tc.want {
			t.Errorf("%s at %s with %v: %q, want %q", tc.action, tc.stage, tc.response, got, tc.want)
		}
	}
}

// TestReverseOf: the PTR name and iprev (RFC 8601 §3).
func TestReverseOf(t *testing.T) {
	addr := netip.MustParseAddr("192.0.2.1")

	for name, tc := range map[string]struct {
		dns  reverseDNS
		want reverse
	}{
		"pass":      {reverseDNS{names: []string{"a.test", "b.test"}, addrs: map[string]string{"a.test": "192.0.2.9", "b.test": "192.0.2.1"}}, reverse{"b.test", "pass"}},
		"fail":      {reverseDNS{names: []string{"a.test"}, addrs: map[string]string{"a.test": "192.0.2.9"}}, reverse{"a.test", "fail"}},
		"none":      {reverseDNS{}, reverse{"", "permerror"}},
		"unknown":   {reverseDNS{names: []string{"a.test"}}, reverse{"a.test", "temperror"}},
		"no answer": {reverseDNS{err: errors.New("timeout")}, reverse{"", "temperror"}},
	} {
		if got := (&rules{dns: tc.dns}).reverseOf(t.Context(), addr); got != tc.want {
			t.Errorf("%s: %+v", name, got)
		}
	}

	if got := (&rules{}).reverseOf(t.Context(), addr); got != (reverse{}) {
		t.Errorf("without a resolver: %+v", got)
	}
}

type reverseDNS struct {
	*fakeDNS

	names []string
	addrs map[string]string
	err   error
}

func (d reverseDNS) PTR(context.Context, netip.Addr) ([]string, error) { return d.names, d.err }

func (d reverseDNS) Addrs(_ context.Context, host string) (dnsres.Addrs, error) {
	if a, ok := d.addrs[host]; ok {
		return dnsres.Addrs{IPs: []netip.Addr{netip.MustParseAddr(a)}}, nil
	}

	return dnsres.Addrs{}, errors.New("no answer")
}

// TestHookCounters: chunks and the replies of LMTP count one message, and a
// refused content one rejection.
func TestHookCounters(t *testing.T) {
	type reply struct {
		verb  string
		code  int
		final bool
	}

	c := &hookCounters{}
	for _, r := range []reply{
		{"CONNECT", 220, false}, {"LHLO", 250, false}, {"MAIL", 250, false}, {"DATA", 354, false}, {"DATA", 250, true}, {"DATA", 451, false}, // two recipients
		{"MAIL", 250, false}, {"BDAT", 250, false}, {"BDAT", 250, false}, {"BDAT", 250, true}, {"MAIL", 250, false}, {"DATA", 354, false}, {"DATA", 550, true}, {"NOPE", 500, false},
	} {
		c.count(r.verb, r.code, 0, r.final)
	}

	if c.commands != 10 || c.transactions != 3 || c.accepted != 2 || c.rejected != 1 || c.errors != 3 || c.invalid != 1 {
		t.Errorf("%+v", c)
	}
}

// TestHookDataKept (M14, draft-03 §5.8): extension data from every stage and the
// identifier a scanner set are published with the message; data the queue
// cannot keep makes the result invalid.
func TestHookDataKept(t *testing.T) {
	big := false

	s := startHookScanner(t, func(body map[string]any) (int, string) {
		switch {
		case body["stage"] == "mail":
			return 200, `[{"op":"add","path":"/ext/org.mail","value":{"n":1}},{"op":"replace","path":"/traceId","value":"T-1"}]`
		case big:
			return 200, `[{"op":"add","path":"/ext/org.data","value":{"n":"` + strings.Repeat("x", 17000) + `"}}]`
		default:
			return 200, `[{"op":"add","path":"/ext/org.data","value":{"n":2}}]`
		}
	})

	reg := hookRegistration(t, s, config.HookSub{Stages: []string{"mail", "data"}, Properties: []string{"/ext"}, OnFailure: "tempfail", Grants: grants("/ext", "/traceId")})

	addrs, st := pipelineWith(t, func(ic *config.Instance) {
		ic.HookRegistrations = map[string]config.HookRegistration{"scanner": reg}
		ic.MailFromRules = []config.MailFromRule{{ID: "hook", Mode: "enforce", HookRef: "scanner"}}
		ic.EndOfMessageRules = []config.StageRule{{ID: "hook", Mode: "enforce", When: config.StageCondition{AcceptedRcptGT: -1}, HookRef: "scanner"}}
	}, nil)

	send := func() string {
		c := dial(t, addrs["mx"])
		defer func() { _ = c.c.Close() }()

		c.ehlo()
		expect(t, c.cmd("MAIL FROM:<a@example.org>"), "250 ")
		expect(t, c.cmd("RCPT TO:<user@example.test>"), "250 ")

		return sendMessage(t, c, "Subject: t\r\n\r\nbody\r\n")
	}

	got := send()
	expect(t, got, "250 2.0.0 Queued as ")

	j, _ := st.Job(queue.QueueID(strings.TrimPrefix(got, "250 2.0.0 Queued as ")))
	if j.Env.HookData != `{"traceId":"T-1","ext":{"org.data":{"n":2},"org.mail":{"n":1}}}` {
		t.Errorf("kept %s", j.Env.HookData)
	}

	big = true

	expect(t, send(), "451 4.3.0")
}

// scannerSpeaks is the serialization the scanners of these tests register with.
var scannerSpeaks = "json"

// TestHooksOverCBOR: every scanner test gives the same results when requests and
// patches travel as CBOR (draft-03 §2.2).
func TestHooksOverCBOR(t *testing.T) {
	scannerSpeaks = "cbor"

	defer func() { scannerSpeaks = "json" }()

	for name, test := range map[string]func(*testing.T){
		"HookEnvelopeChanges":       TestHookEnvelopeChanges,
		"HookHold":                  TestHookHold,
		"HookRcptAction":            TestHookRcptAction,
		"HookRelax":                 TestHookRelax,
		"HookStages":                TestHookStages,
		"HookMailStage":             TestHookMailStage,
		"HookMailExtPerTransaction": TestHookMailExtPerTransaction,
		"HookContent":               TestHookContent,
		"HookCapabilities":          TestHookCapabilities,
		"HookSession":               TestHookSession,
		"ScannerReply":              TestScannerReply,
		"HookDataKept":              TestHookDataKept,
		"HookRecipientDiscard":      TestHookRecipientDiscard,
		"HookAddressChange":         TestHookAddressChange,
	} {
		t.Run(name, test)
	}
}
