package dkim2

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// A synthetic message; no real mail.
var message = []byte("From: a@origin.example.test\r\nTo: b@dest.example.test\r\nSubject: synthetic\r\n\r\nbody\r\n")

func caps() map[Route]Capability {
	m := map[Route]Capability{}
	for r := range numRoutes {
		m[r] = bytes.Repeat([]byte{byte('a' + r)}, capabilityLen)
	}

	return m
}

// fake is a synthetic daemon: it records each request and answers with
// the handler's status, headers and body.
type fake struct {
	mu   sync.Mutex
	reqs []*http.Request
	body []map[string]any
	srv  *httptest.Server
}

func startFake(t *testing.T, answer func(path string) (int, map[string]string, string)) (*fake, *Client) {
	t.Helper()

	f := &fake{}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)

		var m map[string]any

		_ = json.Unmarshal(b, &m)

		f.mu.Lock()
		f.reqs = append(f.reqs, r)
		f.body = append(f.body, m)
		f.mu.Unlock()

		code, hdr, body := answer(r.URL.Path)
		for k, v := range hdr {
			w.Header().Set(k, v)
		}

		if body != "" && w.Header().Get("Content-Type") == "" {
			w.Header().Set("Content-Type", "application/json")
		}

		w.WriteHeader(code)
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(f.srv.Close)

	c, err := New(Config{Endpoint: f.srv.URL, Capabilities: caps()})
	if err != nil {
		t.Fatal(err)
	}

	return f, c
}

func op(operation, result, disposition, actions string) string {
	return `{"api_version":"v1","draft":"` + Draft + `","operation":"` + operation + `","result":"` + result + `","disposition":"` + disposition + `","actions":` + actions + `}`
}

const signedPlan = `[{"type":"add_header","name":"Message-Instance","value":"v=1; i=1"},{"type":"add_header","name":"DKIM2-Signature","value":"i=1; d=origin.example.test; b=x"}]`

func TestNewEndpoint(t *testing.T) {
	for _, e := range []string{
		"https://127.0.0.1:9080", "http://localhost:9080", "http://192.0.2.1:9080", "http://127.0.0.1",
		"http://127.0.0.1:0", "http://[::ffff:127.0.0.1]:9080", "http://127.0.0.1:9080/v1", "http://u@127.0.0.1:9080",
		"http://127.0.0.1:9080?x=1", "http://[fe80::1%25lo0]:9080",
	} {
		if _, err := New(Config{Endpoint: e}); err == nil {
			t.Errorf("%s accepted", e)
		}
	}

	for _, e := range []string{"http://127.0.0.1:9080", "http://[::1]:9080", "http://127.0.0.1:9080/"} {
		if _, err := New(Config{Endpoint: e}); err != nil {
			t.Errorf("%s: %v", e, err)
		}
	}

	if _, err := New(Config{Endpoint: "http://127.0.0.1:9080", Capabilities: map[Route]Capability{RouteSign: make([]byte, 31)}}); err == nil {
		t.Error("short capability accepted")
	}

	same := bytes.Repeat([]byte{1}, capabilityLen)
	if _, err := New(Config{Endpoint: "http://127.0.0.1:9080", Capabilities: map[Route]Capability{RouteSign: same, RouteRevise: same}}); err == nil {
		t.Error("shared capability accepted")
	}
}

// TestSign: the request carries the route's capability, the exact bytes
// and envelope; an accepted pass returns the plan in order.
func TestSign(t *testing.T) {
	f, c := startFake(t, func(string) (int, map[string]string, string) {
		return 200, nil, op("sign", "pass", "accept", signedPlan)
	})

	res, err := c.Sign(context.Background(), message, Envelope{MailFrom: "a@origin.example.test", RcptTo: []string{"b@dest.example.test"}}, "tenant-a", "origin.example.test")
	if err != nil || !res.Accepted() || len(res.Actions) != 2 || res.Actions[0].Name != "Message-Instance" || res.Actions[1].Name != "DKIM2-Signature" {
		t.Fatalf("%+v %v", res, err)
	}

	checkSignRequest(t, f.reqs[0], f.body[0])
}

func checkSignRequest(t *testing.T, r *http.Request, b map[string]any) {
	t.Helper()

	if r.URL.Path != "/v1/sign" || r.Header.Get("X-DKIM2-Capability") != base64.RawURLEncoding.EncodeToString(caps()[RouteSign]) ||
		r.Header.Get("Content-Type") != "application/json" || !r.Close || r.Header.Get("Accept-Encoding") != "" {
		t.Fatalf("request %s %v close=%v", r.URL.Path, r.Header, r.Close)
	}

	raw, _ := base64.StdEncoding.DecodeString(b["message"].(map[string]any)["raw_rfc5322_base64"].(string))
	ctx := b["context"].(map[string]any)

	if !bytes.Equal(raw, message) || b["draft"] != Draft || b["api_version"] != "v1" || ctx["tenant"] != "tenant-a" || ctx["domain"] != "origin.example.test" ||
		b["smtp"].(map[string]any)["mail_from"] != "<a@origin.example.test>" || b["smtp"].(map[string]any)["rcpt_to"].([]any)[0] != "<b@dest.example.test>" ||
		b["incoming_smtp"] != nil || b["message"].(map[string]any)["fidelity"] != "raw_rfc5322" {
		t.Fatalf("body %v", b)
	}
}

func TestRevise(t *testing.T) {
	f, c := startFake(t, func(string) (int, map[string]string, string) {
		return 200, nil, op("revise", "pass", "accept", signedPlan)
	})

	in := Envelope{MailFrom: "a@origin.example.test", RcptTo: []string{"alias@fwd.example.test"}}
	out := Envelope{MailFrom: "a@origin.example.test", RcptTo: []string{"b@dest.example.test"}}

	if res, err := c.Revise(context.Background(), message, in, out, "tenant-a", "fwd.example.test"); err != nil || !res.Accepted() {
		t.Fatalf("%+v %v", res, err)
	}

	b := f.body[0]
	if f.reqs[0].URL.Path != "/v1/revise" || b["incoming_smtp"].(map[string]any)["rcpt_to"].([]any)[0] != "<alias@fwd.example.test>" ||
		b["smtp"].(map[string]any)["rcpt_to"].([]any)[0] != "<b@dest.example.test>" || b["message"].(map[string]any)["fidelity"] != "raw_rfc5322" {
		t.Fatalf("body %v", b)
	}
}

// TestSignReport: the SwitchPost route has its own header, the null
// reverse-path and one outer recipient, and no signing domain.
func TestSignReport(t *testing.T) {
	f, c := startFake(t, func(string) (int, map[string]string, string) {
		return 200, nil, op("delivery_status", "pass", "accept", signedPlan)
	})

	if res, err := c.SignReport(context.Background(), message, "a@origin.example.test", "tenant-a"); err != nil || !res.Accepted() {
		t.Fatalf("%+v %v", res, err)
	}

	r, b := f.reqs[0], f.body[0]
	outer := b["outer_smtp"].(map[string]any)

	if r.URL.Path != "/v1/dsn/switchpost/sign" || r.Header.Get("X-DKIM2-Capability") != "" ||
		r.Header.Get("X-DKIM2-SwitchPost-DSN-Sign-Capability") != base64.RawURLEncoding.EncodeToString(caps()[RouteReport]) ||
		outer["mail_from"] != "<>" || len(outer["rcpt_to"].([]any)) != 1 || outer["rcpt_to"].([]any)[0] != "<a@origin.example.test>" || b["smtp"] != nil || b["context"].(map[string]any)["domain"] != nil ||
		b["message"].(map[string]any)["fidelity"] != nil {
		t.Fatalf("request %s %v body %v", r.URL.Path, r.Header, b)
	}
}

// TestOperationAnswers: an answer is used only when it is coherent and
// its plan closed; reject and tempfail stand on HTTP 200.
func TestOperationAnswers(t *testing.T) {
	info := `[{"type":"add_header","name":"Message-Instance","value":"v=1"},{"type":"add_header","name":"DKIM2-Signature","value":"b=x"},{"type":"add_header","name":"X-DKIM2-Info","value":"n"}]`

	for _, tc := range []struct {
		name   string
		code   int
		hdr    map[string]string
		body   string
		err    error
		signed bool
		accept bool
	}{
		{"reject", 200, nil, op("sign", "fail", "reject", "[]"), nil, true, false},
		{"tempfail", 200, nil, op("sign", "temperror", "tempfail", "[]"), nil, true, false},
		{"pass continue", 200, nil, op("sign", "pass", "continue", "[]"), nil, true, false},
		{"info last", 200, nil, op("sign", "pass", "accept", info), nil, true, true},
		{"not applicable", 204, nil, "", nil, false, false},
		{"too large", 413, nil, `{}`, ErrTooLarge, false, false},
		{"unicode alias", 200, nil, strings.Replace(op("sign", "fail", "reject", "[]"), `"actions"`, `"di\u017Fposition":"accept","actions"`, 1), ErrContract, false, false},
		{"case-variant duplicate", 200, nil, strings.Replace(op("sign", "fail", "reject", "[]"), `"actions"`, `"Result":"pass","DISPOSITION":"accept","actions"`, 1), ErrContract, false, false},
		{"incoherent", 200, nil, op("sign", "pass", "reject", "[]"), ErrContract, false, false},
		{"fail accept", 200, nil, op("sign", "fail", "accept", signedPlan), ErrContract, false, false},
		{"actions on reject", 200, nil, op("sign", "fail", "reject", signedPlan), ErrContract, false, false},
		{"other operation", 200, nil, op("revise", "pass", "accept", signedPlan), ErrContract, false, false},
		{"other draft", 200, nil, strings.Replace(op("sign", "pass", "accept", signedPlan), Draft, "draft-ietf-dkim-dkim2-spec-09", 1), ErrContract, false, false},
		{"unknown member", 200, nil, strings.Replace(op("sign", "pass", "accept", signedPlan), `"actions"`, `"extra":1,"actions"`, 1), ErrContract, false, false},
		{"null actions", 200, nil, op("sign", "pass", "accept", "null"), ErrContract, false, false},
		{"order", 200, nil, op("sign", "pass", "accept", `[{"type":"add_header","name":"DKIM2-Signature","value":"b=x"},{"type":"add_header","name":"Message-Instance","value":"v=1"}]`), ErrContract, false, false},
		{"signature alone", 200, nil, op("sign", "pass", "accept", `[{"type":"add_header","name":"DKIM2-Signature","value":"b=x"}]`), ErrContract, false, false},
		{"field injection", 200, nil, op("sign", "pass", "accept", `[{"type":"add_header","name":"Message-Instance","value":"v=1\r\nBcc: x@example.test"},{"type":"add_header","name":"DKIM2-Signature","value":"b=x"}]`), ErrContract, false, false},
		{"other field", 200, nil, op("sign", "pass", "accept", `[{"type":"add_header","name":"Message-Instance","value":"v=1"},{"type":"add_header","name":"Authentication-Results","value":"x"}]`), ErrContract, false, false},
		{"not json", 200, map[string]string{"Content-Type": "text/plain"}, op("sign", "pass", "accept", signedPlan), ErrContract, false, false},
		{"json-seq", 200, map[string]string{"Content-Type": "application/json-seq"}, op("sign", "pass", "accept", signedPlan), ErrContract, false, false},
		{"json any case", 200, map[string]string{"Content-Type": "Application/JSON; charset=utf-8"}, op("sign", "pass", "accept", signedPlan), nil, true, true},
		{"duplicate disposition", 200, nil, strings.Replace(op("sign", "fail", "reject", "[]"), `"disposition":"reject"`, `"disposition":"reject","disposition":"accept"`, 1), ErrContract, false, false},
		{"duplicate in action", 200, nil, op("sign", "pass", "accept", strings.Replace(signedPlan, `"value":"v=1; i=1"`, `"value":"v=1; i=1","value":"x"`, 1)), ErrContract, false, false},
		{"trailing delimiter", 200, nil, op("sign", "pass", "accept", signedPlan) + "}", ErrContract, false, false},
		{"second value", 200, nil, op("sign", "pass", "accept", signedPlan) + "{}", ErrContract, false, false},
		{"refused", 403, nil, `{}`, ErrRefused, false, false},
		{"not admitted", 400, nil, `{}`, ErrNotAdmitted, false, false},
		{"busy", 503, nil, `{}`, ErrTemporary, false, false},
		{"internal", 500, nil, `{}`, ErrContract, false, false},
		{"redirect", 302, map[string]string{"Location": "http://192.0.2.1/"}, "", ErrContract, false, false},
		{"oversized", 200, nil, op("sign", "pass", "accept", signedPlan) + strings.Repeat(" ", maxReply), ErrContract, false, false},
		{"fail continue", 200, nil, op("sign", "fail", "continue", "[]"), ErrContract, false, false},
		{"other action type", 200, nil, op("sign", "pass", "accept", strings.Replace(signedPlan, "add_header", "remove_header", 1)), ErrContract, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, c := startFake(t, func(string) (int, map[string]string, string) { return tc.code, tc.hdr, tc.body })

			res, err := c.Sign(context.Background(), message, Envelope{MailFrom: "a@origin.example.test", RcptTo: []string{"b@dest.example.test"}}, "tenant-a", "origin.example.test")
			if !errors.Is(err, tc.err) || (err == nil && (res.Signed != tc.signed || res.Accepted() != tc.accept)) {
				t.Fatalf("%+v %v", res, err)
			}

			if err != nil && (strings.Contains(err.Error(), "synthetic") || strings.Contains(err.Error(), base64.RawURLEncoding.EncodeToString(caps()[RouteSign]))) {
				t.Fatalf("error carries request data: %v", err)
			}
		})
	}
}

func processBody(disposition, actions string) string {
	return `{"api_version":"v1","draft":"` + Draft + `","verification":{},"authentication":{},"policy":{},"replay":{"class":"first_seen"},"disposition":"` + disposition + `","actions":` + actions + `}`
}

func TestProcess(t *testing.T) {
	ar := `[{"type":"add_header","name":"Authentication-Results","value":"mx.example.test; dkim2=pass"}]`

	for _, tc := range []struct {
		name, body string
		err        error
		want       string
	}{
		{"accept", processBody("accept", ar), nil, "accept"},
		{"continue", processBody("continue", "[]"), nil, "continue"},
		{"reject", processBody("reject", "[]"), nil, "reject"},
		{"tempfail", processBody("tempfail", "[]"), nil, "tempfail"},
		{"actions on reject", processBody("reject", ar), ErrContract, ""},
		{"signature in process", processBody("accept", signedPlan), ErrContract, ""},
		{"unknown disposition", processBody("discard", "[]"), ErrContract, ""},
		{"missing verification", strings.Replace(processBody("accept", "[]"), `"verification":{},`, "", 1), ErrContract, ""},
		{"null verification", strings.Replace(processBody("accept", "[]"), `"verification":{}`, `"verification":null`, 1), ErrContract, ""},
		{"string policy", strings.Replace(processBody("accept", "[]"), `"policy":{}`, `"policy":"pass"`, 1), ErrContract, ""},
		{"replay without class", strings.Replace(processBody("accept", "[]"), `"replay":{"class":"first_seen"}`, `"replay":{}`, 1), ErrContract, ""},
		{"unknown replay class", strings.Replace(processBody("accept", "[]"), `"first_seen"`, `"seen"`, 1), ErrContract, ""},
		{"array replay", strings.Replace(processBody("accept", "[]"), `"replay":{"class":"first_seen"}`, `"replay":[]`, 1), ErrContract, ""},
		{"null projection", strings.Replace(processBody("accept", "[]"), `"replay":{"class":"first_seen"}`, `"replay":{"class":"first_seen"},"verifier_projection":null`, 1), ErrContract, ""},
		{"duplicate disposition", strings.Replace(processBody("reject", "[]"), `"disposition":"reject"`, `"disposition":"reject","disposition":"accept"`, 1), ErrContract, ""},
		{"other authority", processBody("accept", strings.Replace(ar, "mx.example.test", "evil.example.test", 1)), ErrContract, ""},
		{"authority prefix", processBody("accept", strings.Replace(ar, "mx.example.test", "mx.example.test.evil", 1)), ErrContract, ""},
		{"empty authority", processBody("accept", `[{"type":"add_header","name":"Authentication-Results","value":"; dkim2=pass"}]`), ErrContract, ""},
		{"unicode alias", strings.Replace(processBody("reject", "[]"), `"actions"`, `"di\u017Fposition":"continue","actions"`, 1), ErrContract, ""},
		{"case-variant disposition", strings.Replace(processBody("accept", "[]"), `"disposition":"accept"`, `"Disposition":"reject","disposition":"accept"`, 1), ErrContract, ""},
		{"authority with version", processBody("accept", strings.Replace(ar, "mx.example.test;", "mx.example.test 1;", 1)), nil, "accept"},
		{"authority any case", processBody("accept", strings.Replace(ar, "mx.example.test", "MX.Example.Test", 1)), nil, "accept"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, c := startFake(t, func(string) (int, map[string]string, string) { return 200, nil, tc.body })

			v, err := c.Process(context.Background(), message, Envelope{MailFrom: "a@origin.example.test", RcptTo: []string{"b@dest.example.test"}}, "tenant-a", "mx.example.test")
			if !errors.Is(err, tc.err) || v.Disposition != tc.want {
				t.Fatalf("%+v %v", v, err)
			}

			if b := f.body[0]; f.reqs[0].URL.Path != "/v1/process" || b["reporting"].(map[string]any)["authserv_id"] != "mx.example.test" || b["context"].(map[string]any)["tenant"] != "tenant-a" {
				t.Fatalf("body %v", b)
			}
		})
	}

	// A field nobody asked for is refused, also with an empty authority.
	for _, v := range []string{ar, `[{"type":"add_header","name":"Authentication-Results","value":"; none"}]`} {
		_, c0 := startFake(t, func(string) (int, map[string]string, string) { return 200, nil, processBody("accept", v) })
		if _, err := c0.Process(context.Background(), message, Envelope{RcptTo: []string{"b@dest.example.test"}}, "", ""); !errors.Is(err, ErrContract) {
			t.Fatalf("unsolicited field %s: %v", v, err)
		}
	}

	// A 204 is no answer on the process route.
	_, c := startFake(t, func(string) (int, map[string]string, string) { return 204, nil, "" })
	if _, err := c.Process(context.Background(), message, Envelope{RcptTo: []string{"b@dest.example.test"}}, "", ""); !errors.Is(err, ErrContract) {
		t.Fatalf("204: %v", err)
	}
}

// TestStalledBody: a daemon that sends its headers and then stalls is a
// timeout, temporary like a missing answer.
func TestStalledBody(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(200)
		w.(http.Flusher).Flush()
		<-release
	}))

	t.Cleanup(srv.Close)
	t.Cleanup(func() { close(release) })

	c, err := New(Config{Endpoint: srv.URL, Capabilities: caps(), Timeout: 200 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}

	if _, err := c.Sign(context.Background(), message, Envelope{RcptTo: []string{"b@dest.example.test"}}, "t", "d.example.test"); !errors.Is(err, ErrTemporary) {
		t.Fatalf("stalled body: %v", err)
	}
}

// TestUnsigned: a 204 per route. The report route
// needs one closed reason; revise never answers 204.
func TestUnsigned(t *testing.T) {
	for _, tc := range []struct {
		reason string
		err    error
	}{
		{"unsigned_original", nil}, {"delivery_status_identity_unavailable", nil}, {"delivery_status_from_not_authentic", nil},
		{"", ErrContract}, {"embedded_unsigned", ErrContract}, {"unsigned_original,embedded_unsigned", ErrContract},
	} {
		_, c := startFake(t, func(string) (int, map[string]string, string) {
			return 204, map[string]string{"X-DKIM2-Unsigned-Reason": tc.reason}, ""
		})

		res, err := c.SignReport(context.Background(), message, "a@origin.example.test", "tenant-a")
		if !errors.Is(err, tc.err) || (err == nil && (res.Signed || res.Unsigned != tc.reason)) {
			t.Errorf("report %q: %+v %v", tc.reason, res, err)
		}
	}

	_, c := startFake(t, func(string) (int, map[string]string, string) { return 204, nil, "" })

	in := Envelope{MailFrom: "a@origin.example.test", RcptTo: []string{"alias@fwd.example.test"}}
	if _, err := c.Revise(context.Background(), message, in, in, "tenant-a", "fwd.example.test"); !errors.Is(err, ErrContract) {
		t.Errorf("revise 204: %v", err)
	}
}

// TestUnsignedHeaders: a second reason header is refused on the report
// route, and any reason on sign.
func TestUnsignedHeaders(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/dsn/switchpost/sign":
			w.Header().Add("X-DKIM2-Unsigned-Reason", "unsigned_original")
			w.Header().Add("X-DKIM2-Unsigned-Reason", "embedded_unsigned")
		default:
			w.Header().Add("X-DKIM2-Unsigned-Reason", "")
			w.Header().Add("X-DKIM2-Unsigned-Reason", "unsigned_original")
		}

		w.WriteHeader(204)
	}))
	t.Cleanup(srv.Close)

	c, err := New(Config{Endpoint: srv.URL, Capabilities: caps()})
	if err != nil {
		t.Fatal(err)
	}

	if _, err := c.SignReport(context.Background(), message, "a@origin.example.test", "tenant-a"); !errors.Is(err, ErrContract) {
		t.Errorf("two report reasons: %v", err)
	}

	if _, err := c.Sign(context.Background(), message, Envelope{RcptTo: []string{"b@dest.example.test"}}, "t", "d.example.test"); !errors.Is(err, ErrContract) {
		t.Errorf("reason on sign: %v", err)
	}
}

// TestRefusalBody: a 413 stays too large whatever its body does.
func TestRefusalBody(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(413)
		_, _ = io.WriteString(w, "{")
		w.(http.Flusher).Flush()
		<-release
	}))

	t.Cleanup(srv.Close)
	t.Cleanup(func() { close(release) })

	c, err := New(Config{Endpoint: srv.URL, Capabilities: caps(), Timeout: 200 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}

	if _, err := c.Sign(context.Background(), message, Envelope{RcptTo: []string{"b@dest.example.test"}}, "t", "d.example.test"); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("413 with a stalled body: %v", err)
	}
}

// TestRedacted: a configuration never prints a capability (BL6).
func TestRedacted(t *testing.T) {
	cfg := Config{Endpoint: "http://127.0.0.1:9080", Capabilities: caps()}

	j, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}

	var logged bytes.Buffer

	// No timestamps: their digits could match the patterns below.
	noTime := &slog.HandlerOptions{ReplaceAttr: func(_ []string, a slog.Attr) slog.Attr {
		if a.Key == slog.TimeKey {
			return slog.Attr{}
		}

		return a
	}}

	slog.New(slog.NewJSONHandler(&logged, noTime)).Info("config", "cfg", cfg)
	slog.New(slog.NewTextHandler(&logged, noTime)).Info("config", "cfg", cfg, "cap", cfg.Capabilities[RouteSign])

	s := fmt.Sprintf("%v %+v %#v %s %q", cfg, cfg, cfg, cfg.Capabilities[RouteSign], cfg.Capabilities[RouteSign]) + string(j) + logged.String()
	raw := base64.StdEncoding.EncodeToString(caps()[RouteSign])

	if strings.Contains(s, "aaaa") || strings.Contains(s, "97") || strings.Contains(s, "0x61") || strings.Contains(s, raw[:8]) || !strings.Contains(s, "[redacted]") {
		t.Fatalf("capability printed: %s", s)
	}
}

// TestBrokenBody: broken chunk framing is an invalid answer, not a
// temporary one.
func TestBrokenBody(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		conn, buf, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()

		_, _ = buf.WriteString("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n{}\r\n")
		_ = buf.Flush()
	}))
	t.Cleanup(srv.Close)

	c, err := New(Config{Endpoint: srv.URL, Capabilities: caps()})
	if err != nil {
		t.Fatal(err)
	}

	if _, err := c.Sign(context.Background(), message, Envelope{RcptTo: []string{"b@dest.example.test"}}, "t", "d.example.test"); !errors.Is(err, ErrContract) {
		t.Fatalf("broken body: %v", err)
	}
}

// TestLimits: a route without capability and an envelope beyond the
// daemon's limits are refused before any request.
func TestLimits(t *testing.T) {
	f, _ := startFake(t, func(string) (int, map[string]string, string) { return 500, nil, "" })

	c, err := New(Config{Endpoint: f.srv.URL, Capabilities: map[Route]Capability{RouteProcess: caps()[RouteProcess]}})
	if err != nil {
		t.Fatal(err)
	}

	if _, err := c.Sign(context.Background(), message, Envelope{RcptTo: []string{"b@dest.example.test"}}, "t", "d.example.test"); !errors.Is(err, ErrNoRoute) {
		t.Fatalf("no capability: %v", err)
	}

	for _, e := range []Envelope{{}, {RcptTo: []string{""}}, {RcptTo: make([]string, maxRecipients+1)}, {MailFrom: strings.Repeat("a", maxPath+1), RcptTo: []string{"b@x.test"}}} {
		if _, err := c.Process(context.Background(), message, e, "", ""); err == nil || errors.Is(err, ErrContract) {
			t.Fatalf("envelope %d rcpts: %v", len(e.RcptTo), err)
		}
	}

	if len(f.reqs) != 0 {
		t.Fatalf("%d requests sent", len(f.reqs))
	}
}

// TestFields: fold points restored as CRLF TAB, order kept, a physical
// line over 998 octets refused.
func TestFields(t *testing.T) {
	got, err := Fields([]Action{{"Message-Instance", "v=1; i=1"}, {"DKIM2-Signature", "i=1; d=origin.example.test;\trt=b@dest.example.test;\tb=xyz"}})
	if err != nil || string(got) != "Message-Instance: v=1; i=1\r\nDKIM2-Signature: i=1; d=origin.example.test;\r\n\trt=b@dest.example.test;\r\n\tb=xyz\r\n" {
		t.Fatalf("%q %v", got, err)
	}

	if _, err := Fields([]Action{{"DKIM2-Signature", "\t" + strings.Repeat("a", 980)}}); err != nil {
		t.Fatalf("leading TAB is no fold: %v", err)
	}

	if _, err := Fields([]Action{{"DKIM2-Signature", strings.Repeat("a", 998-len("DKIM2-Signature: ")) + "\tb"}}); err != nil {
		t.Fatalf("998 octets: %v", err)
	}

	if _, err := Fields([]Action{{"DKIM2-Signature", strings.Repeat("a", 999-len("DKIM2-Signature: ")) + "\tb"}}); !errors.Is(err, ErrContract) {
		t.Fatalf("999 octets: %v", err)
	}

	if _, err := Fields([]Action{{"DKIM2-Signature", ""}}); !errors.Is(err, ErrContract) {
		t.Fatalf("empty value: %v", err)
	}

	if _, err := Fields([]Action{{"DKIM2-Signature", "a\t" + strings.Repeat("b", 998)}}); !errors.Is(err, ErrContract) {
		t.Fatalf("long continuation: %v", err)
	}
}

// TestRevisePlan: a revision of unchanged bytes answers without a
// Message-Instance (dkim2d v0.5.0, WP-7c5a); sign and the report route
// keep it required, and no route accepts it after the signature.
func TestRevisePlan(t *testing.T) {
	sig := wireAction{Type: "add_header", Name: "DKIM2-Signature", Value: "i=2; d=fwd.example.test; b=x"}
	mi := wireAction{Type: "add_header", Name: "Message-Instance", Value: "v=1; i=2"}
	info := wireAction{Type: "add_header", Name: "X-DKIM2-Info", Value: "x"}

	for _, c := range []struct {
		in   []wireAction
		kind planKind
		ok   bool
	}{
		{[]wireAction{sig}, planRevise, true},
		{[]wireAction{sig, info}, planRevise, true},
		{[]wireAction{mi, sig}, planRevise, true},
		{[]wireAction{sig, mi}, planRevise, false},
		{[]wireAction{info, sig}, planRevise, false},
		{[]wireAction{sig}, planSign, false},
		{[]wireAction{mi, sig}, planSign, true},
	} {
		if _, err := checkPlan(c.in, true, c.kind); (err == nil) != c.ok {
			t.Fatalf("%v kind %d: %v", c.in, c.kind, err)
		}
	}
}

// TestPrivateEndpoint (M12.5): the private-network mode takes https on a
// private address only, with a name to verify.
func TestPrivateEndpoint(t *testing.T) {
	named := &tls.Config{ServerName: "dkim2d-inbound"}

	for _, e := range []string{"https://10.73.0.2:8443", "https://[fd00::2]:8443/"} {
		c, err := New(Config{Endpoint: e, TLS: named})
		if err != nil || c.base != "https://dkim2d-inbound:8443" {
			t.Errorf("%s: %+v %v", e, c, err)
		}
	}

	for _, e := range []string{"http://10.73.0.2:8443", "https://127.0.0.1:8443", "https://192.0.2.1:8443", "https://dkim2d:8443", "https://10.73.0.2", "https://10.73.0.2:8443/v1"} {
		if _, err := New(Config{Endpoint: e, TLS: named}); err == nil {
			t.Errorf("%s accepted", e)
		}
	}

	for _, c := range []*tls.Config{{}, {ServerName: "x", InsecureSkipVerify: true}} {
		if _, err := New(Config{Endpoint: "https://10.73.0.2:8443", TLS: c}); err == nil {
			t.Error("a server nobody verifies accepted")
		}
	}
}

// TestNullSender (M12.5): the null reverse-path goes with its declaration,
// any other without.
func TestNullSender(t *testing.T) {
	f, c := startFake(t, func(string) (int, map[string]string, string) {
		return http.StatusOK, nil, op("sign", "pass", "accept", signedPlan)
	})

	for _, from := range []string{"", "a@origin.example.test"} {
		if _, err := c.Sign(t.Context(), []byte("From: a@origin.example.test\r\n\r\n"), Envelope{MailFrom: from, RcptTo: []string{"x@y.test"}}, "main", "origin.example.test"); err != nil {
			t.Fatal(err)
		}
	}

	if f.body[0]["null_sender"] != "header_from" || f.body[1]["null_sender"] != nil {
		t.Errorf("null_sender %v and %v", f.body[0]["null_sender"], f.body[1]["null_sender"])
	}
}
