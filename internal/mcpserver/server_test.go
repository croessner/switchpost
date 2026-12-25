//go:build unix

package mcpserver

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/croessner/switchpost/docs/api"
	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/manage"
	"github.com/croessner/switchpost/internal/metrics"
	"github.com/croessner/switchpost/internal/yamlsrc"
)

const (
	testResource = "https://mail.example.test/switchpost/mcp"
	testIssuer   = "https://login.example.test"
	testPath     = "/switchpost/mcp"
	goodToken    = "good-token-value"
)

// syncBuffer is a log destination that tests read while handlers write.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.b.String()
}

// fakeIssuer answers with fixed claims per token.
type fakeIssuer struct {
	mu     sync.Mutex
	claims map[string]map[string]any
	err    error
	calls  int
	// hold, if set, keeps every answer back until it is closed; most is the
	// highest number of questions at a time.
	hold       chan struct{}
	open, most int
}

func (f *fakeIssuer) introspect(_ context.Context, token string) (map[string]any, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	if f.hold != nil {
		f.open++
		f.most = max(f.most, f.open)
		f.mu.Unlock()
		<-f.hold
		f.mu.Lock()
		f.open--
	}

	f.calls++

	if f.err != nil {
		return nil, f.err
	}

	c, ok := f.claims[token]
	if !ok {
		return nil, errInactive
	}

	return c, nil
}

func goodClaims() map[string]any {
	return map[string]any{
		"active": true, "iss": testIssuer, "sub": "anna", "azp": "cli", "aud": []any{"cli", testResource},
		"exp": json.Number(fmt.Sprint(time.Now().Add(time.Hour).Unix())), "scope": "openid switchpost:inspect", "groups": []any{"ops"},
	}
}

// role serves a management socket whose operations report what they were asked.
func role(t *testing.T, dir, instance, name string, setup func(*manage.Server)) {
	t.Helper()

	uid := uint32(os.Getuid())
	s := &manage.Server{
		Instance: instance, Role: name, Log: slog.New(slog.DiscardHandler),
		Generation: func() uint64 { return 7 }, Revision: func() string { return "rev-" + name },
		Grants: map[uint32][]string{uid: {manage.PermInspect}},
	}

	if setup != nil {
		setup(s)
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})

	go func() {
		defer close(done)

		if err := s.ServeLocal(ctx, dir); err != nil && ctx.Err() == nil {
			t.Errorf("management socket: %v", err)
		}
	}()

	t.Cleanup(func() { cancel(); <-done })

	path := dir + "/" + manage.Socket(name)
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		if _, err := os.Stat(path); err == nil {
			return
		}

		if time.Now().After(deadline) {
			t.Fatalf("%s did not open its socket", name)
		}
	}
}

// echo answers an operation with the path and query it got.
func echo(s *manage.Server, patterns ...string) {
	for _, p := range patterns {
		s.Add("GET "+p, p, manage.PermInspect, func(w http.ResponseWriter, r *http.Request, _ manage.Peer) {
			manage.Answer(w, http.StatusOK, map[string]string{"path": r.URL.Path, "query": r.URL.RawQuery})
		})
	}
}

func shortDir(t *testing.T) string {
	t.Helper()

	dir, err := os.MkdirTemp("", "mcp")
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	return dir
}

type harness struct {
	server  *Server
	service *config.MCPService
	issuer  *fakeIssuer
	log     *syncBuffer
	reg     *metrics.Registry
}

// newHarness serves two instances: mx, whose queue and receive run, and out,
// where nothing runs.
func newHarness(t *testing.T, change func(*config.MCPService)) *harness {
	t.Helper()

	dir := shortDir(t)
	role(t, dir, "mx", "queue", func(s *manage.Server) {
		echo(s, "/v1/jobs", "/v1/jobs/{qid}", "/v1/jobs/{qid}/events", "/v1/jobs/{qid}/explain", "/v1/copy-failures")
	})
	role(t, dir, "mx", "receive", func(s *manage.Server) { echo(s, "/v1/decisions", "/v1/maps/{name}") })

	svc := config.MCPService{
		Listen: "127.0.0.1:0", TrustedProxies: []string{"192.0.2.0/24"},
		OAuth:      config.MCPOAuth{Resource: testResource, Issuer: testIssuer, Clients: []string{"cli"}, PrincipalClaim: "sub", GroupsClaim: "groups"},
		Principals: []config.MCPPrincipal{{Group: "ops"}, {Identity: "bert", Instances: []string{"out"}}},
		Limits: config.MCPLimits{
			Timeout: config.Duration(5 * time.Second), Concurrent: 8, PerPrincipal: 2, MaxRequestBytes: 65536, MaxResponseBytes: 1 << 20, FailedAuth: 3,
		},
		Instances: map[string]config.MCPInstance{
			"mx":  {RuntimeDirectory: dir, ReceiveUID: -1, CleanupUID: -1, QueueUID: -1, DeliverUID: -1},
			"out": {RuntimeDirectory: dir + "/none", ReceiveUID: -1, CleanupUID: -1, QueueUID: -1, DeliverUID: -1},
		},
	}
	if change != nil {
		change(&svc)
	}

	h := &harness{service: &svc, issuer: &fakeIssuer{claims: map[string]map[string]any{goodToken: goodClaims()}}, log: &syncBuffer{}, reg: metrics.New(0)}
	log := slog.New(slog.NewJSONHandler(h.log, nil))

	s, err := newServer(options{service: svc, tokens: h.issuer, log: log, audit: log, metrics: h.reg})
	if err != nil {
		t.Fatal(err)
	}

	h.server = s

	return h
}

// request is a proxied POST with a valid token; edit changes it.
func (h *harness) request(t *testing.T, body string, edit func(*http.Request)) *httptest.ResponseRecorder {
	t.Helper()

	r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "http://mail.example.test"+testPath, strings.NewReader(body))
	r.RemoteAddr = "192.0.2.10:4711"
	r.Header.Set("X-Forwarded-For", "198.51.100.7")
	r.Header.Set("X-Forwarded-Proto", "https")
	r.Header.Set("Authorization", "Bearer "+goodToken)
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Accept", "application/json, text/event-stream")
	r.Header.Set("MCP-Protocol-Version", "2025-11-25")

	if edit != nil {
		edit(r)
	}

	w := httptest.NewRecorder()
	h.server.handler.ServeHTTP(w, r)

	return w
}

func toolCall(name string, args any) string {
	b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": map[string]any{"name": name, "arguments": args}})

	return string(b)
}

// call runs a tool and returns its structured result.
func (h *harness) call(t *testing.T, name string, args any) (map[string]any, bool) {
	t.Helper()

	w := h.request(t, toolCall(name, args), nil)
	if w.Code != http.StatusOK {
		t.Fatalf("%s: status %d: %s", name, w.Code, w.Body)
	}

	var answer struct {
		Result struct {
			StructuredContent map[string]any `json:"structuredContent"`
			Content           []struct{ Text string }
			IsError           bool
		}
		Error any
	}

	if err := json.Unmarshal(w.Body.Bytes(), &answer); err != nil || answer.Error != nil {
		t.Fatalf("%s: %v: %s", name, err, w.Body)
	}

	var text map[string]any
	if len(answer.Result.Content) != 1 || json.Unmarshal([]byte(answer.Result.Content[0].Text), &text) != nil || fmt.Sprint(text) != fmt.Sprint(answer.Result.StructuredContent) {
		t.Errorf("%s: the text differs from the structured result: %s", name, w.Body)
	}

	return answer.Result.StructuredContent, answer.Result.IsError
}

func code(result map[string]any) string {
	e, _ := result["error"].(map[string]any)
	c, _ := e["code"].(string)

	return c
}

// TestTools: each tool reaches its operation, at the role that has it, with its
// arguments escaped.
func TestTools(t *testing.T) {
	h := newHarness(t, nil)

	for _, tc := range []struct {
		tool        string
		args        map[string]any
		path, query string
	}{
		{"jobs_list", map[string]any{"limit": 5}, "/v1/jobs", "limit=5"},
		{"job_get", map[string]any{"qid": "3Zq x"}, "/v1/jobs/3Zq x", ""},
		{"job_history", map[string]any{"qid": "Q1"}, "/v1/jobs/Q1/events", ""},
		{"job_explain", map[string]any{"qid": "Q1"}, "/v1/jobs/Q1/explain", ""},
		{"copy_failures_list", map[string]any{}, "/v1/copy-failures", ""},
		{"session_decisions", map[string]any{"queue_id": "a&b=c"}, "/v1/decisions", "queue_id=a%26b%3Dc"},
		{"map_lookup", map[string]any{"role": "receive", "name": "a/b", "key": "x y"}, "/v1/maps/a/b", "key=x+y"},
	} {
		tc.args["instance"] = "mx"

		got, failed := h.call(t, tc.tool, tc.args)
		if failed || got["path"] != tc.path || got["query"] != tc.query {
			t.Errorf("%s: %v", tc.tool, got)
		}
	}

	if got, failed := h.call(t, "role_status", map[string]any{"instance": "mx", "role": "queue"}); failed || got["revision"] != "rev-queue" {
		t.Errorf("role_status: %v", got)
	}

	if !strings.Contains(h.log.String(), `"principal":"cli#anna"`) || !strings.Contains(h.log.String(), `"client_ip":"198.51.100.7"`) {
		t.Errorf("the access record lacks the person or the address: %s", h.log)
	}

	if strings.Contains(h.log.String(), goodToken) || strings.Contains(h.log.String(), "3Zq") {
		t.Errorf("the access record holds a token or an argument: %s", h.log)
	}
}

// TestToolRefusals: what a call may not do ends as a tool error, before it
// reaches a role where that can be known.
func TestToolRefusals(t *testing.T) {
	h := newHarness(t, nil)

	for name, tc := range map[string]struct {
		tool string
		args any
		code string
	}{
		"no instance":        {"jobs_list", map[string]any{}, "not_found"},
		"unknown instance":   {"jobs_list", map[string]any{"instance": "nope"}, "not_found"},
		"instance as number": {"jobs_list", map[string]any{"instance": 1}, "invalid_request"},
		"unknown argument":   {"jobs_list", map[string]any{"instance": "mx", "force": true}, "invalid_request"},
		"no queue ID":        {"job_get", map[string]any{"instance": "mx"}, "invalid_request"},
		"dot segment":        {"job_explain", map[string]any{"instance": "mx", "qid": ".."}, "invalid_request"},
		"null queue ID":      {"job_get", map[string]any{"instance": "mx", "qid": nil}, "invalid_request"},
		"role without maps":  {"map_lookup", map[string]any{"instance": "mx", "role": "queue", "name": "a", "key": "b"}, "invalid_request"},
		"limit as text":      {"jobs_list", map[string]any{"instance": "mx", "limit": "5"}, "invalid_request"},
		"role is down":       {"role_status", map[string]any{"instance": "mx", "role": "deliver"}, "unavailable"},
		"overview argument":  {"instances_list", map[string]any{"x": 1}, "invalid_request"},
	} {
		got, failed := h.call(t, tc.tool, tc.args)
		if !failed || code(got) != tc.code {
			t.Errorf("%s: %v", name, got)
		}

		if strings.Contains(fmt.Sprint(got), h.service.Instances["mx"].RuntimeDirectory) {
			t.Errorf("%s: the client learns a path: %v", name, got)
		}
	}
}

// TestInstanceGrants: a person sees the instances of their entries, and another
// one looks like none.
func TestInstanceGrants(t *testing.T) {
	h := newHarness(t, nil)

	names := func() []string {
		got, failed := h.call(t, "instances_list", nil)
		if failed {
			t.Fatalf("instances_list: %v", got)
		}

		var out []string
		for _, i := range got["instances"].([]any) {
			out = append(out, i.(map[string]any)["instance"].(string))
		}

		return out
	}

	if got := names(); !slices.Equal(got, []string{"mx", "out"}) {
		t.Errorf("the group sees %v", got)
	}

	c := goodClaims()
	c["sub"], c["groups"] = "bert", "none"
	h.issuer.claims[goodToken] = c

	if got := names(); !slices.Equal(got, []string{"out"}) {
		t.Errorf("bert sees %v", got)
	}

	hidden, _ := h.call(t, "jobs_list", map[string]any{"instance": "mx"})
	unknown, _ := h.call(t, "jobs_list", map[string]any{"instance": "nope"})

	if code(hidden) != "not_found" || fmt.Sprint(hidden) != fmt.Sprint(unknown) {
		t.Errorf("a hidden instance shows: %v, an unknown one %v", hidden, unknown)
	}
}

// TestOverview: a role that does not run is reported beside the others.
func TestOverview(t *testing.T) {
	h := newHarness(t, nil)

	got, _ := h.call(t, "instances_list", nil)
	mx := got["instances"].([]any)[0].(map[string]any)

	for _, raw := range mx["roles"].([]any) {
		r := raw.(map[string]any)
		runs := r["role"] == "queue" || r["role"] == "receive"

		if _, ok := r["status"]; ok != runs {
			t.Errorf("role %v: %v", r["role"], r)
		}

		if !runs && code(r) != "unavailable" {
			t.Errorf("role %v: %v", r["role"], r)
		}
	}
}

// TestResponseLimit: a result too large is refused, not cut.
func TestResponseLimit(t *testing.T) {
	h := newHarness(t, func(s *config.MCPService) { s.Limits.MaxResponseBytes = 4096 })

	if got, failed := h.call(t, "job_get", map[string]any{"instance": "mx", "qid": strings.Repeat("a", 1900)}); failed {
		t.Errorf("a result within the limit: %v", got)
	}

	// Quotes and backslashes grow in the text copy.
	for _, c := range []string{strings.Repeat("a", 2100), strings.Repeat(`"`, 700)} {
		w := h.request(t, toolCall("job_get", map[string]any{"instance": "mx", "qid": c}), nil)
		if !strings.Contains(w.Body.String(), "response_too_large") || w.Body.Len() > 4096 {
			t.Errorf("a result over the limit: %d bytes: %s", w.Body.Len(), w.Body)
		}
	}
}

// TestTimeout: a role that hangs ends the call, not the endpoint.
func TestTimeout(t *testing.T) {
	dir := shortDir(t)
	left := make(chan struct{})

	role(t, dir, "slow", "queue", func(s *manage.Server) {
		s.Add("GET /v1/jobs", "jobs", manage.PermInspect, func(_ http.ResponseWriter, r *http.Request, _ manage.Peer) {
			<-r.Context().Done()
			close(left)
		})
	})

	h := newHarness(t, func(s *config.MCPService) {
		s.Limits.Timeout = config.Duration(100 * time.Millisecond)
		s.Instances["slow"] = config.MCPInstance{RuntimeDirectory: dir, ReceiveUID: -1, CleanupUID: -1, QueueUID: -1, DeliverUID: -1}
	})

	if got, _ := h.call(t, "jobs_list", map[string]any{"instance": "slow"}); code(got) != "timeout" {
		t.Errorf("a hanging role: %v", got)
	}

	select {
	case <-left:
	case <-time.After(5 * time.Second):
		t.Error("the role still works on the ended call")
	}
}

// TestGuard: only TLS, known hosts and no foreign page.
func TestGuard(t *testing.T) {
	h := newHarness(t, func(s *config.MCPService) { s.AllowedOrigins = []string{"https://app.example.test"} })

	set := func(k, v string) func(*http.Request) { return func(r *http.Request) { r.Header.Set(k, v) } }

	for name, tc := range map[string]struct {
		edit   func(*http.Request)
		status int
		reason string
	}{
		"through the proxy":         {nil, 200, ""},
		"direct plain HTTP":         {func(r *http.Request) { r.RemoteAddr = "198.51.100.1:1" }, 403, "untrusted_transport"},
		"proxy without TLS":         {set("X-Forwarded-Proto", "http"), 403, "not_https"},
		"client claims TLS":         {set("X-Forwarded-Proto", "https, http"), 403, "not_https"},
		"no client address":         {func(r *http.Request) { r.Header.Del("X-Forwarded-For") }, 403, "forwarded_for"},
		"bad last hop":              {set("X-Forwarded-For", "198.51.100.7, x"), 403, "forwarded_for"},
		"only proxies":              {set("X-Forwarded-For", "192.0.2.9"), 403, "forwarded_for"},
		"other host":                {func(r *http.Request) { r.Host = "evil.example" }, 403, "host_not_allowed"},
		"other host behind a proxy": {func(r *http.Request) { r.Host = "evil.example"; r.Header.Set("X-Forwarded-Host", "mail.example.test") }, 403, "host_not_allowed"},
		"other proxied":             {set("X-Forwarded-Host", "evil.example"), 403, "host_not_allowed"},
		"allowed origin":            {set("Origin", "https://app.example.test"), 200, ""},
		"foreign origin":            {set("Origin", "https://evil.example"), 403, "origin_not_allowed"},
		"null origin":               {set("Origin", "null"), 403, "origin_not_allowed"},
		"preflight":                 {func(r *http.Request) { r.Method = http.MethodOptions }, 405, "method_not_allowed"},
	} {
		w := h.request(t, toolCall("role_status", map[string]any{"instance": "mx", "role": "queue"}), tc.edit)
		if w.Code != tc.status || !strings.Contains(w.Body.String(), tc.reason) {
			t.Errorf("%s: %d %s", name, w.Code, w.Body)
		}

		if w.Header().Get("Access-Control-Allow-Origin") != "" {
			t.Errorf("%s: a CORS field", name)
		}
	}

	if a, ok := h.server.forwardedClient([]string{"203.0.113.66, 198.51.100.7", "192.0.2.4"}); !ok || a != netip.MustParseAddr("198.51.100.7") {
		t.Errorf("a spoofed hop counts: %v", a)
	}

	for _, path := range []string{"/", "/switchpost", testPath + "/", testPath + "/x"} {
		r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "http://mail.example.test"+path, nil)
		w := httptest.NewRecorder()
		h.server.handler.ServeHTTP(w, r)

		if w.Code != http.StatusNotFound {
			t.Errorf("%s: %d", path, w.Code)
		}
	}
}

// TestTokens: the endpoint checks each claim itself.
func TestTokens(t *testing.T) {
	drop := func(k string) func(map[string]any) { return func(c map[string]any) { delete(c, k) } }
	put := func(k string, v any) func(map[string]any) { return func(c map[string]any) { c[k] = v } }

	for name, tc := range map[string]struct {
		edit   func(map[string]any)
		status int
		reason string
	}{
		"good":                  {func(map[string]any) {}, 200, ""},
		"group as text":         {put("groups", "ops"), 200, ""},
		"client named twice":    {put("client_id", "cli"), 200, ""},
		"other issuer":          {put("iss", "https://evil.example"), 401, "invalid_token"},
		"no issuer":             {drop("iss"), 401, "invalid_token"},
		"no subject":            {drop("sub"), 401, "invalid_token"},
		"expired":               {put("exp", json.Number("1000")), 401, "invalid_token"},
		"no expiry":             {drop("exp"), 401, "invalid_token"},
		"other client":          {func(c map[string]any) { c["azp"], c["aud"] = "other", []any{"other", testResource} }, 401, "invalid_token"},
		"no client":             {drop("azp"), 401, "invalid_token"},
		"contradicting client":  {put("client_id", "other"), 401, "invalid_token"},
		"client's own token":    {func(c map[string]any) { c["client_id"] = "cli"; delete(c, "azp") }, 401, "invalid_token"},
		"client as the subject": {put("sub", "cli"), 401, "invalid_token"},
		"without the resource":  {put("aud", "cli"), 401, "invalid_token"},
		"another resource too":  {put("aud", []any{"cli", testResource, "https://other.example"}), 401, "invalid_token"},
		"audience of numbers":   {put("aud", []any{"cli", testResource, json.Number("1")}), 401, "invalid_token"},
		"without the scope":     {put("scope", "openid switchpost:inspector"), 403, "insufficient_scope"},
		"without a grant":       {put("groups", []any{"users"}), 403, "not_granted"},
		"no groups at all":      {drop("groups"), 403, "not_granted"},
	} {
		h := newHarness(t, func(s *config.MCPService) { s.Limits.FailedAuth = 100 })
		c := goodClaims()
		tc.edit(c)
		h.issuer.claims[goodToken] = c

		w := h.request(t, toolCall("role_status", map[string]any{"instance": "mx", "role": "queue"}), nil)
		if w.Code != tc.status || !strings.Contains(w.Body.String(), tc.reason) {
			t.Errorf("%s: %d %s", name, w.Code, w.Body)
		}

		if challenge := w.Header().Get("WWW-Authenticate"); (w.Code == 401 || tc.reason == "insufficient_scope") != strings.Contains(challenge, `error="`+tc.reason+`"`) && tc.reason != "" {
			t.Errorf("%s: challenge %q", name, challenge)
		}
	}
}

// TestBearerField: a missing or malformed field gets a challenge that leads to
// the metadata, and the issuer is not asked.
func TestBearerField(t *testing.T) {
	h := newHarness(t, nil)

	for name, values := range map[string][]string{"none": nil, "basic": {"Basic x"}, "empty": {"Bearer "}, "two": {"Bearer a", "Bearer b"}, "space": {"Bearer a b"}} {
		w := h.request(t, "{}", func(r *http.Request) {
			r.Header.Del("Authorization")
			r.Header["Authorization"] = values
		})

		want := `Bearer resource_metadata="https://mail.example.test/.well-known/oauth-protected-resource/switchpost/mcp", scope="switchpost:inspect"`
		if got := w.Header().Get("WWW-Authenticate"); w.Code != 401 || got != want {
			t.Errorf("%s: %d %q", name, w.Code, got)
		}
	}

	if h.issuer.calls != 0 {
		t.Errorf("the issuer was asked %d times", h.issuer.calls)
	}
}

// TestIssuerOutage: no answer is no refusal of the token and no failure of the
// client.
func TestIssuerOutage(t *testing.T) {
	h := newHarness(t, nil)
	h.issuer.err = fmt.Errorf("%w: status 500", errIssuer)

	for range 5 {
		if w := h.request(t, "{}", nil); w.Code != 503 || w.Header().Get("Retry-After") == "" {
			t.Fatalf("%d %s", w.Code, w.Body)
		}
	}
}

// TestFailedTokens: a client address that sends invalid tokens has to wait, and
// only that one.
func TestFailedTokens(t *testing.T) {
	h := newHarness(t, nil)
	now := time.Now()
	h.server.failures.now = func() time.Time { return now }

	from := func(addr, token string) int {
		return h.request(t, "{}", func(r *http.Request) {
			r.Header.Set("X-Forwarded-For", addr)
			r.Header.Set("Authorization", "Bearer "+token)
		}).Code
	}

	for range 3 {
		if got := from("2001:db8::1", "wrong"); got != 401 {
			t.Fatalf("status %d", got)
		}
	}

	if got := from("2001:db8::2", goodToken); got != 429 {
		t.Errorf("the same network: %d", got)
	}

	if got := from("2001:db8:0:1::1", goodToken); got == 429 {
		t.Errorf("another network: %d", got)
	}

	now = now.Add(time.Minute)

	if got := from("2001:db8::1", goodToken); got == 429 {
		t.Errorf("after a minute: %d", got)
	}
}

func TestFailuresBounded(t *testing.T) {
	now := time.Now()
	f := newFailures(1, func() time.Time { return now })

	for i := range maxTracked + 10 {
		f.add(netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)}))
	}

	if len(f.clients) != maxTracked {
		t.Fatalf("%d clients tracked", len(f.clients))
	}

	now = now.Add(failureWindow)

	f.add(netip.MustParseAddr("192.0.2.1"))

	if len(f.clients) != 1 {
		t.Fatalf("%d clients tracked after the window", len(f.clients))
	}
}

func TestGate(t *testing.T) {
	g := newGate(3, 2, 10*time.Millisecond)

	a1, _ := g.acquire(t.Context(), "a")
	a2, ok := g.acquire(t.Context(), "a")

	if !ok {
		t.Fatal("the second request of a person is refused")
	}

	if _, ok := g.acquire(t.Context(), "a"); ok {
		t.Error("a third request of a person is admitted")
	}

	b1, ok := g.acquire(t.Context(), "b")
	if !ok {
		t.Error("another person is refused with a free slot")
	}

	if _, ok := g.acquire(t.Context(), "c"); ok {
		t.Error("a request beyond all slots is admitted")
	}

	a1()
	a1() // a release counts once

	if c, ok := g.acquire(t.Context(), "c"); !ok {
		t.Error("a released slot stays taken")
	} else {
		c()
	}

	a2()
	b1()

	if len(g.shares) != 0 || len(g.slots) != 0 {
		t.Errorf("left: %v, %d slots", g.shares, len(g.slots))
	}
}

// TestGateWaits: a request of a person beyond their share waits for a place.
func TestGateWaits(t *testing.T) {
	g := newGate(3, 1, 10*time.Second)
	release, _ := g.acquire(t.Context(), "a")

	time.AfterFunc(20*time.Millisecond, release)

	if second, ok := g.acquire(t.Context(), "a"); !ok {
		t.Error("the request did not wait")
	} else {
		second()
	}
}

// TestIssuerBound: unverified tokens cannot start more questions to the issuer
// than mcp.max_concurrent, and one address no more than half of them.
func TestIssuerBound(t *testing.T) {
	h := newHarness(t, func(s *config.MCPService) { s.Limits.Concurrent = 4 })
	h.server.asking.wait = 50 * time.Millisecond
	h.issuer.hold = make(chan struct{})

	var wg sync.WaitGroup

	send := func(addr string) {
		for range 10 {
			wg.Go(func() {
				h.request(t, "{}", func(r *http.Request) { r.Header.Set("X-Forwarded-For", addr) })
			})
		}
	}

	count := func() int {
		h.issuer.mu.Lock()
		defer h.issuer.mu.Unlock()

		return h.issuer.most
	}

	send("198.51.100.1")
	time.Sleep(200 * time.Millisecond)

	if n := count(); n != 2 {
		t.Errorf("one address has %d questions open", n)
	}

	send("198.51.100.2")
	send("198.51.100.3")
	time.Sleep(200 * time.Millisecond)

	if n := count(); n != 4 {
		t.Errorf("%d questions open", n)
	}

	close(h.issuer.hold)
	wg.Wait()

	if !strings.Contains(h.log.String(), `"reason":"too_many_requests"`) {
		t.Error("no request was refused")
	}
}

// TestProtocolRefusals: what the SDK refuses has exactly one access line, and
// a tool call too.
func TestProtocolRefusals(t *testing.T) {
	h := newHarness(t, nil)

	for name, tc := range map[string]struct {
		body  string
		lines int
	}{
		"no JSON":        {"x", 1},
		"unknown tool":   {toolCall("secret-name", map[string]any{}), 1},
		"unknown method": {`{"jsonrpc":"2.0","id":1,"method":"secret-name"}`, 1},
		"other version":  {`{"jsonrpc":"2.0","id":1,"method":"ping","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"1"}}}`, 1},
		"resources":      {`{"jsonrpc":"2.0","id":1,"method":"resources/list"}`, 1},
		"subscription":   {`{"jsonrpc":"2.0","id":1,"method":"subscriptions/listen","params":{"notifications":{"toolsListChanged":true}}}`, 1},
		"tool call":      {toolCall("role_status", map[string]any{"instance": "mx", "role": "queue"}), 1},
		"tool list":      {`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`, 0},
	} {
		before := strings.Count(h.log.String(), "mcp access")
		w := h.request(t, tc.body, nil)

		if n := strings.Count(h.log.String(), "mcp access") - before; n != tc.lines {
			t.Errorf("%s: %d access lines, answer %d %s", name, n, w.Code, w.Body)
		}
	}

	if strings.Contains(h.log.String(), "secret-name") {
		t.Errorf("the client's text is in the log: %s", h.log)
	}
}

// TestSocketShare: the endpoint leaves half of a socket's places to the
// operator's commands.
func TestSocketShare(t *testing.T) {
	dir := shortDir(t)
	hold := make(chan struct{})

	var open, most atomic.Int32

	role(t, dir, "slow", "queue", func(s *manage.Server) {
		s.Add("GET /v1/jobs", "jobs", manage.PermInspect, func(w http.ResponseWriter, _ *http.Request, _ manage.Peer) {
			n := open.Add(1)
			for m := most.Load(); n > m && !most.CompareAndSwap(m, n); m = most.Load() {
			}

			<-hold
			open.Add(-1)
			manage.Answer(w, http.StatusOK, map[string]string{})
		})
	})

	h := newHarness(t, func(s *config.MCPService) {
		s.Limits.Concurrent, s.Limits.PerPrincipal = 4*manage.MaxInflight, 4*manage.MaxInflight
		s.Instances["slow"] = config.MCPInstance{RuntimeDirectory: dir, ReceiveUID: -1, CleanupUID: -1, QueueUID: -1, DeliverUID: -1}
	})

	var wg sync.WaitGroup

	for range 2 * manage.MaxInflight {
		wg.Go(func() { h.request(t, toolCall("jobs_list", map[string]any{"instance": "slow"}), nil) })
	}

	time.Sleep(300 * time.Millisecond)
	close(hold)
	wg.Wait()

	if n := most.Load(); n != manage.MaxInflight/2 {
		t.Errorf("%d requests at the socket at once", n)
	}
}

// TestRoleDown: the log says which socket failed and nothing of the arguments.
func TestRoleDown(t *testing.T) {
	h := newHarness(t, nil)

	if got, _ := h.call(t, "map_lookup", map[string]any{"instance": "out", "role": "receive", "name": "users", "key": "someone@example.test"}); code(got) != "unavailable" {
		t.Errorf("%v", got)
	}

	if log := h.log.String(); !strings.Contains(log, "admin-receive.sock") || strings.Contains(log, "someone") || strings.Contains(log, "users") {
		t.Errorf("log: %s", log)
	}
}

// TestBodies: what two JSON readers could understand differently is refused.
func TestBodies(t *testing.T) {
	h := newHarness(t, nil)
	good := toolCall("role_status", map[string]any{"instance": "mx", "role": "queue"})

	for name, tc := range map[string]struct {
		body   string
		field  string
		value  string
		status int
		reason string
	}{
		"batch":             {"[" + good + "]", "", "", 400, "batch_not_supported"},
		"repeated name":     {`{"jsonrpc":"2.0","id":1,"method":"ping","method":"tools/call"}`, "", "", 400, "duplicate_json_names"},
		"repeated argument": {`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"jobs_list","arguments":{"instance":"mx","\u0069nstance":"out"}}}`, "", "", 400, "duplicate_json_names"},
		"too deep":          {`{"a":` + strings.Repeat("[", 100) + strings.Repeat("]", 100) + `}`, "", "", 400, "duplicate_json_names"},
		"other case":        {`{"jsonrpc":"2.0","id":1,"Method":"tools/call"}`, "", "", 400, "ambiguous_message"},
		"other case inside": {`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"Name":"jobs_list"}}`, "", "", 400, "ambiguous_message"},
		"method field":      {good, "Mcp-Method", "tools/list", 400, "mcp_method_mismatch"},
		"name field":        {good, "Mcp-Name", "jobs_list", 400, "mcp_name_mismatch"},
		"matching fields":   {good, "Mcp-Name", "role_status", 200, ""},
		"params no object":  {`{"jsonrpc":"2.0","id":1,"method":"ping","params":"x"}`, "", "", 400, "ambiguous_message"},
		"params null":       {`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":null}`, "", "", 400, "ambiguous_message"},
		"no JSON":           {"x", "", "", 400, "invalid_json"},
		"empty":             {"", "", "", 400, "invalid_json"},
		"null":              {"null", "", "", 400, "invalid_json"},
		"trailing data":     {good + " x", "", "", 400, "invalid_json"},
		"second message":    {good + good, "", "", 400, "invalid_json"},
		"no version":        {good, "MCP-Protocol-Version", "", 400, "protocol_version_missing"},
		"unknown version":   {good, "MCP-Protocol-Version", "2025-03-26", 400, ""},
		"too large":         {`{"a":"` + strings.Repeat("x", 65536) + `"}`, "", "", 413, "body_too_large"},
	} {
		w := h.request(t, tc.body, func(r *http.Request) {
			if tc.field != "" {
				r.Header.Set(tc.field, tc.value)
			}
		})
		if w.Code != tc.status || !strings.Contains(w.Body.String(), tc.reason) {
			t.Errorf("%s: %d %s", name, w.Code, w.Body)
		}
	}
}

// TestMetadata: a client without a token learns where to get one.
func TestMetadata(t *testing.T) {
	h := newHarness(t, nil)

	for _, path := range []string{wellKnown, wellKnown + testPath} {
		w := h.request(t, "", func(r *http.Request) {
			r.Method, r.URL.Path = http.MethodGet, path
			r.Header.Del("Authorization")
		})

		var got struct {
			Resource string   `json:"resource"`
			Servers  []string `json:"authorization_servers"`
			Scopes   []string `json:"scopes_supported"`
		}

		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &got) != nil || got.Resource != testResource || !slices.Equal(got.Servers, []string{testIssuer}) || !slices.Equal(got.Scopes, []string{"switchpost:inspect"}) {
			t.Errorf("%s: %d %s", path, w.Code, w.Body)
		}
	}
}

// proxied adds the fields of the TLS proxy and the token, for the SDK's client.
type proxied struct{}

func (proxied) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Host = "mail.example.test"
	r.Header.Set("X-Forwarded-For", "198.51.100.7")
	r.Header.Set("X-Forwarded-Proto", "https")
	r.Header.Set("Authorization", "Bearer "+goodToken)

	return http.DefaultTransport.RoundTrip(r)
}

// TestClient: a real client agrees on a version, lists the tools and calls one,
// for every supported version.
func TestClient(t *testing.T) {
	h := newHarness(t, func(s *config.MCPService) { s.TrustedProxies = []string{"127.0.0.0/8"} })

	web := httptest.NewServer(h.server.handler)
	defer web.Close()

	client := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "1"}, nil)

	session, err := client.Connect(t.Context(), &mcp.StreamableClientTransport{Endpoint: web.URL + testPath, HTTPClient: &http.Client{Transport: proxied{}}, DisableStandaloneSSE: true}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()

	list, err := session.ListTools(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}

	if len(list.Tools) != len(tools)+1 {
		t.Errorf("%d tools", len(list.Tools))
	}

	for _, tl := range list.Tools {
		if a := tl.Annotations; a == nil || !a.ReadOnlyHint || a.DestructiveHint == nil || *a.DestructiveHint || strings.Contains(tl.Description, "WP-") || !strings.Contains(tl.Description, "untrusted") {
			t.Errorf("%s: %+v %q", tl.Name, a, tl.Description)
		}
	}

	res, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: "role_status", Arguments: map[string]any{"instance": "mx", "role": "queue"}})
	if err != nil || res.IsError {
		t.Fatalf("%v %+v", err, res)
	}
}

// TestVersions: the two versions before the stateless one still work.
func TestVersions(t *testing.T) {
	h := newHarness(t, func(s *config.MCPService) { s.TrustedProxies = []string{"127.0.0.0/8"} })

	for _, v := range versions[1:] {
		w := h.request(t, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`, func(r *http.Request) {
			r.RemoteAddr = "127.0.0.1:1"
			r.Header.Set("MCP-Protocol-Version", v)
		})
		if w.Code != 200 || !strings.Contains(w.Body.String(), "jobs_list") {
			t.Errorf("version %s: %d %s", v, w.Code, w.Body)
		}
	}
}

// TestToolsCoverContract: every read operation of the management API is a tool,
// for the roles that serve it, and nothing else is.
func TestToolsCoverContract(t *testing.T) {
	doc, errs := yamlsrc.Parse(api.AdminV1, yamlsrc.Limits{})
	if len(errs) > 0 {
		t.Fatal(errs)
	}

	want := map[string][]string{}

	for path, item := range at(plain(doc), "paths").(map[string]any) {
		get, ok := at(item, "get").(map[string]any)
		if !ok || get["x-permission"] != "inspect" || strings.HasPrefix(path, "/v1/roles/") {
			continue
		}

		want[path] = []string{}
		served, _ := get["x-roles"].([]any)

		for _, r := range served {
			want[path] = append(want[path], r.(string))
		}
	}

	got := map[string][]string{}
	for _, tl := range tools {
		got[tl.path] = tl.roles
	}

	if g, w := slices.Sorted(maps.Keys(got)), slices.Sorted(maps.Keys(want)); !slices.Equal(g, w) {
		t.Fatalf("tools for %v, the contract has %v", g, w)
	}

	for path, roles := range want {
		if len(roles) > 0 && !slices.Equal(slices.Sorted(slices.Values(roles)), slices.Sorted(slices.Values(got[path]))) {
			t.Errorf("%s: tools for %v, the contract says %v", path, got[path], roles)
		}
	}
}

// TestIntrospection: the request to the issuer and its possible answers.
func TestIntrospection(t *testing.T) {
	var answer func(http.ResponseWriter)

	web := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// RFC 6749 §2.3.1: form-encoded inside Basic.
		id, secret, _ := r.BasicAuth()
		if id != "s%3Ap" || secret != "p%2Bw" || r.Method != http.MethodPost || r.FormValue("token") != goodToken {
			t.Errorf("request %s %q %q", r.Method, id, secret)
		}

		answer(w)
	}))
	defer web.Close()

	i := newIssuer(web.URL, "s:p", "p+w", 5*time.Second, web.Client().Transport.(*http.Transport).TLSClientConfig)
	defer i.close()

	say := func(status int, body string) func(http.ResponseWriter) {
		return func(w http.ResponseWriter) {
			w.Header().Set("Location", "https://evil.example/")
			w.WriteHeader(status)
			_, _ = io.WriteString(w, body)
		}
	}

	for name, tc := range map[string]struct {
		answer func(http.ResponseWriter)
		err    error
	}{
		"active":     {say(200, `{"active":true,"exp":1}`), nil},
		"inactive":   {say(200, `{"active":false}`), errInactive},
		"undecided":  {say(200, `{}`), errIssuer},
		"no object":  {say(200, `[]`), errIssuer},
		"no JSON":    {say(200, `<html>`), errIssuer},
		"refused":    {say(401, `{"active":true}`), errIssuer},
		"redirected": {say(307, ``), errIssuer},
		"too large":  {say(200, `{"active":true,"x":"`+strings.Repeat("x", maxIntrospection)+`"}`), errIssuer},
	} {
		answer = tc.answer

		_, err := i.introspect(t.Context(), goodToken)
		if !errors.Is(err, tc.err) {
			t.Errorf("%s: %v", name, err)
		}

		if err != nil && strings.Contains(err.Error(), goodToken) {
			t.Errorf("%s: the error holds the token", name)
		}
	}
}
