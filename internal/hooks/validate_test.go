package hooks

import (
	"errors"
	"net/netip"
	"strings"
	"testing"
)

const dataState = `{
 "stage":"data","action":"accept","decidedBy":"mta","timestamp":"2026-12-19T12:00:00Z","timeoutMs":3000,"traceId":null,
 "response":{"code":250,"enhancedCode":"2.0.0","message":"OK","delayMs":null},
 "capabilities":{"SIZE":"1000","AUTH":"PLAIN LOGIN","PIPELINING":null},
 "envelope":{"from":{"address":"a@example.org","parameters":{}},"to":[
  {"address":"b@example.net","parameters":{},"status":"accepted","decidedBy":"mta","response":null}]},
 "message":{"headers":[{"name":"Subject","value":" hi"}],"size":10},
 "rawMessage":null,
 "ext":{"org.example.a":{"n":1}}
}`

func ptrs(ss ...string) []Pointer {
	out := make([]Pointer, len(ss))
	for i, s := range ss {
		out[i], _ = ParsePointer(s)
	}

	return out
}

func grant(path string, values []string, max *uint64, relax bool) Grant {
	p, _ := ParsePointer(path)

	return Grant{Path: p, Values: values, Max: max, Relax: relax}
}

func u64(n uint64) *uint64 { return &n }

var allActions = Limits{Actions: map[string]bool{"accept": true, "quarantine": true, "reject": true, "discard": true, "disconnect": true}}

func TestCheck(t *testing.T) {
	full := Subscription{Properties: ptrs("/envelope", "/message", "/ext", "/capabilities")}

	for name, tc := range map[string]struct {
		stage, state string
		grants       []Grant
		lim          *Limits
		patch        string
		ok           bool
	}{
		"empty patch":            {patch: `[]`, ok: true},
		"no grant":               {patch: `[{"op":"replace","path":"/action","value":"reject"}]`},
		"reject granted":         {grants: []Grant{grant("/action", nil, nil, false), grant("/response", nil, nil, false)}, patch: `[{"op":"replace","path":"/action","value":"reject"},{"op":"replace","path":"/response","value":{"code":550,"enhancedCode":"5.7.1","message":"no"}}]`, ok: true},
		"values hold":            {grants: []Grant{grant("/action", []string{"accept", "reject"}, nil, false)}, patch: `[{"op":"replace","path":"/action","value":"disconnect"}]`},
		"relax missing":          {state: `"action":"reject"`, grants: []Grant{grant("/action", nil, nil, false)}, patch: `[{"op":"replace","path":"/action","value":"accept"}]`},
		"relax granted":          {state: `"action":"reject"`, grants: []Grant{grant("/action", nil, nil, true)}, patch: `[{"op":"replace","path":"/action","value":"accept"}]`, ok: true},
		"equally strict":         {state: `"action":"reject"`, grants: []Grant{grant("/action", nil, nil, false)}, patch: `[{"op":"replace","path":"/action","value":"disconnect"}]`, ok: true},
		"not implemented":        {grants: []Grant{grant("/action", nil, nil, false)}, lim: &Limits{Actions: map[string]bool{"accept": true, "reject": true}}, patch: `[{"op":"replace","path":"/action","value":"quarantine"}]`},
		"quarantine at connect":  {stage: "connect", grants: []Grant{grant("/action", nil, nil, false)}, patch: `[{"op":"replace","path":"/action","value":"quarantine"}]`},
		"bad response":           {grants: []Grant{grant("/response", nil, nil, false)}, patch: `[{"op":"replace","path":"/response/code","value":99}]`},
		"stage":                  {grants: []Grant{grant("", nil, nil, false)}, patch: `[{"op":"replace","path":"/stage","value":"rcpt"}]`},
		"decidedBy":              {grants: []Grant{grant("", nil, nil, false)}, patch: `[{"op":"replace","path":"/decidedBy","value":"x"}]`},
		"traceId once":           {grants: []Grant{grant("/traceId", nil, nil, false)}, patch: `[{"op":"replace","path":"/traceId","value":"t1"}]`, ok: true},
		"traceId set":            {state: `"traceId":"t0"`, grants: []Grant{grant("/traceId", nil, nil, false)}, patch: `[{"op":"replace","path":"/traceId","value":"t1"}]`},
		"test unseen":            {patch: `[{"op":"test","path":"/rawMessage","value":null}]`},
		"test always sent":       {patch: `[{"op":"test","path":"/action","value":"accept"}]`, ok: true},
		"copy unseen":            {grants: []Grant{grant("/ext", nil, nil, false)}, patch: `[{"op":"copy","from":"/session","path":"/ext/x"}]`},
		"specific max":           {grants: []Grant{grant("/ext", nil, nil, false), grant("/ext/org.b", nil, u64(10), false)}, patch: `[{"op":"add","path":"/ext/org.b","value":{"long":"0123456789"}}]`},
		"broad no max":           {grants: []Grant{grant("/ext", nil, nil, false), grant("/ext/org.b", nil, u64(10), false)}, patch: `[{"op":"add","path":"/ext/org.c","value":{"long":"0123456789"}}]`, ok: true},
		"literal beats star":     {grants: []Grant{grant("/ext/*/v", []string{"a"}, nil, false), grant("/ext/org.example.a/v", []string{"b"}, nil, false)}, patch: `[{"op":"add","path":"/ext/org.example.a/v","value":"b"}]`, ok: true},
		"star applies":           {grants: []Grant{grant("/ext/*/v", []string{"a"}, nil, false), grant("/ext/org.example.a/v", []string{"b"}, nil, false)}, patch: `[{"op":"add","path":"/ext/org.example.z","value":{"v":"b"}}]`},
		"wildcard value":         {grants: []Grant{grant("/ext/*/v", []string{"vpn-*"}, nil, false), grant("/ext", nil, nil, false)}, patch: `[{"op":"add","path":"/ext/org.example.a/v","value":"vpn-west"}]`, ok: true},
		"number max":             {grants: []Grant{grant("/response/delayMs", nil, u64(30000), false)}, patch: `[{"op":"replace","path":"/response/delayMs","value":30001}]`},
		"ext not object":         {grants: []Grant{grant("/ext", nil, nil, false)}, patch: `[{"op":"add","path":"/ext/org.b","value":1}]`},
		"header added":           {grants: []Grant{grant("/message/headers", nil, nil, false)}, patch: `[{"op":"add","path":"/message/headers/0","value":{"name":"X-Scan","value":" ok"}}]`, ok: true},
		"header folded":          {grants: []Grant{grant("/message/headers", nil, nil, false)}, patch: `[{"op":"add","path":"/message/headers/0","value":{"name":"X-Scan","value":" a\r\n b"}}]`, ok: true},
		"header injection":       {grants: []Grant{grant("/message/headers", nil, nil, false)}, patch: `[{"op":"add","path":"/message/headers/0","value":{"name":"X-Scan","value":" a\r\nBcc: x"}}]`},
		"header bad name":        {grants: []Grant{grant("/message/headers", nil, nil, false)}, patch: `[{"op":"add","path":"/message/headers/0","value":{"name":"X Scan","value":" a"}}]`},
		"subject derived":        {grants: []Grant{grant("/message/headers", nil, nil, false)}, patch: `[{"op":"add","path":"/message/subject","value":"x"}]`},
		"message and raw":        {grants: []Grant{grant("/message", nil, nil, false), grant("/rawMessage", nil, nil, false)}, patch: `[{"op":"add","path":"/message/headers/0","value":{"name":"X","value":" a"}},{"op":"replace","path":"/rawMessage","value":"eA=="}]`},
		"capability removed":     {stage: "ehlo", grants: []Grant{grant("/capabilities", nil, nil, false)}, patch: `[{"op":"remove","path":"/capabilities/PIPELINING"},{"op":"replace","path":"/capabilities/AUTH","value":"PLAIN"},{"op":"replace","path":"/capabilities/SIZE","value":"500"}]`, ok: true},
		"capability added":       {stage: "ehlo", grants: []Grant{grant("/capabilities", nil, nil, false)}, patch: `[{"op":"add","path":"/capabilities/CHUNKING","value":null}]`},
		"capability raised":      {stage: "ehlo", grants: []Grant{grant("/capabilities", nil, nil, false)}, patch: `[{"op":"replace","path":"/capabilities/SIZE","value":"2000"}]`},
		"parameter added":        {stage: "ehlo", grants: []Grant{grant("/capabilities", nil, nil, false)}, patch: `[{"op":"replace","path":"/capabilities/AUTH","value":"PLAIN XOAUTH2"}]`},
		"recipient removed":      {grants: []Grant{grant("/envelope", nil, nil, false)}, patch: `[{"op":"remove","path":"/envelope/to/0"}]`},
		"recipient added":        {grants: []Grant{grant("/envelope", nil, nil, false)}, patch: `[{"op":"add","path":"/envelope/to/-","value":{"address":"c@example.net","parameters":{},"status":"accepted"}}]`, ok: true},
		"added at rcpt":          {stage: "rcpt", grants: []Grant{grant("/envelope", nil, nil, false)}, patch: `[{"op":"add","path":"/envelope/to/-","value":{"address":"c@example.net","parameters":{},"status":"accepted"}}]`},
		"added not accepted":     {grants: []Grant{grant("/envelope", nil, nil, false)}, patch: `[{"op":"add","path":"/envelope/to/-","value":{"address":"c@example.net","parameters":{},"status":"delivered"}}]`},
		"discarded at data":      {grants: []Grant{grant("/envelope/to/*/status", []string{"discarded"}, nil, false)}, patch: `[{"op":"replace","path":"/envelope/to/0/status","value":"discarded"}]`, ok: true},
		"discarded at rcpt":      {stage: "rcpt", grants: []Grant{grant("/envelope/to/*/status", nil, nil, false)}, patch: `[{"op":"replace","path":"/envelope/to/0/status","value":"discarded"}]`},
		"failed at data":         {grants: []Grant{grant("/envelope/to/*/status", nil, nil, false)}, patch: `[{"op":"replace","path":"/envelope/to/0/status","value":"failed"}]`},
		"failed test":            {grants: []Grant{grant("/action", nil, nil, false)}, patch: `[{"op":"test","path":"/action","value":"reject"},{"op":"replace","path":"/action","value":"reject"}]`},
		"parent bypasses values": {grants: []Grant{grant("/ext", nil, nil, false), grant("/ext/org.b/verdict", []string{"clean", "spam"}, nil, false)}, patch: `[{"op":"add","path":"/ext/org.b","value":{"verdict":"evil"}}]`},
		"parent keeps values":    {grants: []Grant{grant("/ext", nil, nil, false), grant("/ext/org.b/verdict", []string{"clean", "spam"}, nil, false)}, patch: `[{"op":"add","path":"/ext/org.b","value":{"verdict":"spam"}}]`, ok: true},
		"parent bypasses max":    {grants: []Grant{grant("/ext", nil, nil, false), grant("/ext/org.b/n", nil, u64(5), false)}, patch: `[{"op":"add","path":"/ext/org.b","value":{"n":6}}]`},
		"appended address":       {grants: []Grant{grant("/envelope", nil, nil, false), grant("/envelope/to/*/address", []string{"*@example.org"}, nil, false)}, patch: `[{"op":"add","path":"/envelope/to/-","value":{"address":"c@example.net","parameters":{},"status":"accepted"}}]`},
		"header 8-bit added":     {grants: []Grant{grant("/message/headers", nil, nil, false)}, patch: `[{"op":"add","path":"/message/headers/0","value":{"name":"X-Scan","value":" gr\u00fcn"}}]`},
		"header long line":       {grants: []Grant{grant("/message/headers", nil, nil, false)}, patch: `[{"op":"add","path":"/message/headers/0","value":{"name":"X-Scan","value":" ` + strings.Repeat("a", 1000) + `"}}]`},
		"received field kept":    {state: `"headers":[{"name":"Subject","value":" gr\u00fcn"}]`, grants: []Grant{grant("/message/headers", nil, nil, false)}, patch: `[{"op":"add","path":"/message/headers/0","value":{"name":"X-Scan","value":" ok"}}]`, ok: true},
		"whole state":            {grants: []Grant{grant("", nil, nil, false)}, patch: `[{"op":"replace","path":"","value":{}}]`},
	} {
		stage := tc.stage
		if stage == "" {
			stage = "data"
		}

		state := dataState
		if tc.state != "" {
			state = replaceOnce(dataState, tc.state)
		}

		state = replaceOnce(state, `"stage":"`+stage+`"`)
		orig := mustValue(t, state)

		p, err := ParsePatch([]byte(tc.patch))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}

		sub := full
		sub.Grants = tc.grants

		lim := allActions
		if tc.lim != nil {
			lim = *tc.lim
		}

		res, err := sub.Check(stage, orig, p, lim)
		if tc.ok != (err == nil) {
			t.Errorf("%s: %v", name, err)
		}

		if err != nil && !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: not ErrInvalid: %v", name, err)
		}

		if err == nil && res == nil {
			t.Errorf("%s: no result", name)
		}

		if !Equal(orig, mustValue(t, state)) {
			t.Errorf("%s: state changed", name)
		}
	}
}

// replaceOnce replaces the member named in kv ("name":value) in the
// state's text.
func replaceOnce(state, kv string) string {
	name := kv[:indexByte(kv, ':')]

	i := indexOf(state, name+":")
	if i < 0 {
		panic(name)
	}

	j := i + len(name) + 1
	depth := 0

	for k := j; k < len(state); k++ {
		switch state[k] {
		case '{', '[':
			depth++
		case '}', ']':
			if depth == 0 {
				return state[:i] + kv + state[k:]
			}

			depth--
		case ',':
			if depth == 0 {
				return state[:i] + kv + state[k:]
			}
		}
	}

	return state
}

func indexByte(s string, c byte) int {
	for i := range len(s) {
		if s[i] == c {
			return i
		}
	}

	return -1
}

func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}

	return -1
}

func TestMarkDecided(t *testing.T) {
	orig := mustValue(t, dataState)
	sub := Subscription{Grants: []Grant{grant("/action", nil, nil, false), grant("/envelope/to/*/status", nil, nil, false)}}

	p, _ := ParsePatch([]byte(`[{"op":"replace","path":"/action","value":"reject"},{"op":"replace","path":"/envelope/to/0/status","value":"discarded"}]`))

	res, err := sub.Check("data", orig, p, allActions)
	if err != nil {
		t.Fatal(err)
	}

	MarkDecided(orig, res, "spam")

	if v, _ := Get(res, Pointer{"decidedBy"}); v != "spam" {
		t.Errorf("action decidedBy %v", v)
	}

	if v, _ := Get(res, Pointer{"envelope", "to", "0", "decidedBy"}); v != "spam" {
		t.Errorf("recipient decidedBy %v", v)
	}
}

func TestFilter(t *testing.T) {
	str := func(s string) *string { return &s }
	yes := true
	port := uint16(587)
	net := netip.MustParsePrefix("192.0.2.0/24")

	x := Facts{HaveEnvelope: true, From: "Anna@Example.ORG", To: []string{"b@example.net"}, ClientIP: netip.MustParseAddr("::ffff:192.0.2.7"), ServerPort: 587, TLS: true, Authenticated: true, AuthLogin: "anna"}

	for name, tc := range map[string]struct {
		f    Filter
		want bool
	}{
		"null":         {Filter{}, true},
		"domain case":  {Filter{Cond: &Condition{EnvelopeFrom: str("Anna@example.org")}}, true},
		"local exact":  {Filter{Cond: &Condition{EnvelopeFrom: str("anna@example.org")}}, false},
		"wildcard":     {Filter{Cond: &Condition{EnvelopeTo: str("*@example.*")}}, true},
		"cidr mapped":  {Filter{Cond: &Condition{ClientIP: &net}}, true},
		"port and tls": {Filter{Cond: &Condition{ServerPort: &port, TLS: &yes}}, true},
		"login":        {Filter{Cond: &Condition{AuthLogin: str("an*")}}, true},
		"and":          {Filter{Operator: "AND", Conditions: []Filter{{Cond: &Condition{TLS: &yes}}, {Cond: &Condition{AuthLogin: str("ben")}}}}, false},
		"or":           {Filter{Operator: "OR", Conditions: []Filter{{Cond: &Condition{AuthLogin: str("ben")}}, {Cond: &Condition{TLS: &yes}}}}, true},
		"not":          {Filter{Operator: "NOT", Conditions: []Filter{{Cond: &Condition{AuthLogin: str("ben")}}}}, true},
	} {
		if got := tc.f.Match(x); got != tc.want {
			t.Errorf("%s: %v", name, got)
		}
	}

	// Unavailable facts make a condition false and its negation true.
	early := Facts{ClientIP: x.ClientIP}
	if (Filter{Cond: &Condition{EnvelopeFrom: str("*")}}).Match(early) {
		t.Error("envelope before MAIL matched")
	}

	if !(Filter{Operator: "NOT", Conditions: []Filter{{Cond: &Condition{EnvelopeFrom: str("*")}}}}).Match(early) {
		t.Error("negated unavailable fact did not match")
	}
}

const routeState = `{
 "stage":"route","timestamp":"2026-12-19T12:00:00Z","timeoutMs":3000,
 "queue":{"id":"q1","expiresAt":"2026-12-24T12:00:00Z"},
 "envelope":{"from":{"address":"a@example.org","parameters":{}},"to":[
  {"address":"b@example.net","parameters":{},"status":"accepted","decidedBy":"mta","response":null,
   "originalRecipient":null,"attempts":0,"nextAttemptAt":null,"nextDsnAt":null,"route":{"name":"mx"},"lastAttempt":null},
  {"address":"c@example.net","parameters":{},"status":"failed","decidedBy":"mta",
   "response":{"code":550,"enhancedCode":"5.1.1","message":"no"},
   "originalRecipient":null,"attempts":1,"nextAttemptAt":null,"nextDsnAt":null,"route":{"name":"mx"},"lastAttempt":null},
  {"address":"d@example.net","parameters":{},"status":"delivered","decidedBy":"mta","response":null,
   "originalRecipient":null,"attempts":1,"nextAttemptAt":null,"nextDsnAt":null,"route":{"name":"mx"},"lastAttempt":null}]}
}`

// TestCheckOutbound: Table 5 of §6.5, responses that explain the status,
// schedule changes only for deferred recipients at route and delivery,
// fixed addresses and history (M3.3 WP-7).
func TestCheckOutbound(t *testing.T) {
	to := grant("/envelope/to", nil, nil, false)
	sub := Subscription{Properties: ptrs("/envelope", "/queue"), Grants: []Grant{to}}

	for name, tc := range map[string]struct {
		stage, patch string
		ok           bool
	}{
		"defer at route":            {"route", `[{"op":"replace","path":"/envelope/to/0/status","value":"deferred"},{"op":"replace","path":"/envelope/to/0/nextAttemptAt","value":"2026-12-19T12:30:00Z"}]`, true},
		"fail with 5xx":             {"route", `[{"op":"replace","path":"/envelope/to/0/status","value":"failed"},{"op":"replace","path":"/envelope/to/0/response","value":{"code":550,"enhancedCode":"5.7.1","message":"policy"}}]`, true},
		"fail with 4xx":             {"route", `[{"op":"replace","path":"/envelope/to/0/status","value":"failed"},{"op":"replace","path":"/envelope/to/0/response","value":{"code":451,"message":"later"}}]`, false},
		"discard at transmit":       {"transmit", `[{"op":"replace","path":"/envelope/to/0/status","value":"discarded"}]`, true},
		"schedule at transmit":      {"transmit", `[{"op":"replace","path":"/envelope/to/0/status","value":"deferred"},{"op":"replace","path":"/envelope/to/0/nextAttemptAt","value":"2026-12-19T12:30:00Z"}]`, false},
		"schedule while accepted":   {"route", `[{"op":"replace","path":"/envelope/to/0/nextAttemptAt","value":"2026-12-19T12:30:00Z"}]`, false},
		"schedule not UTC":          {"route", `[{"op":"replace","path":"/envelope/to/0/status","value":"deferred"},{"op":"replace","path":"/envelope/to/0/nextAttemptAt","value":"2026-12-19T13:30:00+01:00"}]`, false},
		"failed to discarded":       {"delivery", `[{"op":"replace","path":"/envelope/to/1/status","value":"discarded"}]`, true},
		"failed to discarded early": {"route", `[{"op":"replace","path":"/envelope/to/1/status","value":"discarded"}]`, false},
		"delivered stays":           {"delivery", `[{"op":"replace","path":"/envelope/to/2/status","value":"failed"}]`, false},
		"back to accepted":          {"delivery", `[{"op":"replace","path":"/envelope/to/1/status","value":"accepted"}]`, false},
		"address fixed":             {"route", `[{"op":"replace","path":"/envelope/to/0/address","value":"x@example.net"}]`, false},
		"attempts fixed":            {"delivery", `[{"op":"replace","path":"/envelope/to/0/attempts","value":5}]`, false},
		"route only at route":       {"transmit", `[{"op":"replace","path":"/envelope/to/0/route/name","value":"hub"}]`, false},
		"no recipient added":        {"delivery", `[{"op":"add","path":"/envelope/to/-","value":{"address":"e@example.net","parameters":{},"status":"accepted"}}]`, false},
		"reverse-path fixed":        {"route", `[{"op":"replace","path":"/envelope/from/address","value":"x@example.org"}]`, false},
		"dsn discards accepted":     {"dsn", `[{"op":"replace","path":"/envelope/to/0/status","value":"discarded"}]`, true},
		"dsn cannot defer":          {"dsn", `[{"op":"replace","path":"/envelope/to/0/status","value":"deferred"}]`, false},
	} {
		s := sub
		if name == "reverse-path fixed" {
			s.Grants = []Grant{grant("/envelope", nil, nil, false)}
		}

		p, err := ParsePatch([]byte(tc.patch))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}

		state := replaceOnce(routeState, `"stage":"`+tc.stage+`"`)

		_, err = s.Check(tc.stage, mustValue(t, state), p, Limits{})
		if tc.ok != (err == nil) || (err != nil && !errors.Is(err, ErrInvalid)) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
