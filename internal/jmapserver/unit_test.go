package jmapserver

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/ipc/queuewire"
	"github.com/croessner/switchpost/internal/metrics"
)

func TestParseRequest(t *testing.T) {
	const using = `"using":["urn:ietf:params:jmap:core","urn:ietf:params:jmap:submission"]`

	call := `["Core/echo",{},"c"]`

	for name, c := range map[string]struct{ body, want string }{
		"valid":               {`{` + using + `,"methodCalls":[` + call + `]}`, ""},
		"no JSON":             {`{`, problemNotJSON},
		"duplicate name":      {`{` + using + `,"methodCalls":[],"methodCalls":[]}`, problemNotJSON},
		"invalid UTF-8":       {"{" + using + ",\"methodCalls\":[[\"Core/echo\",{\"a\":\"\xff\"},\"c\"]]}", problemNotJSON},
		"too deep":            {`{` + using + `,"methodCalls":[["Core/echo",{"a":` + strings.Repeat("[", 40) + strings.Repeat("]", 40) + `},"c"]]}`, problemNotJSON},
		"no Request":          {`[]`, problemNotRequest},
		"no calls":            {`{` + using + `}`, problemNotRequest},
		"a call of two":       {`{` + using + `,"methodCalls":[["Core/echo",{}]]}`, problemNotRequest},
		"arguments no object": {`{` + using + `,"methodCalls":[["Core/echo",[],"c"]]}`, problemNotRequest},
		"unknown capability":  {`{"using":["urn:ietf:params:jmap:mail"],"methodCalls":[]}`, problemUnknownCapability},
		"too many calls":      {`{` + using + `,"methodCalls":[` + strings.TrimSuffix(strings.Repeat(call+",", 17), ",") + `]}`, problemLimit},
	} {
		_, p := parseRequest([]byte(c.body))
		if got := ""; p != nil && p.Type != c.want || p == nil && got != c.want {
			t.Errorf("%s: %v, want %q", name, p, c.want)
		}
	}
}

func TestPointer(t *testing.T) {
	doc := jsontext.Value(`{"list":[{"id":"a","to":["x","y"]},{"id":"b","to":["z"]}],"a/b":{"~":1}}`)

	for path, want := range map[string]string{
		"": string(doc), "/list/0/id": `"a"`, "/list/*/id": `["a","b"]`, "/list/*/to": `["x","y","z"]`, "/a~1b/~0": "1",
		"/list/2": "", "/list/01": "", "/list/-1": "", "/none": "", "list": "", "/list/*/none": "",
	} {
		got, ok := pointer(doc, path)
		if ok != (want != "") || string(got) != want {
			t.Errorf("%q: %s %v, want %s", path, got, ok, want)
		}
	}
}

func TestOriginators(t *testing.T) {
	for name, c := range map[string]struct{ head, want string }{
		"plain":                  {"From: A <a@x.test>\r\n", "a@x.test|"},
		"folded, any case":       {"FROM:\r\n =?unknown?q?A?=\r\n <a@x.test>\r\nSender: s@x.test\r\n", "a@x.test|s@x.test"},
		"two authors":            {"From: a@x.test, b@x.test\r\nSender: s@x.test\r\n", "a@x.test,b@x.test|s@x.test"},
		"two without a sender":   {"From: a@x.test, b@x.test\r\n", ""},
		"no From":                {"Subject: x\r\n", ""},
		"two From fields":        {"From: a@x.test\r\nFrom: b@x.test\r\n", ""},
		"two Sender fields":      {"From: a@x.test\r\nSender: a@x.test\r\nSender: b@x.test\r\n", ""},
		"space before the colon": {"From: a@x.test\r\nFrom : b@x.test\r\n", ""},
		"line without a field":   {"From: a@x.test\r\nnonsense\r\n", ""},
	} {
		got := ""

		h, err := readHeaders([]byte(c.head + "\r\nFrom: body@x.test\r\n"))
		if err == nil {
			var o originators
			if o, err = originatorsOf(h); err == nil {
				got = strings.Join(o.from, ",") + "|" + o.sender
			}
		}

		if got != c.want || err != nil && err.Type != setInvalidEmail {
			t.Errorf("%s: %q %v, want %q", name, got, err, c.want)
		}
	}
}

func TestRelease(t *testing.T) {
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	p := func(k, v string) map[string]*string { return map[string]*string{k: &v} }

	for name, c := range map[string]struct {
		params map[string]*string
		most   time.Duration
		after  time.Duration
		until  string
		hold   string
		bad    bool
	}{
		"none":               {nil, time.Hour, 0, "", "", false},
		"for":                {p("HOLDFOR", "60"), time.Hour, time.Minute, "", "for;60", false},
		"for leading zeros":  {p("HOLDFOR", "00060"), time.Hour, time.Minute, "", "for;60", false},
		"lower case":         {p("holdfor", "3600"), time.Hour, time.Hour, "", "for;3600", false},
		"for too long":       {p("HOLDFOR", "3601"), time.Hour, 0, "", "", true},
		"for zero":           {p("HOLDFOR", "0"), time.Hour, 0, "", "", true},
		"for a sign":         {p("HOLDFOR", "+60"), time.Hour, 0, "", "", true},
		"until":              {p("HOLDUNTIL", "2026-01-02T03:05:05Z"), time.Hour, 0, "2026-01-02T03:05:05Z", "until;2026-01-02T03:05:05Z", false},
		"until the past":     {p("HOLDUNTIL", "2026-01-01T00:00:00Z"), time.Hour, 0, "2026-01-01T00:00:00Z", "until;2026-01-01T00:00:00Z", false},
		"until, with a zone": {p("HOLDUNTIL", "2026-01-02T05:04:04.2+02:00"), time.Hour, 0, "2026-01-02T03:04:05Z", "until;2026-01-02T03:04:05Z", false},
		"until the latest":   {p("HOLDUNTIL", "2026-01-02T04:04:05Z"), time.Hour, 0, "2026-01-02T04:04:05Z", "until;2026-01-02T04:04:05Z", false},
		"until too late":     {p("HOLDUNTIL", "2026-01-02T04:04:06Z"), time.Hour, 0, "", "", true},
		"switched off":       {p("HOLDFOR", "60"), 0, 0, "", "", true},
		"other":              {p("RET", "FULL"), time.Hour, 0, "", "", true},
		"no value":           {map[string]*string{"HOLDFOR": nil}, time.Hour, 0, "", "", true},
		"both":               {map[string]*string{"HOLDFOR": new("60"), "HOLDUNTIL": new("2026-01-02T03:05:05Z")}, time.Hour, 0, "", "", true},
	} {
		var until time.Time
		if c.until != "" {
			until, _ = time.Parse(time.RFC3339, c.until)
		}

		r, err := releaseOf(c.params, c.most, now)
		if (err != nil) != c.bad || r.hold != c.hold || r.after != c.after || !r.until.Equal(until) || !c.bad && !queuewire.ValidFutureRelease(r.hold) {
			t.Errorf("%s: %+v %v", name, r, err)
		}
	}
}

func TestIdentities(t *testing.T) { //nolint:gocyclo // one life of a list in order
	name := "Anna"
	ids := merge([]string{"Anna@x.test", "info@x.test"}, []*identity{
		{ID: baseIdentity("anna@x.test"), Email: "old@x.test", Name: name, MayDelete: true},
		{ID: "Iown", Email: "INFO@x.test", Name: "Info"},
		{ID: "Igone", Email: "gone@x.test"},
	})

	if len(ids.list) != 3 || ids.list[0].Name != name || ids.list[0].Email != "Anna@x.test" || ids.list[0].MayDelete || !ids.list[2].MayDelete || ids.find("Igone") != nil {
		t.Fatalf("merged: %+v", ids.list)
	}

	set := func(s string) object {
		var o object
		if err := json.Unmarshal([]byte(s), &o); err != nil {
			t.Fatal(err)
		}

		return o
	}

	before := ids.state()

	for name, err := range map[string]*setError{
		setForbiddenFrom + " foreign address": second(ids.create(set(`{"email":"eve@x.test"}`))),
		setInvalidProperties + " no address":  second(ids.create(set(`{"name":"x"}`))),
		setInvalidProperties + " new address": ids.update("Iown", set(`{"email":"anna@x.test"}`)),
		setInvalidProperties + " unknown":     ids.update("Iown", set(`{"x":1}`)),
		setInvalidProperties + " long name":   ids.update("Iown", set(`{"name":"`+strings.Repeat("x", 256)+`"}`)),
		setInvalidProperties + " bcc":         ids.update("Iown", set(`{"bcc":[{"email":"nobody"}]}`)),
		setNotFound + " gone":                 ids.update("Igone", set(`{"name":"x"}`)),
		setForbidden + " base":                ids.destroy(baseIdentity("info@x.test")),
	} {
		if want, _, _ := strings.Cut(name, " "); err == nil || err.Type != want {
			t.Errorf("%s: %v", name, err)
		}
	}

	if ids.state() != before {
		t.Error("a refused change changed the state")
	}

	if err := ids.destroy("Iown"); err != nil || ids.state() == before || ids.find("Iown") != nil {
		t.Errorf("destroy: %v", err)
	}

	// The order in which identities were added is not kept.
	for range 8 {
		if _, err := ids.create(set(`{"email":"info@x.test"}`)); err != nil {
			t.Fatal(err)
		}
	}

	if ids.state() != merge([]string{"Anna@x.test", "info@x.test"}, ids.record()).state() {
		t.Error("the state after a change is not the one read later")
	}

	// The record of a hidden identity stays.
	if !slices.ContainsFunc(ids.record(), func(i *identity) bool { return i.ID == "Igone" }) {
		t.Error("a hidden identity is lost")
	}
}

func second(_ *identity, err *setError) *setError { return err }

func TestOutcome(t *testing.T) {
	d := func(state string, rcpts ...int) delivery {
		return delivery{Recipients: rcpts, State: state, Reply: state}
	}

	for name, c := range map[string]struct {
		o     outcome
		want  string
		ended bool
	}{
		"no answer yet":       {outcome{}, deliveredQueued, false},
		"refused":             {outcome{Reply: "550 no"}, deliveredNo, true},
		"record gone":         {outcome{Unknown: true}, deliveredUnknown, true},
		"one of two known":    {outcome{Total: 2, Deliveries: map[int]delivery{0: d(deliveredYes, 0)}}, deliveredQueued, false},
		"delivered":           {outcome{Total: 1, Deliveries: map[int]delivery{0: d(deliveredYes, 0)}}, deliveredYes, true},
		"deferred":            {outcome{Total: 1, Deliveries: map[int]delivery{0: d(deliveredQueued, 0)}}, deliveredQueued, false},
		"another's is late":   {outcome{Total: 2, Deliveries: map[int]delivery{0: d(deliveredNo, 0), 1: d(deliveredQueued, 1)}}, deliveredNo, false},
		"yes and no":          {outcome{Total: 2, Deliveries: map[int]delivery{0: d(deliveredNo, 0), 1: d(deliveredYes, 0)}}, deliveredUnknown, true},
		"yes twice":           {outcome{Total: 2, Deliveries: map[int]delivery{0: d(deliveredYes, 0), 1: d(deliveredYes, 0)}}, deliveredYes, true},
		"no delivery at all":  {outcome{Total: 1, Deliveries: map[int]delivery{0: d(deliveredYes, 1)}}, deliveredUnknown, true},
		"gone while deferred": {outcome{Unknown: true, Total: 1, Deliveries: map[int]delivery{0: d(deliveredQueued, 0)}}, deliveredUnknown, true},
		"gone, one was known": {outcome{Unknown: true, Total: 2, Deliveries: map[int]delivery{0: d(deliveredYes, 0)}}, deliveredYes, true},
	} {
		if got := c.o.recipient(0, "Q"); got.Delivered != c.want || c.o.ended() != c.ended {
			t.Errorf("%s: %+v, ended %v", name, got, c.o.ended())
		}
	}
}

// TestFoldedHeader: a header of very many short lines takes no longer than any
// other of its size.
func TestFoldedHeader(t *testing.T) {
	const lines = 300000

	start := time.Now()

	h, err := readHeaders([]byte("X: a\r\n" + strings.Repeat("\tb\n", lines) + "Y: c\n d\n\nbody"))
	if err != nil || h["x"][0] != "a"+strings.Repeat(" b", lines) || h["y"][0] != "c d" {
		t.Errorf("%v, %d octets, %q", err, len(h["x"][0]), h["y"])
	}

	if took := time.Since(start); took > 5*time.Second {
		t.Errorf("it took %s", took)
	}
}

func TestRecipients(t *testing.T) {
	got, err := recipientsOf(headers{"to": {"Sales@x.test, sales@x.test"}, "cc": {"A <sales@X.test>"}})
	if err != nil || len(got) != 2 {
		t.Errorf("%v %v", got, err)
	}
}

func TestWireForm(t *testing.T) {
	for in, want := range map[string]string{"": "", "a\r\nb\r\n": "a\r\nb\r\n", "a\nb\r\nc": "a\r\nb\r\nc\r\n", "a\n\n": "a\r\n\r\n", "a\rb\r": "a\rb\r\n"} {
		if got := string(wireForm([]byte(in))); got != want {
			t.Errorf("%q: %q", in, got)
		}
	}
}

func TestLocalPart(t *testing.T) {
	for in, want := range map[string]string{
		"https://other.test/jmap/{accountId}?a={type}": "/jmap/{accountId}?a={type}", "/jmap/": "/jmap/",
		"https://other.test": "", "//other.test/x": "", "jmap/": "", "https://other.test//x": "", "/a b": "", "/a#b": "",
	} {
		got, ok := localPart(in)
		if ok != (want != "") || ok && got != want {
			t.Errorf("%q: %q %v", in, got, ok)
		}
	}
}

// Every method and error type is a metric label of its own.
func TestMetricLabel(t *testing.T) {
	seen := map[string]bool{}

	for name := range methods {
		seen[metrics.Value(metricLabel(name))] = true
	}

	if len(seen) != len(methods) || seen[metrics.Value("")] || !seen["email_submission.query_changes"] {
		t.Errorf("labels of the methods: %v", seen)
	}

	if got := metricLabel(errUnknownMethod); got != "unknown_method" || metrics.Value(got) != got {
		t.Errorf("label of an error type: %q", got)
	}
}
