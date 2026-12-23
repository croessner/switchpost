package receive

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/lookup"
	"github.com/croessner/switchpost/internal/testlog"
)

// headerReplies runs the stage of ic on a header section and returns the
// reply code, 0 for none.
func headerReplies(t *testing.T, ic config.Instance, maps map[string]lookup.Map) (func(sessionFacts, string) int, *testlog.Buffer) {
	t.Helper()

	r, logs := testRules(t, nil)
	r.headerRules = nil
	compileHeaders(r, ic, &lookups{maps: maps})

	return func(f sessionFacts, section string) int {
		var s headerScan

		s.write([]byte(section + "\r\nbody\r\n"))

		rp, _ := r.headers(t.Context(), f, &s)

		return rp.Code
	}, logs
}

// TestHeaderPattern (ARCHITECTURE "Static patterns and field counts at the
// end of the headers"): each field is judged by itself, in its view, and
// the exception must fit the same field.
func TestHeaderPattern(t *testing.T) {
	rule := func(m config.HeaderMatch, mode string) config.Instance {
		m.Name = "subject"

		return config.Instance{EndOfHeadersRules: []config.HeaderRule{{ID: "ticket", Mode: mode, Action: "reject", When: config.HeaderCondition{Matches: m, Count: noCount}}}}
	}

	ticket := config.HeaderMatch{View: "decoded", Pattern: `(?i)^Ticket:`, Unless: `(?i)^Ticket:\s*[0-9]+`}

	for name, tc := range map[string]struct {
		match   config.HeaderMatch
		section string
		want    int
	}{
		"without number":      {ticket, "Subject: Ticket: R\r\n", 550},
		"with number":         {ticket, "Subject: ticket: 42\r\n", 0},
		"no subject":          {ticket, "From: a@x.test\r\n", 0},
		"one of two":          {ticket, "Subject: Ticket: 42\r\nSUBJECT : Ticket: R\r\n", 550},
		"folded":              {ticket, "Subject:\r\n Ticket:\r\n\tR\r\n", 550},
		"folded number":       {ticket, "Subject: Ticket:\r\n 42\r\n", 0},
		"encoded":             {ticket, "Subject: =?utf-8?B?VGlja2V0OiBSw7xja2ZyYWdl?=\r\n", 550},
		"encoded, unfolded":   {config.HeaderMatch{View: "unfolded", Pattern: `^Ticket`}, "Subject: =?utf-8?B?VGlja2V0OiBSw7xja2ZyYWdl?=\r\n", 0},
		"unknown charset":     {config.HeaderMatch{View: "decoded", Pattern: `^=\?x-none\?Q\?a\?= Ticket$`}, "Subject: =?x-none?Q?a?= =?utf-8?Q?Ticket?=\r\n", 550},
		"raw":                 {config.HeaderMatch{View: "raw", Pattern: "^ Ticket\r\n x$"}, "Subject: Ticket\r\n x\r\n", 550},
		"another field":       {ticket, "X-Subject: Ticket: R\r\n", 0},
		"in the body":         {ticket, "From: a@x.test\r\n\r\nSubject: Ticket: R\r\n", 0},
		"over the bound":      {ticket, "Subject: " + strings.Repeat("x", maxHeaderValue) + "\r\n", 552},
		"other field too big": {ticket, "X-Big: " + strings.Repeat("x", maxHeaderValue) + "\r\n", 0},
	} {
		run, _ := headerReplies(t, rule(tc.match, "enforce"), nil)
		if got := run(sessionFacts{listener: "mx"}, tc.section); got != tc.want {
			t.Errorf("%s: %d, want %d", name, got, tc.want)
		}
	}

	run, logs := headerReplies(t, rule(ticket, "observe"), nil)
	if got := run(sessionFacts{listener: "mx"}, "Subject: Ticket: R\r\n"); got != 0 || !strings.Contains(logs.String(), "header rule observed") || strings.Contains(logs.String(), "Ticket") {
		t.Errorf("observed: %d\n%s", got, logs)
	}
}

var noCount = config.HeaderCount{Equal: -1, NotEqual: -1, GreaterThan: -1}

func TestHeaderCountAndConditions(t *testing.T) {
	when := func(w config.HeaderCondition) config.Instance {
		if w.Count.Name == "" {
			w.Count = noCount
		}

		return config.Instance{EndOfHeadersRules: []config.HeaderRule{{Mode: "enforce", Action: "reject", When: w}}}
	}
	one := config.HeaderCount{Name: "From", Equal: -1, NotEqual: 1, GreaterThan: -1}
	net := netip.MustParseAddr("192.0.2.7")

	for name, tc := range map[string]struct {
		cond    config.HeaderCondition
		facts   sessionFacts
		section string
		want    int
	}{
		"no From":         {config.HeaderCondition{Count: one}, sessionFacts{}, "To: a@x.test\r\n", 550},
		"one From":        {config.HeaderCondition{Count: one}, sessionFacts{}, "From: a@x.test,\r\n b@x.test\r\n", 0},
		"two From":        {config.HeaderCondition{Count: one}, sessionFacts{}, "From: a@x.test\r\nfrom: b@x.test\r\n", 550},
		"more than two":   {config.HeaderCondition{Count: config.HeaderCount{Name: "X", Equal: -1, NotEqual: -1, GreaterThan: 2}}, sessionFacts{}, "X: 1\r\nX: 2\r\n", 0},
		"exactly two":     {config.HeaderCondition{Count: config.HeaderCount{Name: "X", Equal: 2, NotEqual: -1, GreaterThan: -1}}, sessionFacts{}, "X: 1\r\nX: 2\r\n", 550},
		"other listener":  {config.HeaderCondition{Listeners: []string{"mx"}}, sessionFacts{listener: "s"}, "", 0},
		"listener":        {config.HeaderCondition{Listeners: []string{"mx"}}, sessionFacts{listener: "mx"}, "", 550},
		"client":          {config.HeaderCondition{ClientIPs: []string{"192.0.2.0/24"}}, sessionFacts{client: net}, "", 550},
		"excluded client": {config.HeaderCondition{ClientIPsNot: []string{"192.0.2.0/24"}}, sessionFacts{client: net}, "", 0},
		"login needed":    {config.HeaderCondition{Authenticated: true}, sessionFacts{}, "", 0},
		"null sender":     {config.HeaderCondition{SenderIsNull: true}, sessionFacts{nullSender: true}, "", 550},
		"named sender":    {config.HeaderCondition{SenderIsNull: true}, sessionFacts{}, "", 0},
		"both must hold":  {config.HeaderCondition{SenderIsNull: true, Count: one}, sessionFacts{nullSender: true}, "From: a@x.test\r\n", 0},
	} {
		run, _ := headerReplies(t, when(tc.cond), nil)
		if got := run(tc.facts, tc.section); got != tc.want {
			t.Errorf("%s: %d, want %d", name, got, tc.want)
		}
	}
}

// TestHeaderAccess: an access map judges every author, a refusal wins over
// a failure, a malformed From does not pass, and the default reject needs a
// permit.
func TestHeaderAccess(t *testing.T) {
	ic := config.Instance{
		EndOfHeadersRules: []config.HeaderRule{{Mode: "enforce", Use: "access_map", MapRef: "authors", Key: "header.from.address"}},
		Maps:              map[string]config.LookupMap{"authors": {ConnectionRef: "c"}},
	}
	maps := map[string]lookup.Map{"authors": lookup.Static{
		"bad@x.test": {"REJECT"}, "y.test": {"REJECT"}, "ok@x.test": {"OK"}, "fine@x.test": {"PERMIT"}, "later@x.test": {"DEFER"}, "tag@x.test": {"PREPEND X-A: b"}, "odd@x.test": {"MAYBE"},
	}}

	for _, deny := range []bool{false, true} {
		if ic.EndOfHeadersDefault = "permit"; deny {
			ic.EndOfHeadersDefault = "reject"
		}

		run, _ := headerReplies(t, ic, maps)

		for from, want := range map[string][2]int{
			"ok@x.test": {0, 0}, "ok@x.test, fine@x.test": {0, 0}, "ok@x.test, other@x.test": {0, 550}, "other@x.test": {0, 550},
			"bad@x.test": {550, 550}, "any@Y.test": {550, 550}, "later@x.test": {451, 451}, "later@x.test, bad@x.test": {550, 550},
			"tag@x.test": {451, 451}, "odd@x.test": {451, 451}, "": {550, 550}, "broken <": {550, 550},
		} {
			w := want[0]
			if deny {
				w = want[1]
			}

			if got := run(sessionFacts{listener: "mx"}, "From: "+from+"\r\n"); got != w {
				t.Errorf("deny %v, %q: %d, want %d", deny, from, got, w)
			}
		}
	}
}
