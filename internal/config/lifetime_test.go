package config

import (
	"strings"
	"testing"
)

// Lifetime acceptance (ARCHITECTURE §5 "Lifetime acceptance tests", the
// job parts, M2.3): 120 hours by default, an explicit value applies, zero
// and negative durations are refused. A changed value reaches only new
// mail: each recipient's lifetime is stored at acceptance (storetest
// "a changed lifetime reaches only new mail").
func TestQueueLifetime(t *testing.T) {
	g := mustCompile(t, readFixture(t, "valid.yaml"))
	if got := g.model.Instances["mx.Kunde.example"].Retry.MaxAge.Std().String(); got != "120h0m0s" {
		t.Fatalf("default lifetime %s", got)
	}

	g = mustCompile(t, validWith(t, `      queue.initial_interval: "1m"`, "      queue.initial_interval: \"1m\"\n      queue.max_age: \"192h\""))
	if got := g.model.Instances["mx.Kunde.example"].Retry.MaxAge.Std().String(); got != "192h0m0s" {
		t.Fatalf("explicit lifetime %s", got)
	}

	for _, v := range []string{`"0s"`, `"-1h"`} {
		_, diags := compileString(validWith(t, `      queue.initial_interval: "1m"`, "      queue.initial_interval: \"1m\"\n      queue.max_age: "+v))
		if !hasDiag(diags, CodeOutOfRange, "queue.max_age") && !hasDiag(diags, CodeInvalidValue, "queue.max_age") {
			t.Fatalf("lifetime %s accepted: %v", v, diags)
		}
	}
}

// TestDSNLifetime (ARCHITECTURE §5 "Lifetime acceptance tests", the DSN
// parts, M3.5 WP-4): without queue.dsn_max_age a generated report
// inherits queue.max_age (zero here); an explicit override applies; zero
// and negative durations are refused.
func TestDSNLifetime(t *testing.T) {
	g := mustCompile(t, readFixture(t, "valid.yaml"))
	if got := g.model.Instances["mx.Kunde.example"].Retry.DSNMaxAge.Std(); got != 0 {
		t.Fatalf("default DSN lifetime %s", got)
	}

	g = mustCompile(t, validWith(t, `      queue.initial_interval: "1m"`, "      queue.initial_interval: \"1m\"\n      queue.dsn_max_age: \"72h\""))
	if got := g.model.Instances["mx.Kunde.example"].Retry.DSNMaxAge.Std().String(); got != "72h0m0s" {
		t.Fatalf("explicit DSN lifetime %s", got)
	}

	for _, v := range []string{`"0s"`, `"-1h"`} {
		_, diags := compileString(validWith(t, `      queue.initial_interval: "1m"`, "      queue.initial_interval: \"1m\"\n      queue.dsn_max_age: "+v))
		if !hasDiag(diags, CodeOutOfRange, "queue.dsn_max_age") && !hasDiag(diags, CodeInvalidValue, "queue.dsn_max_age") {
			t.Fatalf("DSN lifetime %s accepted: %v", v, diags)
		}
	}
}

// TestFailureReportReturn (M3.5 WP-5a): dsn.failure_report defaults to
// headers within 1 MiB, takes full and a limit, and refuses another
// return value and a limit outside 1 to 16 MiB.
func TestFailureReportReturn(t *testing.T) {
	const anchor = `    core.hostname: "mx.example.test"`

	g := mustCompile(t, readFixture(t, "valid.yaml"))
	if got := g.model.Instances["mx.Kunde.example"].FailureReport; got.DefaultReturn != "headers" || got.MaxFullMessageBytes != 1<<20 {
		t.Fatalf("defaults %+v", got)
	}

	g = mustCompile(t, validWith(t, anchor, anchor+"\n    dsn.failure_report:\n      dsn.default_return: full\n      dsn.max_full_message_bytes: 5242880"))
	if got := g.model.Instances["mx.Kunde.example"].FailureReport; got.DefaultReturn != "full" || got.MaxFullMessageBytes != 5<<20 {
		t.Fatalf("explicit %+v", got)
	}

	for _, tc := range []struct{ field, value string }{
		{"dsn.default_return", "body"}, {"dsn.max_full_message_bytes", "0"}, {"dsn.max_full_message_bytes", "16777217"},
	} {
		_, diags := compileString(validWith(t, anchor, anchor+"\n    dsn.failure_report:\n      "+tc.field+": "+tc.value))
		if !hasDiag(diags, CodeOutOfRange, tc.field) && !hasDiag(diags, CodeInvalidValue, tc.field) {
			t.Fatalf("%s %s accepted: %v", tc.field, tc.value, diags)
		}
	}
}

// TestSoftBounce (M3.5 WP-6b): core.soft_bounce defaults to off, is a
// boolean and reaches both roles that apply it.
func TestSoftBounce(t *testing.T) {
	const anchor = `    core.hostname: "mx.example.test"`

	g := mustCompile(t, readFixture(t, "valid.yaml"))
	if g.model.Instances["mx.Kunde.example"].SoftBounce {
		t.Fatal("soft bounce on by default")
	}

	g = mustCompile(t, validWith(t, anchor, anchor+"\n    core.soft_bounce: true"))
	if !g.model.Instances["mx.Kunde.example"].SoftBounce {
		t.Fatal("core.soft_bounce: true ignored")
	}

	for _, role := range []string{"receive", "queue"} {
		if !g.View(role).Instances["mx.Kunde.example"].SoftBounce {
			t.Fatalf("%s view lacks soft bounce", role)
		}
	}

	if g.View("deliver").Instances["mx.Kunde.example"].SoftBounce {
		t.Fatal("deliver view has soft bounce")
	}

	if _, diags := compileString(validWith(t, anchor, anchor+"\n    core.soft_bounce: maybe")); len(diags) == 0 {
		t.Fatal("a non-boolean soft bounce was accepted")
	}
}

// TestDSNTemplates (M3.5 WP-5b): a template reference must name a
// dsn.templates entry, and its texts use known placeholders only, the
// subject report-wide ones, without control characters or stray braces.
func TestDSNTemplates(t *testing.T) {
	const anchor = `    core.hostname: "mx.example.test"`

	tmpl := func(subject, body string) string {
		return validWith(t, anchor, anchor+"\n    dsn.template_ref: kunde") + "dsn.templates:\n  kunde:\n    dsn.failure:\n      dsn.subject: " + subject + "\n      dsn.body: " + body + "\n"
	}

	g := mustCompile(t, tmpl(`"Zustellung fehlgeschlagen {queue_id}"`, `"An {recipient}: {reason} ({status_code})\nReferenz: {queue_id}"`))
	in := g.model.Instances["mx.Kunde.example"]

	if in.TemplateRef != "kunde" || g.model.DSNTemplates["kunde"].Failure.Body != "An {recipient}: {reason} ({status_code})\nReferenz: {queue_id}" {
		t.Fatalf("template %q %+v", in.TemplateRef, g.model.DSNTemplates)
	}

	_, diags := compileString(validWith(t, anchor, anchor+"\n    dsn.template_ref: fehlt"))
	if !hasDiag(diags, CodeUnknownReference, "dsn.template_ref") {
		t.Fatalf("unknown reference accepted: %v", diags)
	}

	for _, tc := range []struct{ name, subject, body, field string }{
		{"recipient in the subject", `"An {recipient}"`, `"x"`, "dsn.subject"},
		{"unknown placeholder", `"x"`, `"{sender}"`, "dsn.body"},
		{"stray brace", `"x"`, `"a } b"`, "dsn.body"},
		{"open brace", `"x {queue_id"`, `"x"`, "dsn.subject"},
		{"carriage return", `"x"`, `"a\rb"`, "dsn.body"},
		{"tab in the subject", `"a\tb"`, `"x"`, "dsn.subject"},
		{"overlong line", `"x"`, `"` + strings.Repeat("y", 501) + `"`, "dsn.body"},
	} {
		_, diags := compileString(tmpl(tc.subject, tc.body))
		if !hasDiag(diags, CodeInvalidValue, tc.field) {
			t.Errorf("%s accepted: %v", tc.name, diags)
		}
	}
}

// TestValidDSNText checks the placeholder scanner directly.
func TestValidDSNText(t *testing.T) {
	for _, tc := range []struct {
		s       string
		subject bool
		want    bool
	}{
		{"{queue_id}", true, true}, {"{status_code}", true, false}, {"a\nb", true, false},
		{"{recipient}{reason}{status_code}{queue_id}", false, true}, {"{}", false, false},
		{"{a", false, false}, {"a}", false, false}, {"\xff", false, false}, {"ok", false, true},
	} {
		if ValidDSNText(tc.s, tc.subject) != tc.want {
			t.Errorf("ValidDSNText(%q, %v) = %v", tc.s, tc.subject, !tc.want)
		}
	}
}
