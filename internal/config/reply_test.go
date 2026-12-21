package config

import "testing"

// TestRejectPolicy (M3.5 WP-6c): one entry per reason with a valid
// disposition; a wildcard, an unknown key, a reason whose check this build
// lacks and a second entry are refused. The disclosure mode defaults to
// generic.
func TestRejectPolicy(t *testing.T) {
	const anchor = `    core.hostname: "mx.example.test"`

	g := mustCompile(t, readFixture(t, "valid.yaml"))
	if ic := g.model.Instances["mx.Kunde.example"]; ic.UnknownRecipientReply != "generic" || len(ic.RejectPolicy) != 0 {
		t.Fatalf("defaults %q %v", ic.UnknownRecipientReply, ic.RejectPolicy)
	}

	entry := func(key, disposition string) string {
		return "\n      - smtpd.reply_key: " + key + "\n        smtpd.disposition: " + disposition
	}

	g = mustCompile(t, validWith(t, anchor, anchor+"\n    smtpd.unknown_recipient_reply: address\n    smtpd.reject_policy:"+entry("rcpt.unknown", "temporary")+entry("rcpt.relay_denied", "permanent")))
	if ic := g.model.Instances["mx.Kunde.example"]; ic.UnknownRecipientReply != "address" || len(ic.RejectPolicy) != 2 || ic.RejectPolicy[0].Disposition != "temporary" {
		t.Fatalf("explicit %+v", ic.RejectPolicy)
	}

	for name, tc := range map[string]struct {
		yaml string
		code Code
	}{
		"wildcard":        {"\n    smtpd.reject_policy:" + entry(`"*"`, "temporary"), CodeInvalidValue},
		"unknown key":     {"\n    smtpd.reject_policy:" + entry("rcpt.lookup_unavailable", "permanent"), CodeInvalidValue},
		"not implemented": {"\n    smtpd.reject_policy:" + entry("connect.dnsbl_listed", "permanent"), CodeValueNotImplemented},
		"disposition":     {"\n    smtpd.reject_policy:" + entry("rcpt.unknown", "accept"), CodeInvalidValue},
		"missing":         {"\n    smtpd.reject_policy:\n      - smtpd.reply_key: rcpt.unknown", CodeRequired},
		"duplicate":       {"\n    smtpd.reject_policy:" + entry("rcpt.unknown", "temporary") + entry("rcpt.unknown", "permanent"), CodeConflict},
		"mode":            {"\n    smtpd.unknown_recipient_reply: verbose", CodeInvalidValue},
	} {
		_, diags := compileString(validWith(t, anchor, anchor+tc.yaml))

		found := false
		for _, d := range diags {
			found = found || d.Code == tc.code
		}

		if !found {
			t.Errorf("%s: %v, want %s", name, diags, tc.code)
		}
	}
}

// TestRejectFooters (M3.5 WP-6c2): one entry per key, one wildcard, only
// eligible keys, and one line of printable ASCII with known placeholders.
func TestRejectFooters(t *testing.T) {
	const anchor = `    core.hostname: "mx.example.test"`

	entry := func(key, text string) string {
		return "\n      - smtpd.reply_key: " + key + "\n        smtpd.text: " + text
	}

	g := mustCompile(t, validWith(t, anchor, anchor+"\n    smtpd.reject_footers:"+entry(`"*"`, `"Reference {session_id}"`)+entry("rcpt.unknown", `"Ask {server_name} at {timestamp_utc}"`)))
	if f := g.model.Instances["mx.Kunde.example"].RejectFooters; len(f) != 2 || f[1].ReplyKey != "rcpt.unknown" {
		t.Fatalf("footers %+v", f)
	}

	for name, tc := range map[string]struct {
		yaml string
		code Code
	}{
		"second wildcard": {entry(`"*"`, "a") + entry(`"*"`, "b"), CodeConflict},
		"duplicate key":   {entry("rcpt.denied", "a") + entry("rcpt.denied", "b"), CodeConflict},
		"ineligible key":  {entry("auth.invalid", "a"), CodeInvalidValue},
		"empty text":      {entry("rcpt.denied", `" "`), CodeInvalidValue},
		"placeholder":     {entry("rcpt.denied", `"{recipient}"`), CodeInvalidValue},
		"open brace":      {entry("rcpt.denied", `"{session_id"`), CodeInvalidValue},
		"stray brace":     {entry("rcpt.denied", `"a}b"`), CodeInvalidValue},
		"line break":      {entry("rcpt.denied", `"a\nb"`), CodeInvalidValue},
		"non-ASCII":       {entry("rcpt.denied", `"Grüße"`), CodeInvalidValue},
		"missing text":    {"\n      - smtpd.reply_key: rcpt.denied", CodeRequired},
		"queue_id":        {entry("rcpt.denied", `"Queue {queue_id}"`), CodeValueNotImplemented},
	} {
		_, diags := compileString(validWith(t, anchor, anchor+"\n    smtpd.reject_footers:"+tc.yaml))

		found := false
		for _, d := range diags {
			found = found || d.Code == tc.code
		}

		if !found {
			t.Errorf("%s: %v, want %s", name, diags, tc.code)
		}
	}
}
