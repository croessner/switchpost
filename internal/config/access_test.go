package config

import (
	"strings"
	"testing"
)

// TestAccessPrepend: a PREPEND value carries one header field of
// printable ASCII; a missing colon, a control character, a space in the
// name or an overlong field is not an access action.
func TestAccessPrepend(t *testing.T) {
	for v, want := range map[string]string{
		"PREPEND X-Account: u-1":                    "X-Account: u-1",
		"prepend X-A:\tv":                           "X-A:\tv",
		"PREPEND X-Empty:":                          "X-Empty:",
		"PREPEND no colon":                          "",
		"PREPEND X A: v":                            "",
		"PREPEND : v":                               "",
		"PREPEND X-A: v\r\nBcc: x@y.z":              "",
		"PREPEND X-A: \x7f":                         "",
		"PREPEND X-A: " + strings.Repeat("v", 1000): "",
		"PREPEND from: x@example.test":              "",
		"PREPEND Sender: x@example.test":            "",
		"PREPEND Resent-From: x":                    "",
		"PREPEND RESENT-SENDER: x":                  "",
		"PREPEND Reply-To: x@example.test":          "Reply-To: x@example.test",
		"REJECT X-A: v":                             "",
	} {
		got, ok := AccessPrepend(v)
		if got != want || ok != (want != "") {
			t.Errorf("%q: %q %v", v, got, ok)
		}

		if action, ok := AccessAction(v); strings.HasPrefix(strings.ToUpper(v), "PREPEND") && (action != "prepend" || ok != (want != "")) {
			t.Errorf("%q: action %q %v", v, action, ok)
		}
	}
}

// TestAccessReplyCode: a Postfix reply code acts by its class, 4NN defers
// and 5NN rejects; anything else that looks like one is not an action.
func TestAccessReplyCode(t *testing.T) {
	for v, want := range map[string]string{
		"452 4.2.2 over quota": "defer", "450": "defer", "554 5.7.1 no": "reject", "550": "reject",
		"250 ok": "", "45x later": "", "4500 x": "", "45": "", "650 x": "",
	} {
		got, ok := AccessAction(v)
		if got != want || ok != (want != "") {
			t.Errorf("%q: %q %v, want %q", v, got, ok, want)
		}
	}
}

// TestRestrictionClasses: a class names one access action; a name that is
// an action, contains other characters or a class with text, PREPEND or
// no action is refused.
func TestRestrictionClasses(t *testing.T) {
	const anchor = `    core.hostname: "mx.example.test"`

	g := mustCompile(t, validWith(t, anchor, anchor+"\n    smtpd.restriction_classes:\n      enforce_tls_encryption: REJECT_PLAINTEXT_SESSION\n      trusted: OK"))

	// A static or regexp access map may name a class, also as a list
	// member and for account_access; an unknown name stays refused.
	local := "\n    smtpd.restriction_classes: {enforce_tls_encryption: REJECT_PLAINTEXT_SESSION}" +
		"\n    lookup.maps:\n      acc: {lookup.type: static, lookup.entries: {\"a@example.test\": [enforce_tls_encryption]}}" +
		"\n      pat:\n        lookup.type: regexp\n        lookup.patterns:\n          - {lookup.pattern: '^b@', lookup.values: [enforce_tls_encryption]}" +
		"\n      accounts: {lookup.type: static, lookup.entries: {u-1: [enforce_tls_encryption]}}" +
		"\n      both: {lookup.type: list, lookup.maps_ref: [acc, pat]}" +
		"\n    smtpd.rcpt_rules:\n      - {smtpd.use: access_map, smtpd.map_ref: both}\n      - {smtpd.use: account_access, smtpd.map_ref: accounts}"
	mustCompile(t, validWith(t, anchor, anchor+local))

	if _, diags := compileString(validWith(t, anchor, anchor+strings.Replace(local, "[enforce_tls_encryption]}}", "[unknown_class]}}", 1))); len(diags) == 0 {
		t.Error("an unknown class name passed")
	}

	if c := g.model.Instances["mx.Kunde.example"].RestrictionClasses; c["enforce_tls_encryption"] != "REJECT_PLAINTEXT_SESSION" || c["trusted"] != "OK" {
		t.Fatalf("classes %+v", c)
	}

	for name, yaml := range map[string]string{
		"action as name": "REJECT: OK",
		"code as name":   `"450": OK`,
		"space in name":  `"a b": OK`,
		"text":           "c: REJECT gone",
		"prepend":        `c: "PREPEND X-A: b"`,
		"no action":      "c: MAYBE",
	} {
		_, diags := compileString(validWith(t, anchor, anchor+"\n    smtpd.restriction_classes:\n      "+yaml))

		found := false
		for _, d := range diags {
			found = found || d.Code == CodeInvalidValue
		}

		if !found {
			t.Errorf("%s: %v, want %s", name, diags, CodeInvalidValue)
		}
	}
}
