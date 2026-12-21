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
