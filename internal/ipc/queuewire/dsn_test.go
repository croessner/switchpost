package queuewire

import (
	"strings"
	"testing"
)

// TestDSNHelpers (M3.5 WP-1): stored RET and ENVID, NOTIFY and ORCPT
// syntax, and the NOTIFY of a split alias's branches.
func TestDSNHelpers(t *testing.T) {
	for _, ok := range [][2]string{{"", ""}, {"FULL", ""}, {"HDRS", "QQ+2B1"}} {
		if !ValidDSN(ok[0], ok[1]) {
			t.Errorf("refused %v", ok)
		}
	}

	for _, bad := range [][2]string{{"hdrs", ""}, {"", "a b"}, {"", "a+0A"}, {"", "a+2b"}} {
		if ValidDSN(bad[0], bad[1]) {
			t.Errorf("accepted %v", bad)
		}
	}

	for in, want := range map[string]string{"": "", "SUCCESS": "NEVER", "success,delay": "DELAY", "FAILURE,DELAY": "FAILURE,DELAY", "NEVER": "NEVER"} {
		if got := WithoutSuccess(in); got != want {
			t.Errorf("WithoutSuccess(%q) = %q", in, got)
		}
	}
}

// TestDSNSyntax covers the stored NOTIFY and ORCPT checks.
func TestDSNSyntax(t *testing.T) {
	if !validNotify("") || !validNotify("never") || validNotify("NEVER,DELAY") || validNotify("DELAY,DELAY") || validNotify("MAYBE") {
		t.Error("validNotify")
	}

	for v, want := range map[string]bool{
		"": true, "rfc822;a+2Bb@x": true, "utf-8;a+C3+A4@x": true, "rfc822;a+2B09b@x": true,
		"rfc822": false, "rfc 822;a@x": false, "rfc822;a=b": false, "rfc822;a+09b@x": false, "utf-8;a+C3@x": false,
		"rfc822;a+C3+A4@x": false, "rfc\r\n822;a@x": false, "r\xc3\xa4;a@x": false, "utf-8;" + strings.Repeat("\\", 170) + "+C3+A4@x": false,
	} {
		if validORCPT(v) != want {
			t.Errorf("validORCPT(%.30q) = %v", v, !want)
		}
	}
}
