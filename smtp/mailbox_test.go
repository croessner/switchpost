package smtp

import "testing"

// TestParseMailbox: a bare mailbox only (RFC 5321 §4.1.2).
func TestParseMailbox(t *testing.T) {
	for s, ok := range map[string]bool{"a@b.test": true, "\"x y\"@b.test": true, "a@[192.0.2.1]": true, "": false, "a": false, "<a@b>": false, "@x:a@b.test": false, "a@b.test extra": false, "Postmaster": false, "a@": false, "a b@c.test": false} {
		if _, err := ParseMailbox(s); (err == nil) != ok {
			t.Errorf("%q: %v", s, err)
		}
	}
}
