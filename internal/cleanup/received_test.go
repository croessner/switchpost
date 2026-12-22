package cleanup

import (
	"strings"
	"testing"

	"github.com/croessner/switchpost/internal/ipc/cleanupwire"
)

// TestHeaderScannerUTF8 (M3.6 WP-3b): only field and
// continuation lines mark the header section as UTF-8, also when the
// content arrives split; a first body line without a separator does not.
func TestHeaderScannerUTF8(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want bool
	}{
		{"Subject: Gr\u00fc\u00dfe\r\n\r\nbody\r\n", true},
		{"Subject: a\r\n \u00fc continued\r\n\r\nbody\r\n", true},
		{"Gr\u00fc\u00dfe\r\nbody\r\n", false},
		{"Subject: a\r\nGr\u00fc\u00dfe no colon\r\n", false},
		{"Subject: a\r\n\r\nGr\u00fc\u00dfe\r\n", false},
	} {
		for split := 1; split < len(tc.in); split++ {
			h := newHeaderScanner(0, cleanupwire.DefaultParse)
			h.scan([]byte(tc.in[:split]))
			h.scan([]byte(tc.in[split:]))

			if h.eight != tc.want {
				t.Fatalf("%q split %d: eight %v", tc.in, split, h.eight)
			}
		}
	}
}

// TestHeaderScannerHops counts the outer Received fields in any case, a
// folded field once, and none from the body or an attached message (RFC
// 5321 §6.3): the bound passes with exactly that many and refuses one more.
func TestHeaderScannerHops(t *testing.T) {
	received := func(n int) string {
		return strings.Repeat("Received: from a\r\n\tby b; Mon, 21 Dec 2026 10:00:00 +0000\r\n", n)
	}
	attached := "Content-Type: message/rfc822\r\n\r\n" + received(5) + "Subject: inner\r\n\r\nx\r\n"

	for _, tc := range []struct {
		name string
		in   string
		hops bool
	}{
		{"99", received(99) + "Subject: s\r\n\r\nbody\r\n", false},
		{"100", received(100) + "Subject: s\r\n\r\nbody\r\n", false},
		{"101", received(101) + "Subject: s\r\n\r\nbody\r\n", true},
		{"case", received(100) + "rECEIVED: from c\r\n\r\nbody\r\n", true},
		{"attached", received(100) + attached, false},
		{"body", received(100) + "\r\n" + received(10), false},
		{"other name", received(100) + "Received-SPF: pass\r\nX-Received: x\r\n\r\nbody\r\n", false},
		{"obsolete space", "Received : from c\r\n" + received(100) + "\r\nbody\r\n", true},
		{"obsolete tab", received(100) + "Received\t: from c\r\n\r\nbody\r\n", true},
		{"space in name", "Rece ived: x\r\n" + received(101) + "\r\nbody\r\n", false},
	} {
		for _, split := range []int{1, 7, len(tc.in) / 2} {
			h := newHeaderScanner(100, cleanupwire.DefaultParse)
			ok := h.scan([]byte(tc.in[:split])) && h.scan([]byte(tc.in[split:]))

			if h.hops != tc.hops || ok == tc.hops {
				t.Fatalf("%s split %d: hops %v ok %v", tc.name, split, h.hops, ok)
			}
		}
	}

	if h := newHeaderScanner(0, cleanupwire.DefaultParse); !h.scan([]byte(received(500)+"\r\n")) || h.hops {
		t.Fatal("no bound refused")
	}
}
