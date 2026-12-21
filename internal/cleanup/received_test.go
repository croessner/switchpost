package cleanup

import "testing"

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
			h := newHeaderScanner()
			h.scan([]byte(tc.in[:split]))
			h.scan([]byte(tc.in[split:]))

			if h.eight != tc.want {
				t.Fatalf("%q split %d: eight %v", tc.in, split, h.eight)
			}
		}
	}
}
