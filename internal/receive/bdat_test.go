//go:build unix

package receive

import (
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/croessner/switchpost/internal/config"
)

// TestReceiveBdat (RFC 3030, M11.1): a listener offers CHUNKING only where
// smtpd.extensions lists it; a message in chunks is stored as with DATA; the
// limits and rules count across chunk boundaries and answer at the chunk
// that ends the matter; a client that leaves between chunks queues nothing.
func TestReceiveBdat(t *testing.T) {
	addr, _ := pipeline(t)

	plain := dial(t, addr)
	if r := plain.ehlo(); strings.Contains(r, "CHUNKING") {
		t.Errorf("CHUNKING offered by default: %q", r)
	}

	addrs, st := pipelineWith(t, func(ic *config.Instance) {
		ic.Extensions = []string{"SIZE", "PIPELINING", "ENHANCEDSTATUSCODES", "8BITMIME", "CHUNKING"}
		l := &ic.Limits
		l.MaxHeaderBytes, l.MaxHeaderFields, l.MaxMIMEDepth, l.MaxMIMEParts, l.MaxMIMEBoundary, l.MaxReceivedHeaders = 1<<20, 10, 5, 100, 70, 3
		ic.EndOfHeadersRules = []config.HeaderRule{{ID: "no", Mode: "enforce", When: config.HeaderCondition{Matches: config.HeaderMatch{Name: "Subject", View: "decoded", Pattern: "^refuse$"}}, Action: "reject"}}
	}, nil)

	c := dial(t, addrs["mx"])
	if r := c.ehlo(); !strings.Contains(r, "CHUNKING") {
		t.Fatalf("CHUNKING not offered: %q", r)
	}

	// send returns the code of every chunk's reply.
	send := func(parts ...string) []string {
		t.Helper()
		expect(t, c.cmd("MAIL FROM:<a@example.org>"), "250 ")
		expect(t, c.cmd("RCPT TO:<user@example.test>"), "250 ")

		var out []string

		for i, p := range parts {
			last := ""
			if i == len(parts)-1 {
				last = " LAST"
			}

			if _, err := c.c.Write([]byte("BDAT " + strconv.Itoa(len(p)) + last + "\r\n" + p)); err != nil {
				t.Fatal(err)
			}

			out = append(out, c.reply())
		}

		return out
	}

	class := func(replies []string) []string {
		out := make([]string, len(replies))
		for i, r := range replies {
			out[i], _, _ = strings.Cut(r, " ")
		}

		return out
	}

	got := send("Subject: a\r", "\n folded\r\nX-Y: z\r\n\r", "\n.\r\nbody\r\n..x")
	if !slices.Equal(class(got), []string{"250", "250", "250"}) {
		t.Fatalf("message in chunks: %q", got)
	}

	if b := readContent(t, st, strings.TrimPrefix(got[2], "250 2.0.0 Queued as ")); !strings.HasSuffix(b, "\r\nSubject: a\r\n folded\r\nX-Y: z\r\n\r\n.\r\nbody\r\n..x\r\n") {
		t.Errorf("stored %q", b)
	}

	for name, tc := range map[string]struct {
		parts, want []string
	}{
		"header rule":        {[]string{"Subj", "etc: ref", "use\r\n\r\nb\r\n"}, []string{"250", "250", "550"}},
		"too many fields":    {[]string{strings.Repeat("X: y\r\n", 6), strings.Repeat("X: y\r\n", 6), "\r\nb\r\n"}, []string{"250", "250", "552"}},
		"too many hops":      {[]string{"Received: a\r\nRecei", "ved: b\r\nReceived: c\r\nReceived: d\r\n", "\r\nb\r\n"}, []string{"250", "250", "554"}},
		"bare LF":            {[]string{"Subject: x\n", "\r\nb\r\n"}, []string{"554", "503"}},
		"over the size":      {[]string{strings.Repeat("0123456789abcde\r\n", 60000), strings.Repeat("0123456789abcde\r\n", 60000), "x\r\n"}, []string{"250", "552", "503"}},
		"still in the frame": {[]string{"Subject: ok\r\n\r\n"}, []string{"250"}},
	} {
		if got := send(tc.parts...); !slices.Equal(class(got), tc.want) {
			t.Errorf("%s: %q, want %v", name, got, tc.want)
		}
	}

	jobs := len(st.Candidates(100))

	if got := send("Subject: x\r\n", "\r\n"); got[1][:3] != "250" {
		t.Fatalf("%q", got)
	}

	// The client goes away after a chunk.
	expect(t, c.cmd("MAIL FROM:<a@example.org>"), "250 ")
	expect(t, c.cmd("RCPT TO:<user@example.test>"), "250 ")
	expect(t, c.cmd("BDAT 8\r\nX: y\r\n"), "250 ")

	_ = c.c.Close()

	d := dial(t, addrs["mx"])
	d.ehlo()
	expect(t, d.cmd("QUIT"), "221 ")

	if n := len(st.Candidates(100)); n != jobs+1 {
		t.Errorf("%d jobs, want %d", n, jobs+1)
	}
}
