package cleanup

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/croessner/switchpost/internal/ipc/cleanupwire"
	"github.com/croessner/switchpost/internal/luahost"
)

// manyFields lifts smtpd.max_header_fields above the content rules' budget.
func manyFields(b *cleanupwire.Begin) {
	l := cleanupwire.DefaultParse
	l.HeaderFields = cleanupwire.MaxParse.HeaderFields
	b.Parse = &l
}

// TestStructureLimits (M10.3): each limit receive sends holds in both
// paths, the content at the limit passes, a header limit is told apart from
// a MIME limit, and a report of the queue manager is not refused for the
// structure it wraps.
func TestStructureLimits(t *testing.T) {
	part := func(n int) string {
		return "Subject: s\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n" + strings.Repeat("--b\r\nContent-Type: text/plain\r\n\r\nx\r\n", n) + "--b--\r\n"
	}
	nested := func(n int) string {
		return strings.Repeat("Content-Type: message/rfc822\r\n\r\n", n) + "Subject: x\r\n\r\nhi\r\n"
	}
	bound := func(n int) string {
		b := strings.Repeat("b", n)

		return "Content-Type: multipart/mixed; boundary=" + b + "\r\n\r\n--" + b + "--\r\n"
	}
	limits := &cleanupwire.ParseLimits{HeaderBytes: 1024, HeaderFields: 10, MIMEDepth: 3, MIMEParts: 5, BoundaryBytes: 80}

	const header, structure = "content/cleanup.header_too_large", "content/cleanup.structure_limit"

	for _, staged := range []bool{false, true} {
		dir := shortDir(t)
		qs, _ := realQueue(t, dir)
		f := newCleanup(t, dir, qs, func(c *Config) {
			if !staged {
				return
			}

			c.StagingDir, c.StagingMax, c.Policy = filepath.Join(dir, "staging"), 1<<20, mimeHeaderPolicy(&bytes.Buffer{})
			if err := os.Mkdir(c.StagingDir, 0o700); err != nil {
				t.Fatal(err)
			}
		})

		for name, tc := range map[string]struct{ body, reason string }{
			"fields at":     {strings.Repeat("X: y\r\n", 10) + "\r\nhi\r\n", ""},
			"fields over":   {strings.Repeat("X: y\r\n", 11) + "\r\nhi\r\n", header},
			"folded fields": {"X: y\r\n" + strings.Repeat(" z\r\n", 50) + "\r\nhi\r\n", ""},
			"bytes over":    {"X: " + strings.Repeat("y", 1100) + "\r\n\r\nhi\r\n", header},
			"long body":     {"X: y\r\n\r\n" + strings.Repeat("Y: z\r\n", 400), ""},
			"parts at":      {part(5), ""},
			"parts over":    {part(6), structure},
			"depth at":      {nested(3), ""},
			"depth over":    {nested(4), structure},
			"boundary":      {bound(60), ""},
			"boundary over": {bound(81), structure},
			"long boundary": {strings.ReplaceAll(part(6), "b\r\n", strings.Repeat("b", 75)+"\r\n"), structure},
			"encoded depth": {"Content-Type: message/rfc822\r\n\r\nContent-Type: message/rfc822\r\n\r\nContent-Type: message/rfc822\r\n\r\nContent-Type: message/global\r\nContent-Transfer-Encoding: base64\r\n\r\nAAAA\r\n", structure},
		} {
			if _, reason := sendStaged(t, f.dial(), tc.body, func(b *cleanupwire.Begin) { b.Parse = limits }); reason != tc.reason {
				t.Errorf("staged %t, %s: %q, want %q", staged, name, reason, tc.reason)
			}
		}
	}

	m := newMIMEScanner((&msg{system: true}).parse())
	m.scan([]byte(nested(200)))
	m.finish()

	if m.beyond {
		t.Error("a report is refused for the structure it wraps")
	}

	if (cleanupwire.ParseLimits{HeaderBytes: 1}).Valid() || !cleanupwire.DefaultParse.Valid() || !cleanupwire.MaxParse.Valid() {
		t.Error("limits outside their range")
	}
}

// TestChangedHeaderFits: a header section a rule changed has the bounds of a received
// one.
func TestChangedHeaderFits(t *testing.T) {
	m := &msg{b: cleanupwire.Begin{Parse: &cleanupwire.ParseLimits{HeaderBytes: 20, HeaderFields: 2, MIMEDepth: 1, MIMEParts: 1, BoundaryBytes: 1}}}
	field := func(n int) luahost.Field { return luahost.Field{Raw: make([]byte, n)} }

	for _, tc := range []struct {
		fields []luahost.Field
		want   streamResult
	}{{[]luahost.Field{field(10), field(10)}, streamOK}, {[]luahost.Field{field(10), field(11)}, streamHeader}, {[]luahost.Field{field(1), field(1), field(1)}, streamHeader}} {
		if got := m.fits(tc.fields); got != tc.want {
			t.Errorf("%d fields: %v", len(tc.fields), got)
		}
	}
}
