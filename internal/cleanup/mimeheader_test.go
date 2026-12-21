package cleanup

import (
	"bytes"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/ipc/cleanupwire"
)

// mimeHeaderPolicy rejects executable attachments by their MIME header
// fields and only logs signed mail, like the mx mime_header_checks.
func mimeHeaderPolicy(logs io.Writer) *Policy {
	ic := config.Instance{
		Maps: map[string]config.LookupMap{"mime": {Type: "regexp", Patterns: []config.MapPattern{
			{Expr: `(?i)^Content-Type:\s*(multipart/signed)`, Values: []string{"INFO signed: $1"}},
			{Expr: `(?i)^Content-(?:Disposition|Type):.*;\s*(?:file)?name\s*=\s*"?[^"]*\.(?:exe|bat|js)"?\s*$`, Values: []string{"REJECT executable attachment"}},
			{Expr: `(?i)^Content-Type:\s*application/x-later`, Values: []string{"DEFER try later"}},
		}}},
		BeforeQueueRules: []config.CleanupRule{{ID: "attachments", MIMEHeaderMapRef: "mime", When: config.CleanupCondition{Ingress: []string{"smtp"}}}},
	}

	return NewPolicy(ic, nil, slog.New(slog.NewTextHandler(logs, nil)))
}

// TestMIMEHeaderRule (M5, Postfix mime_header_checks): a
// cleanup.mime_header_map_ref rule checks the Content-* fields of the
// message, its body parts and encapsulated messages, unfolded: REJECT
// and DEFER refuse the message, INFO only logs (without the field), and
// a message without a match is queued.
func TestMIMEHeaderRule(t *testing.T) {
	dir := shortDir(t)
	qs, _ := realQueue(t, dir)

	staging := filepath.Join(dir, "staging")
	if err := os.Mkdir(staging, 0o700); err != nil {
		t.Fatal(err)
	}

	var logs bytes.Buffer

	f := newCleanup(t, dir, qs, func(c *Config) { c.StagingDir, c.StagingMax, c.Policy = staging, 1<<20, mimeHeaderPolicy(&logs) })

	part := func(fields string) string {
		return "Subject: s\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\nContent-Type: text/plain\r\n\r\nhi\r\n--b\r\n" + fields + "\r\n\r\nAAAA\r\n--b--\r\n"
	}

	for name, tc := range map[string]struct{ body, reason string }{
		"plain":         {part("Content-Type: application/pdf; name=\"a.pdf\""), ""},
		"executable":    {part("Content-Type: application/octet-stream; name=\"a.exe\""), "content/cleanup.policy_denied"},
		"folded":        {part("Content-Disposition: attachment;\r\n\tfilename=\"run.BAT\""), "content/cleanup.policy_denied"},
		"long line":     {part("Content-Disposition: attachment; x=\"" + strings.Repeat("x", 3000) + "\"; filename=\"a.js\""), "content/cleanup.policy_denied"},
		"top level":     {"Content-Type: application/octet-stream; name=\"a.exe\"\r\n\r\nAAAA\r\n", "content/cleanup.policy_denied"},
		"encapsulated":  {"Content-Type: message/rfc822\r\n\r\nSubject: inner\r\nContent-Type: application/x-msdownload; name=\"x.exe\"\r\n\r\nAAAA\r\n", "content/cleanup.policy_denied"},
		"first wins":    {"Content-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\nContent-Type: application/octet-stream; name=\"a.exe\"\r\n\r\nA\r\n--b\r\nContent-Type: application/x-later\r\n\r\nB\r\n--b--\r\n", "content/cleanup.policy_denied"},
		"long boundary": {"Content-Type: multipart/mixed; x=\"" + strings.Repeat("x", 6000) + "\"; boundary=b\r\n\r\n--b\r\nContent-Type: application/octet-stream; name=\"a.exe\"\r\n\r\nAAAA\r\n--b--\r\n", "content/cleanup.policy_denied"},
		"deferred":      {part("Content-Type: application/x-later"), "content/cleanup.policy_deferred"},
		"signed":        {"Content-Type: multipart/signed; boundary=s\r\n\r\n--s\r\nContent-Type: text/plain\r\n\r\nx\r\n--s--\r\n", ""},
		"not a content": {"X-Note: name=\"a.exe\"\r\n\r\nbody\r\n", ""},
	} {
		if _, reason := sendStaged(t, f.dial(), tc.body); reason != tc.reason {
			t.Errorf("%s: %q, want %q\n%s", name, reason, tc.reason, logs.String())
		}
	}

	if !strings.Contains(logs.String(), "mime header rule matched") || strings.Contains(logs.String(), "multipart/signed") {
		t.Errorf("INFO log: %s", logs.String())
	}

	// Another ingress does not meet the rule.
	if _, reason := sendStaged(t, f.dial(), part("Content-Type: application/octet-stream; name=\"a.exe\""), func(b *cleanupwire.Begin) { b.Ingress = "submission" }); reason != "" {
		t.Errorf("submission: %q", reason)
	}
}
