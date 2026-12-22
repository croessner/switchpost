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
	"github.com/croessner/switchpost/internal/queue"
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
		"plain":            {part("Content-Type: application/pdf; name=\"a.pdf\""), ""},
		"executable":       {part("Content-Type: application/octet-stream; name=\"a.exe\""), "content/cleanup.policy_denied"},
		"folded":           {part("Content-Disposition: attachment;\r\n\tfilename=\"run.BAT\""), "content/cleanup.policy_denied"},
		"long line":        {part("Content-Disposition: attachment; x=\"" + strings.Repeat("x", 3000) + "\"; filename=\"a.js\""), "content/cleanup.policy_denied"},
		"top level":        {"Content-Type: application/octet-stream; name=\"a.exe\"\r\n\r\nAAAA\r\n", "content/cleanup.policy_denied"},
		"encapsulated":     {"Content-Type: message/rfc822\r\n\r\nSubject: inner\r\nContent-Type: application/x-msdownload; name=\"x.exe\"\r\n\r\nAAAA\r\n", "content/cleanup.policy_denied"},
		"first wins":       {"Content-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\nContent-Type: application/octet-stream; name=\"a.exe\"\r\n\r\nA\r\n--b\r\nContent-Type: application/x-later\r\n\r\nB\r\n--b--\r\n", "content/cleanup.policy_denied"},
		"long boundary":    {"Content-Type: multipart/mixed; x=\"" + strings.Repeat("x", 6000) + "\"; boundary=b\r\n\r\n--b\r\nContent-Type: application/octet-stream; name=\"a.exe\"\r\n\r\nAAAA\r\n--b--\r\n", "content/cleanup.policy_denied"},
		"deferred":         {part("Content-Type: application/x-later"), "content/cleanup.policy_deferred"},
		"signed":           {"Content-Type: multipart/signed; boundary=s\r\n\r\n--s\r\nContent-Type: text/plain\r\n\r\nx\r\n--s--\r\n", ""},
		"oversized field":  {part("Content-Disposition: attachment;\r\n\tx=\"" + strings.Repeat("x", 17000) + "\";\r\n\tfilename=\"a.pdf\""), "content/cleanup.policy_denied"},
		"too deep":         {strings.Repeat("Content-Type: message/rfc822\r\n\r\n", 101) + "Subject: x\r\n\r\nhi\r\n", "content/cleanup.structure_limit"},
		"too many parts":   {"Content-Type: multipart/mixed; boundary=b\r\n\r\n" + strings.Repeat("--b\r\nContent-Type: text/plain\r\n\r\nx\r\n", 1001) + "--b--\r\n", "content/cleanup.policy_denied"},
		"many parts":       {"Content-Type: multipart/mixed; boundary=b\r\n\r\n" + strings.Repeat("--b\r\nContent-Type: text/plain\r\n\r\nx\r\n", 999) + "--b--\r\n", ""},
		"long body line":   {part("Content-Type: text/plain") + strings.Repeat("y", 20000) + "\r\n", ""},
		"too many fields":  {"Subject: s\r\n" + strings.Repeat("Content-X: y\r\n", 10001) + "\r\nhi\r\n", "content/cleanup.policy_denied"},
		"unreadable type":  {"Content-Type: multipart/mixed\r\n\r\n--b\r\nContent-Type: application/octet-stream; name=\"a.exe\"\r\n\r\nA\r\n--b--\r\n", "content/cleanup.policy_denied"},
		"long name":        {"Subject: s\r\n" + strings.Repeat("X", 17000) + ": v\r\nContent-Type: application/x-msdownload; name=\"x.exe\"\r\n\r\nA\r\n", "content/cleanup.policy_denied"},
		"mixed nesting":    {strings.Repeat("Content-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\n", 51) + strings.Repeat("Content-Type: message/rfc822\r\n\r\n", 50) + "Subject: x\r\n\r\nhi\r\n", "content/cleanup.structure_limit"},
		"nesting reversed": {strings.Repeat("Content-Type: message/rfc822\r\n\r\n", 51) + strings.Repeat("Content-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\n", 50) + "Subject: x\r\n\r\nhi\r\n", "content/cleanup.structure_limit"},
		"mixed at limit":   {strings.Repeat("Content-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\n", 50) + strings.Repeat("Content-Type: message/rfc822\r\n\r\n", 50) + "Subject: x\r\n\r\nhi\r\n", ""},
		"message parts":    {"Content-Type: multipart/mixed; boundary=b\r\n\r\n" + strings.Repeat("--b\r\nContent-Type: message/rfc822\r\n\r\nSubject: x\r\n\r\nhi\r\n", 600) + "--b--\r\n", "content/cleanup.policy_denied"},
		"defer then long":  {"Subject: s\r\nContent-Type: application/x-later\r\n" + strings.Repeat("X", 17000) + ": v\r\n\r\nA\r\n", "content/cleanup.policy_deferred"},
		"not a content":    {"X-Note: name=\"a.exe\"\r\n\r\nbody\r\n", ""},
	} {
		if _, reason := sendStaged(t, f.dial(), tc.body, manyFields); reason != tc.reason {
			t.Errorf("%s: %q, want %q\n%s", name, reason, tc.reason, logs.String())
		}
	}

	if !strings.Contains(logs.String(), "content rule matched") || strings.Contains(logs.String(), "multipart/signed") {
		t.Errorf("INFO log: %s", logs.String())
	}

	// An INFO match stays logged when a later field rejects.
	logs.Reset()

	if _, reason := sendStaged(t, f.dial(), "Content-Type: multipart/signed; boundary=s\r\n\r\n--s\r\nContent-Type: application/octet-stream; name=\"a.exe\"\r\n\r\nA\r\n--s--\r\n"); reason != "content/cleanup.policy_denied" || !strings.Contains(logs.String(), "content rule matched") {
		t.Errorf("INFO then REJECT: %q %s", reason, logs.String())
	}

	// Once the field budget is spent, no more lookups run: the signed
	// field behind it is never matched.
	logs.Reset()

	if _, reason := sendStaged(t, f.dial(), strings.Repeat("Content-X: y\r\n", 10001)+"Content-Type: multipart/signed; boundary=s\r\n\r\n--s--\r\n", manyFields); reason != "content/cleanup.policy_denied" || strings.Contains(logs.String(), "content rule matched") {
		t.Errorf("spent budget: %q %s", reason, logs.String())
	}

	// Another ingress does not meet the rule, nor is its INFO logged.
	logs.Reset()

	if _, reason := sendStaged(t, f.dial(), part("Content-Type: application/octet-stream; name=\"a.exe\""), func(b *cleanupwire.Begin) { b.Ingress = "submission" }); reason != "" {
		t.Errorf("submission: %q", reason)
	}

	if _, reason := sendStaged(t, f.dial(), "Content-Type: multipart/signed; boundary=s\r\n\r\n--s--\r\n", func(b *cleanupwire.Begin) { b.Ingress = "submission" }); reason != "" || strings.Contains(logs.String(), "content rule matched") {
		t.Errorf("submission INFO: %q %s", reason, logs.String())
	}
}

// TestHeaderBodyRules (M5, Postfix header_checks and body_checks): a
// cleanup.header_map_ref rule checks every field of the message's own
// header section, unfolded, and a cleanup.body_map_ref rule every body
// line, header sections of parts and encapsulated messages excluded.
// Ordered patterns express a Postfix if/endif: a From field naming DHL
// passes only with an address at a dhl domain.
func TestHeaderBodyRules(t *testing.T) {
	dir := shortDir(t)
	qs, _ := realQueue(t, dir)

	staging := filepath.Join(dir, "staging")
	if err := os.Mkdir(staging, 0o700); err != nil {
		t.Fatal(err)
	}

	ic := config.Instance{
		Maps: map[string]config.LookupMap{
			"headers": {Type: "regexp", Patterns: []config.MapPattern{
				{Expr: `(?i)^From:.*<[^<>@]+@dhl\.[^<>]+>\s*$`, Values: []string{"DUNNO"}},
				{Expr: `(?i)^From:.*DHL`, Values: []string{"REJECT Phishing"}},
			}},
			"body": {Type: "regexp", Patterns: []config.MapPattern{
				{Expr: `http://www\.spam\.example`, Values: []string{"REJECT UCE"}},
			}},
		},
		BeforeQueueRules: []config.CleanupRule{{ID: "headers", HeaderMapRef: "headers"}, {ID: "body", BodyMapRef: "body"}},
	}
	policy := NewPolicy(ic, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))

	f := newCleanup(t, dir, qs, func(c *Config) { c.StagingDir, c.StagingMax, c.Policy = staging, 1<<20, policy })

	for name, tc := range map[string]struct{ body, reason string }{
		"real DHL":        {"From: DHL Paket <noreply@dhl.de>\r\nSubject: s\r\n\r\nhi\r\n", ""},
		"fake DHL":        {"From: DHL Paket <noreply@dhl-paket.example>\r\nSubject: s\r\n\r\nhi\r\n", "content/cleanup.policy_denied"},
		"folded fake DHL": {"From: \"Your\r\n DHL Team\" <a@b.example>\r\n\r\nhi\r\n", "content/cleanup.policy_denied"},
		"no DHL":          {"From: anna@example.org\r\n\r\nhi\r\n", ""},
		"DHL in subject":  {"From: anna@example.org\r\nSubject: DHL\r\n\r\nhi\r\n", ""},
		"spam URL":        {"From: anna@example.org\r\n\r\nsee http://www.spam.example/x\r\n", "content/cleanup.policy_denied"},
		"URL in header":   {"From: anna@example.org\r\nX-Link: http://www.spam.example\r\n\r\nhi\r\n", ""},
		"URL in part":     {"From: a@example.org\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\nContent-Type: text/plain\r\n\r\nhttp://www.spam.example\r\n--b--\r\n", "content/cleanup.policy_denied"},
		"long body line":  {"From: a@example.org\r\n\r\n" + strings.Repeat("y", 20000) + "\r\n", "content/cleanup.policy_denied"},
		"long header":     {"From: a@example.org\r\nX-Long: " + strings.Repeat("y", 20000) + "\r\n\r\nhi\r\n", "content/cleanup.policy_denied"},
		"long name":       {"Subject: s\r\n" + strings.Repeat("X", 17000) + ": v\r\nFrom: DHL <a@fake.example>\r\n\r\nhi\r\n", "content/cleanup.policy_denied"},
		"inner From":      {"From: a@example.org\r\nContent-Type: message/rfc822\r\n\r\nFrom: DHL <x@fake.example>\r\n\r\nhi\r\n", ""},
	} {
		if _, reason := sendStaged(t, f.dial(), tc.body); reason != tc.reason {
			t.Errorf("%s: %q, want %q", name, reason, tc.reason)
		}
	}
}

// TestRedirectInputNoContentRules (M6.1): a content map that would
// refuse a message never runs on a redirect input, even when the
// configuration that admitted it kept such rules off submission.
func TestRedirectInputNoContentRules(t *testing.T) {
	dir := shortDir(t)
	qs, _ := realQueue(t, dir)

	staging := filepath.Join(dir, "staging")
	if err := os.Mkdir(staging, 0o700); err != nil {
		t.Fatal(err)
	}

	ic := config.Instance{
		Maps:             map[string]config.LookupMap{"headers": {Type: "regexp", Patterns: []config.MapPattern{{Expr: `(?i)^X-Sieve-Redirected-From:`, Values: []string{"REJECT marker"}}}}},
		BeforeQueueRules: []config.CleanupRule{{ID: "headers", HeaderMapRef: "headers"}},
	}
	policy := NewPolicy(ic, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	f := newCleanup(t, dir, qs, func(c *Config) { c.StagingDir, c.StagingMax, c.Policy = staging, 1<<20, policy })
	body := "X-Sieve-Redirected-From: <owner@hosted.test>\r\nSubject: s\r\n\r\nhi\r\n"

	if _, reason := sendStaged(t, f.dial(), body); reason != "content/cleanup.policy_denied" {
		t.Fatalf("ordinary: %q", reason)
	}

	if _, reason := sendStaged(t, f.dial(), body, redirectBegin); reason != "" {
		t.Fatalf("redirect input: %q", reason)
	}
}

// TestDKIM2AsReceived (M6.1): the job records DKIM2 fields of the message
// as received: receive's report from before its changes on either path,
// and on the staged path also the fields cleanup read before its rules.
func TestDKIM2AsReceived(t *testing.T) {
	dir := shortDir(t)
	qs, st := realQueue(t, dir)

	staging := filepath.Join(dir, "staging")
	if err := os.Mkdir(staging, 0o700); err != nil {
		t.Fatal(err)
	}

	ic := config.Instance{
		Maps:             map[string]config.LookupMap{"headers": {Type: "regexp", Patterns: []config.MapPattern{{Expr: `^X-None:`, Values: []string{"REJECT"}}}}},
		BeforeQueueRules: []config.CleanupRule{{ID: "headers", HeaderMapRef: "headers"}},
	}
	policy := NewPolicy(ic, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	plain := newCleanup(t, shortDir(t), qs, nil)
	staged := newCleanup(t, dir, qs, func(c *Config) { c.StagingDir, c.StagingMax, c.Policy = staging, 1<<20, policy })

	for name, c := range map[string]struct {
		f        *fixture
		body     string
		received bool
		want     bool
	}{
		"plain reported":  {plain, message, true, true},
		"plain none":      {plain, message, false, false},
		"plain fields":    {plain, "dkim2-signature: i=1\r\n" + message, false, true},
		"plain longer":    {plain, "Message-Instances: x\r\nX-DKIM2-Signature: y\r\n" + message, false, false},
		"plain later":     {plain, "Subject: s\r\n Folded\r\nMessage-Instance: v=1\r\n\r\nbody\r\n", false, true},
		"plain in body":   {plain, message + "Message-Instance: v=1\r\n", false, false},
		"staged reported": {staged, message, true, true},
		"staged fields":   {staged, "Message-Instance: v=1\r\n" + message, false, true},
		"staged none":     {staged, message, false, false},
	} {
		r := c.f.dial()
		r.dkim2 = c.received

		q, reason := sendStaged(t, r, c.body)
		if reason != "" {
			t.Fatalf("%s: %s", name, reason)
		}

		if j, ok := st.Job(queue.QueueID(q)); !ok || j.Env.DKIM2 != c.want {
			t.Errorf("%s: dkim2 %v", name, j.Env.DKIM2)
		}
	}
}
