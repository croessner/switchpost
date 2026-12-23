package cleanup

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/dkimsign"
	"github.com/croessner/switchpost/internal/ipc"
	"github.com/croessner/switchpost/internal/ipc/cleanupwire"
)

func writeKey(t *testing.T, name string, key crypto.Signer) config.Secret {
	t.Helper()

	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}

	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}

	return config.SecretFile(p)
}

// testSigning signs for example.test with two keys and seals with the first.
func testSigning(t *testing.T) (*signing, config.Signing) {
	t.Helper()

	rk, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}

	_, ek, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	c := config.Signing{
		Domains:   map[string]config.SigningDomain{"example.test": {Keys: []config.SigningKey{{Selector: "r", PrivateKey: writeKey(t, "r", rk)}, {Selector: "e", PrivateKey: writeKey(t, "e", ek)}}}},
		ClientIPs: []string{"198.51.100.0/24"}, ARCDomain: "example.test",
	}

	s, err := newSigning(c)
	if err != nil {
		t.Fatal(err)
	}

	return s, c
}

var signedAt = regexp.MustCompile(`\bt=(\d+);`)

// checkStored signs the stored message again below its signatures: the keys sign
// alike every time, so the stored signatures cover exactly what is stored.
func checkStored(t *testing.T, s *signing, stored string) {
	t.Helper()

	head, body, _ := strings.Cut(stored, "\r\n\r\n")

	var fields []string

	for line := range strings.SplitSeq(head, "\r\n") {
		if line[0] == '\t' || line[0] == ' ' {
			fields[len(fields)-1] += "\r\n" + line
		} else {
			fields = append(fields, line)
		}
	}

	if len(fields) < 3 || !strings.HasPrefix(fields[0], "Received: ") || !strings.HasPrefix(fields[1], "DKIM-Signature: ") || !strings.HasPrefix(fields[2], "DKIM-Signature: ") {
		t.Fatalf("order of the fields:\n%s", head)
	}

	h := dkimsign.NewBodyHash()
	_, _ = h.Write([]byte(body))

	below := make([]string, 0, len(fields))
	for _, f := range fields[3:] {
		below = append(below, dkimsign.Unfold([]byte(f)))
	}

	for i, signer := range s.domains["example.test"] {
		at, err := strconv.ParseInt(signedAt.FindStringSubmatch(fields[1+i])[1], 10, 64)
		if err != nil {
			t.Fatal(err)
		}

		want, err := signer.Field(below, h.Sum(), dkimsign.Fields, time.Unix(at, 0))
		if err != nil || string(want) != fields[1+i]+"\r\n" {
			t.Errorf("signature %d does not cover the stored message:\n%s\n%s", i, fields[1+i], want)
		}
	}
}

const authored = "From: A <a@example.test>\r\nTo: b@example.org\r\nSubject: hello\r\nX: y\r\n\r\nsynthetic  body \r\n\r\n"

func submitted(b *cleanupwire.Begin) { b.Account, b.Ingress = "u", "submission" }

// TestSigns (M17.4): mail of the instance's users, listed hosts and report
// generator is signed for its author domain with every key, over what is stored;
// nothing else is.
func TestSigns(t *testing.T) {
	keys, _ := testSigning(t)
	dir := shortDir(t)
	qs, st := realQueue(t, dir)
	staging := filepath.Join(dir, "staging")

	if err := os.Mkdir(staging, 0o700); err != nil {
		t.Fatal(err)
	}

	f := newCleanup(t, dir, qs, func(c *Config) { c.Signing, c.StagingDir, c.StagingMax = keys, staging, 1<<20 })

	for name, tc := range map[string]struct {
		body   string
		edit   func(*cleanupwire.Begin)
		signed bool
	}{
		"a user":          {authored, submitted, true},
		"a listed host":   {authored, func(b *cleanupwire.Begin) { b.ClientAddress = "198.51.100.9" }, true},
		"with PREPEND":    {authored, func(b *cleanupwire.Begin) { submitted(b); b.Prepend = []string{"Reply-To: s@example.test"} }, true},
		"no body":         {"From: a@example.test\r\n\r\n", submitted, true},
		"upper case":      {strings.Replace(authored, "a@example.test", "a@EXAMPLE.test", 1), submitted, true},
		"a stranger":      {authored, func(*cleanupwire.Begin) {}, false},
		"another domain":  {strings.Replace(authored, "example.test", "sub.example.test", 1), submitted, false},
		"two authors":     {strings.Replace(authored, "To:", "From:", 1), submitted, false},
		"two mailboxes":   {strings.Replace(authored, "A <a@example.test>", "a@example.test, b@example.test", 1), submitted, false},
		"signed already":  {"DKIM-Signature: v=1; d=example.test; b=x\r\n" + authored, submitted, false},
		"a broken header": {"From: a@example.test\r\nno field\r\n\r\nx\r\n", submitted, false},
		"a redirect's input": {authored, func(b *cleanupwire.Begin) {
			submitted(b)
			b.RedirectInput, b.RedirectMarker, b.RedirectRoute = true, "X-Redirected", "relay"
		}, false},
	} {
		qid, reason := sendStaged(t, f.dial(), tc.body, tc.edit)
		if reason != "" {
			t.Errorf("%s: %s", name, reason)

			continue
		}

		stored := readAll(t, st, qid)

		if !tc.signed {
			if strings.Contains(stored, "; s=r;") || strings.Contains(stored, "ARC-") {
				t.Errorf("%s: signed:\n%s", name, stored)
			}

			continue
		}

		checkStored(t, keys, stored)

		if !strings.HasSuffix(stored, tc.body) {
			t.Errorf("%s: the message changed:\n%s", name, stored)
		}
	}

	if left, _ := os.ReadDir(staging); len(left) != 0 {
		t.Errorf("%d staged files left", len(left))
	}
}

// TestSignsReport: a report of the queue manager is signed like a user's mail.
func TestSignsReport(t *testing.T) {
	keys, _ := testSigning(t)
	dir := shortDir(t)
	qs, st := realQueue(t, dir)
	f := newCleanup(t, dir, qs, func(c *Config) { c.Signing, c.StagingDir, c.StagingMax = keys, t.TempDir(), 1<<20 })
	q := f.dialAs(cleanupwire.RoleQueue)
	q.send(cleanupwire.OpBegin, systemBegin(failedJob(t, f, st)))

	if m := q.read(); m.Op != cleanupwire.OpReady {
		t.Fatal(m.Op)
	}

	q.content(authored, 0)

	checkStored(t, keys, readAll(t, st, releasedID(t, q)))
}

func releasedID(t *testing.T, r *receiver) string {
	t.Helper()

	var rel cleanupwire.Released
	if m := r.read(); m.Op != cleanupwire.OpReleased || ipc.DecodeBody(m, &rel) != nil {
		t.Fatalf("outcome %q", m.Op)
	}

	return rel.QueueID
}

// TestSignsChanged: the signature covers the header a before_queue rule left.
func TestSignsChanged(t *testing.T) {
	keys, _ := testSigning(t)
	dir := shortDir(t)
	qs, st := realQueue(t, dir)
	f, _, _ := luaCleanup(t, dir, qs, 1<<20, func(_ *config.Instance, c *Config) {
		if c != nil {
			c.Signing = keys
		}
	})

	qid, reason := sendStaged(t, f.dial(), strings.Replace(authored, "hello", "addmime", 1), func(b *cleanupwire.Begin) { b.ClientAddress = "198.51.100.9" })
	if reason != "" {
		t.Fatal(reason)
	}

	stored := readAll(t, st, qid)
	if !strings.Contains(stored, "Content-Type: multipart/mixed; boundary=xx\r\n") {
		t.Fatalf("not changed:\n%s", stored)
	}

	checkStored(t, keys, stored)
}

// TestSeals (M17.4): mail that is passed on gets an ARC set with the results of
// the trusted filter; the next hop continues the chain only when its own filter
// found it valid, and a DKIM2 message gets none.
func TestSeals(t *testing.T) {
	keys, _ := testSigning(t)
	dir := shortDir(t)
	qs, st := realQueue(t, dir)
	unsealed := make(chan string, 10)
	f := newCleanup(t, dir, qs, func(c *Config) {
		c.Signing, c.StagingDir, c.StagingMax, c.OnUnsealed = keys, t.TempDir(), 1<<20, func(qid string) { unsealed <- qid }
	})

	pass := func(body string, arc string) string {
		t.Helper()

		qid, reason := sendStaged(t, f.dial(), body, func(b *cleanupwire.Begin) {
			b.AuthResults, b.SealRoutes = "mx.example.test; spf=pass smtp.mailfrom=example.org", []string{"local"}
			if arc != "" {
				b.Findings = []cleanupwire.Finding{{Source: "milter:scan", Check: "arc", Result: arc}}
			}
		})
		if reason != "" {
			t.Fatal(reason)
		}

		return readAll(t, st, qid)
	}

	foreign := strings.Replace(authored, "example.test", "author.test", 1)

	one := pass(foreign, "none")
	if !strings.HasSuffix(one, foreign) || strings.Contains(one, "DKIM-Signature: v=1") || !strings.Contains(one, "\r\nARC-Seal: i=1; a=rsa-sha256;") || !strings.Contains(one, "\r\nARC-Authentication-Results: i=1; mx.example.test;\r\n\t spf=pass smtp.mailfrom=example.org\r\n") {
		t.Fatalf("first hop:\n%s", one)
	}

	two := pass(one, "pass")
	if !strings.Contains(two, "\r\nARC-Seal: i=2;") || !strings.Contains(two, "cv=pass") {
		t.Errorf("second hop:\n%s", two)
	}

	for _, result := range []string{"fail", ""} {
		if got := pass(one, result); strings.Contains(got, "ARC-Seal: i=2;") || len(unsealed) == 0 {
			t.Errorf("chain found %q is continued", result)
		}

		<-unsealed
	}

	if got := pass("DKIM2-Signature: i=1; d=x\r\n"+foreign, "none"); strings.Contains(got, "ARC-Seal") {
		t.Errorf("a DKIM2 message is sealed:\n%s", got)
	}
}

// TestSealsOnly: a seal needs a copy that leaves for another host, results that read
// as such, and somebody else's message.
func TestSealsOnly(t *testing.T) {
	keys, _ := testSigning(t)
	dir := shortDir(t)
	qs, st := realQueue(t, dir)
	f := newCleanup(t, dir, qs, func(c *Config) { c.Signing, c.StagingDir, c.StagingMax = keys, t.TempDir(), 1<<20 })

	// Only a copy to another host is worth a seal.
	qid, reason := sendStaged(t, f.dial(), strings.Replace(authored, "example.test", "author.test", 1), func(b *cleanupwire.Begin) {
		b.AuthResults, b.SealRoutes = "mx.example.test; spf=pass", []string{"relay"}
	})
	if reason != "" || strings.Contains(readAll(t, st, qid), "ARC-Seal") {
		t.Errorf("sealed for a local copy: %s", reason)
	}

	// Never with a user's own mail, and nothing that could end the field.
	for name, edit := range map[string]func(*cleanupwire.Begin){
		"a user": func(b *cleanupwire.Begin) {
			submitted(b)
			b.AuthResults, b.SealRoutes = "mx.example.test; spf=pass", []string{"local"}
		}, "a line break": func(b *cleanupwire.Begin) {
			b.AuthResults, b.SealRoutes = "mx.example.test; spf=pass\r\nX: y", []string{"local"}
		},
		"no results": func(b *cleanupwire.Begin) { b.AuthResults, b.SealRoutes = "mx.example.test; none", []string{"local"} },
		"no route":   func(b *cleanupwire.Begin) { b.AuthResults = "mx.example.test; spf=pass" },
	} {
		b := begin("one@example.test")
		edit(&b)

		r := f.dial()
		r.send(cleanupwire.OpBegin, b)

		if code := r.errCode(r.read()); code != cleanupwire.CodeProtocol {
			t.Errorf("%s: %s", name, code)
		}
	}
}

// TestSigningKeys: an unreadable or unfit key refuses the generation and names the
// key, never its content.
func TestSigningKeys(t *testing.T) {
	_, c := testSigning(t)

	bad := filepath.Join(t.TempDir(), "bad")
	if err := os.WriteFile(bad, []byte("s3cr3t"), 0o600); err != nil {
		t.Fatal(err)
	}

	for _, p := range []string{bad, bad + ".missing"} {
		c.Domains = map[string]config.SigningDomain{"example.test": {Keys: []config.SigningKey{{Selector: "sel", PrivateKey: config.SecretFile(p)}}}}
		if s, err := newSigning(c); s != nil || err == nil || strings.Contains(err.Error(), "s3cr3t") || !strings.Contains(err.Error(), "sel") {
			t.Errorf("%s: %v", p, err)
		}
	}

	if s, err := newSigning(config.Signing{}); s != nil || err != nil {
		t.Errorf("nothing to sign: %v %v", s, err)
	}
}

// TestSignQual writes stored messages and the public keys for contrib/sign-qual,
// where another implementation verifies them.
func TestSignQual(t *testing.T) {
	out := os.Getenv("SIGN_QUAL_OUT")
	if out == "" {
		t.Skip("run contrib/sign-qual/run.sh")
	}

	keys, c := testSigning(t)
	dir := shortDir(t)
	qs, st := realQueue(t, dir)
	f := newCleanup(t, dir, qs, func(c *Config) { c.Signing, c.StagingDir, c.StagingMax = keys, t.TempDir(), 8<<20 })

	write := func(name, content string) {
		t.Helper()

		if err := os.WriteFile(filepath.Join(out, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	store := func(body string, edit func(*cleanupwire.Begin)) string {
		t.Helper()

		qid, reason := sendStaged(t, f.dial(), body, edit)
		if reason != "" {
			t.Fatal(reason)
		}

		return readAll(t, st, qid)
	}

	var records strings.Builder

	for _, k := range c.Domains["example.test"].Keys {
		records.WriteString(k.Selector + "._domainkey.example.test " + publicRecord(t, k.PrivateKey.FilePath()) + "\n")
	}

	write("keys", records.String())

	passed := func(b *cleanupwire.Begin) {
		b.AuthResults, b.SealRoutes = "mx.example.test; spf=pass smtp.mailfrom=a@author.test; dkim=none", []string{"local"}
		b.Findings = []cleanupwire.Finding{{Source: "milter:scan", Check: "arc", Result: "pass"}}
	}

	for name, body := range map[string]string{
		"plain":     authored,
		"folded":    strings.Replace(authored, "Subject: hello", "Subject:   a\r\n\tfolded \r\n  one  \r\nCc: c@example.org,\r\n d@example.org\r\nMIME-Version: 1.0\r\nContent-Type: text/plain;\r\n\tcharset=utf-8", 1),
		"twice":     strings.Replace(authored, "X: y", "To: again@example.org\r\nTO: c@example.org", 1),
		"no-body":   "From: a@example.test\r\n\r\n",
		"blank":     "From: a@example.test\r\n\r\n \t\r\n\r\n",
		"spaces":    "From: a@example.test\r\n\r\n x\t y \r\n\r\n\r\nz\r\n \r\n",
		"utf8":      "From: =?utf-8?q?=C3=B6?= <a@example.test>\r\nSubject: s\r\n\r\ngrüße\r\n",
		"long-body": "From: a@example.test\r\n\r\n" + strings.Repeat(strings.Repeat("0123456789 ", 60)+"\r\n\r\n", 100),
	} {
		signed := store(body, submitted)
		write("s2-"+name+".eml", signed)
		write("xs-"+name+".eml", signed+"added\r\n")

		foreign := strings.Replace(body, "@example.test", "@author.test", 1)
		one := store(foreign, passed)
		two := store(one, passed)
		write("a1-"+name+".eml", one)
		write("a2-"+name+".eml", two)
		write("a3-"+name+".eml", store(two, passed))
		write("xa-"+name+".eml", strings.Replace(two, "smtp.mailfrom=a@author.test", "smtp.mailfrom=b@author.test", 1))
	}
}

func publicRecord(t *testing.T, path string) string {
	t.Helper()

	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	block, _ := pem.Decode(b)

	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}

	if k, ok := key.(ed25519.PrivateKey); ok {
		return "v=DKIM1; k=ed25519; p=" + base64.StdEncoding.EncodeToString(k.Public().(ed25519.PublicKey))
	}

	der, err := x509.MarshalPKIXPublicKey(key.(*rsa.PrivateKey).Public())
	if err != nil {
		t.Fatal(err)
	}

	return "v=DKIM1; k=rsa; p=" + base64.StdEncoding.EncodeToString(der)
}
