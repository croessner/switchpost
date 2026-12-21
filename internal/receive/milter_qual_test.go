//go:build milterqual

package receive

import (
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/config"
)

// The qualification of the Milter adapter against OpenDKIM 2.11
// (libmilter 1.0.1), run by contrib/milter-qual/run.sh (M3.3 WP-4).
// OpenDKIM signs mail from example.test with a key generated for the run;
// the stored message must carry a signature that verifies, so the filter
// saw exactly the header and body that were queued.

func realMilter(t *testing.T, grants config.MilterPermissions) config.MilterFilter {
	t.Helper()

	sock := os.Getenv("SWITCHPOST_QUAL_MILTER")
	if sock == "" {
		t.Skip("SWITCHPOST_QUAL_MILTER is not set; run make milter-qual")
	}

	return config.MilterFilter{Endpoint: "unix:" + sock, Protocol: 6, Permissions: grants, Timeouts: config.MilterTimeouts{
		Connect: config.Duration(5 * time.Second), Command: config.Duration(5 * time.Second), EndOfMessage: config.Duration(10 * time.Second),
	}}
}

// TestRealMilterSigns: OpenDKIM at the end of message adds a valid
// DKIM-Signature. OpenDKIM requires SMFIF_CHGHDRS as well as
// SMFIF_ADDHDRS and closes the negotiation when the MTA does not offer
// both, so with add_headers alone the message defers with nothing
// queued.
func TestRealMilterSigns(t *testing.T) {
	for name, tc := range map[string]struct {
		grants config.MilterPermissions
		want   string
	}{
		"granted":    {config.MilterPermissions{AddHeaders: true, ChangeHeaders: true}, "250 "},
		"no grant":   {config.MilterPermissions{AddHeaders: true}, "451 4.7.1"},
		"two passes": {config.MilterPermissions{AddHeaders: true, ChangeHeaders: true}, "250 "},
	} {
		t.Run(name, func(t *testing.T) {
			f := realMilter(t, tc.grants)

			addrs, st := pipelineWith(t, func(ic *config.Instance) {
				ic.MilterFilters = map[string]config.MilterFilter{"dkim": f}
				ic.EndOfMessageRules = []config.StageRule{{ID: "sign", Mode: "enforce", When: config.StageCondition{AcceptedRcptGT: -1}, MilterRef: "dkim"}}
			}, nil)

			c := dial(t, addrs["mx"])
			expect(t, c.cmd("EHLO client.example.test"), "250 ")

			rounds := 1
			if name == "two passes" {
				rounds = 2 // one dialogue, two messages
			}

			for range rounds {
				expect(t, c.cmd("MAIL FROM:<a@example.test>"), "250 ")
				expect(t, c.cmd("RCPT TO:<user@example.test>"), "250 ")

				got := sendMessage(t, c, "From: Anna <a@example.test>\r\nTo: user@example.test\r\nSubject: qualification\r\nDate: Sat, 19 Dec 2026 12:00:00 +0000\r\nMessage-ID: <q1@example.test>\r\n\r\nfirst  line \t\r\nsecond line\r\n\r\n\r\n")
				expect(t, got, tc.want)

				if tc.want != "250 " {
					if n := len(st.Select(100, nil)); n != 0 {
						t.Fatalf("%d jobs after a failed filter", n)
					}

					return
				}

				verifyDKIM(t, readContent(t, st, strings.TrimPrefix(got, "250 2.0.0 Queued as ")))
			}
		})
	}
}

// TestRealMilterSequences: the off-path sequences around a dialogue
// that sees every RCPT and the end of message: an RCPT the filter saw
// but a later rule rejected, RSET after MAIL, and DATA refused by a
// local rule, each followed by a message that must come out signed, so
// libmilter's state followed SwitchPost's.
func TestRealMilterSequences(t *testing.T) {
	f := realMilter(t, config.MilterPermissions{AddHeaders: true, ChangeHeaders: true})

	addrs, st := pipelineWith(t, func(ic *config.Instance) {
		ic.MilterFilters = map[string]config.MilterFilter{"dkim": f}
		ic.RcptRules = []config.RcptRule{
			{ID: "see", Mode: "enforce", MilterRef: "dkim"},
			{ID: "no", Mode: "enforce", When: config.RcptCondition{RecipientDomains: []string{"bad.example.test"}}, Action: "reject"},
		}
		ic.RcptDefault = "permit"
		ic.InboundDomains = append(ic.InboundDomains, config.InboundDomain{Domain: "bad.example.test", Route: "mailbox"})
		ic.BeforeDataRules = []config.StageRule{{ID: "two", Mode: "enforce", When: config.StageCondition{AcceptedRcptGT: 1}, Action: "reject"}}
		ic.EndOfMessageRules = []config.StageRule{{ID: "sign", Mode: "enforce", When: config.StageCondition{AcceptedRcptGT: -1}, MilterRef: "dkim"}}
	}, nil)

	c := dial(t, addrs["mx"])
	expect(t, c.cmd("EHLO client.example.test"), "250 ")

	signed := func() {
		t.Helper()
		expect(t, c.cmd("MAIL FROM:<a@example.test>"), "250 ")
		expect(t, c.cmd("RCPT TO:<user@example.test>"), "250 ")

		got := sendMessage(t, c, "From: Anna <a@example.test>\r\nTo: user@example.test\r\nSubject: sequence\r\nDate: Sat, 19 Dec 2026 12:00:00 +0000\r\nMessage-ID: <q2@example.test>\r\n\r\nbody\r\n")
		expect(t, got, "250 ")
		verifyDKIM(t, readContent(t, st, strings.TrimPrefix(got, "250 2.0.0 Queued as ")))
	}

	// An RCPT the filter saw, rejected by the later rule, then RSET.
	expect(t, c.cmd("MAIL FROM:<a@example.test>"), "250 ")
	expect(t, c.cmd("RCPT TO:<user@bad.example.test>"), "550 ")
	expect(t, c.cmd("RSET"), "250 ")
	signed()

	// RSET right after MAIL.
	expect(t, c.cmd("MAIL FROM:<a@example.test>"), "250 ")
	expect(t, c.cmd("RSET"), "250 ")
	signed()

	// DATA refused by a local rule after the filter saw both RCPTs.
	expect(t, c.cmd("MAIL FROM:<a@example.test>"), "250 ")
	expect(t, c.cmd("RCPT TO:<user@example.test>"), "250 ")
	expect(t, c.cmd("RCPT TO:<other@example.test>"), "250 ")
	expect(t, c.cmd("DATA"), "554 ")
	signed()
}

var tagRE = regexp.MustCompile(`\s+`)

// verifyDKIM checks the one DKIM-Signature of a stored message with
// relaxed/relaxed canonicalization (RFC 6376 §3.4.2, §3.4.4, §3.7)
// against the run's public key.
func verifyDKIM(t *testing.T, msg string) {
	t.Helper()

	head, body, ok := strings.Cut(msg, "\r\n\r\n")
	if !ok {
		t.Fatal("no header section")
	}

	fields := splitFields(head + "\r\n")

	var sig string

	for _, f := range fields {
		if strings.HasPrefix(strings.ToLower(f), "dkim-signature:") {
			sig = f
		}
	}

	if sig == "" {
		t.Fatalf("no DKIM-Signature in %q", head)
	}

	tags := dkimTags(sig)

	if tags["d"] != "example.test" || tags["s"] != "qual" || tags["c"] != "relaxed/relaxed" || tags["a"] != "rsa-sha256" {
		t.Fatalf("signature tags: %v", tags)
	}

	bh := sha256.Sum256([]byte(relaxedBody(body)))
	if base64.StdEncoding.EncodeToString(bh[:]) != tags["bh"] {
		t.Fatalf("body hash differs: the filter saw another body")
	}

	h := sha256.New()
	used := map[string]int{}

	for _, name := range strings.Split(tags["h"], ":") {
		if f, ok := nthFromBottom(fields, name, used[strings.ToLower(name)]); ok {
			h.Write([]byte(relaxedHeader(f)))
		}

		used[strings.ToLower(name)]++
	}

	unsigned := regexp.MustCompile(`([;:\s]b=)[^;]*`).ReplaceAllString(sig, "${1}")
	h.Write([]byte(strings.TrimSuffix(relaxedHeader(unsigned), "\r\n")))

	sigBytes, err := base64.StdEncoding.DecodeString(tags["b"])
	if err != nil {
		t.Fatal(err)
	}

	if err := rsa.VerifyPKCS1v15(publicKey(t), crypto.SHA256, h.Sum(nil), sigBytes); err != nil {
		t.Fatalf("signature does not verify: %v", err)
	}
}

// dkimTags are the tag values of a signature without white space.
func dkimTags(sig string) map[string]string {
	tags := map[string]string{}

	for _, kv := range strings.Split(sig[len("DKIM-Signature:"):], ";") {
		k, v, _ := strings.Cut(kv, "=")
		tags[strings.TrimSpace(k)] = tagRE.ReplaceAllString(v, "")
	}

	return tags
}

// splitFields splits a header section into fields with their folds.
func splitFields(head string) []string {
	var out []string

	for _, line := range strings.SplitAfter(head, "\r\n") {
		switch {
		case line == "":
		case (line[0] == ' ' || line[0] == '\t') && len(out) > 0:
			out[len(out)-1] += line
		default:
			out = append(out, line)
		}
	}

	return out
}

func nthFromBottom(fields []string, name string, n int) (string, bool) {
	for i := len(fields) - 1; i >= 0; i-- {
		k, _, _ := strings.Cut(fields[i], ":")
		if strings.EqualFold(strings.TrimSpace(k), name) {
			if n == 0 {
				return fields[i], true
			}

			n--
		}
	}

	return "", false
}

var wsp = regexp.MustCompile(`[ \t]+`)

func relaxedHeader(f string) string {
	k, v, _ := strings.Cut(f, ":")
	v = strings.ReplaceAll(v, "\r\n", "")
	v = strings.TrimSpace(wsp.ReplaceAllString(v, " "))

	return strings.ToLower(strings.TrimSpace(k)) + ":" + v + "\r\n"
}

func relaxedBody(b string) string {
	lines := strings.Split(b, "\r\n")
	for i, l := range lines {
		lines[i] = strings.TrimRight(wsp.ReplaceAllString(l, " "), " ")
	}

	for len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}

	if len(lines) == 0 {
		return ""
	}

	return strings.Join(lines, "\r\n") + "\r\n"
}

// publicKey reads p= from the TXT record file opendkim-genkey wrote.
func publicKey(t *testing.T) *rsa.PublicKey {
	t.Helper()

	raw, err := os.ReadFile(os.Getenv("SWITCHPOST_QUAL_DKIM_KEY"))
	if err != nil {
		t.Fatal(err)
	}

	var txt strings.Builder

	for _, m := range regexp.MustCompile(`"([^"]*)"`).FindAllStringSubmatch(string(raw), -1) {
		txt.WriteString(m[1])
	}

	_, p, ok := strings.Cut(txt.String(), "p=")
	if !ok {
		t.Fatal("no p= in the key record")
	}

	der, err := base64.StdEncoding.DecodeString(strings.TrimSpace(strings.Split(p, ";")[0]))
	if err != nil {
		t.Fatal(err)
	}

	k, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		t.Fatal(err)
	}

	pk, ok := k.(*rsa.PublicKey)
	if !ok {
		t.Fatal("not an RSA key")
	}

	return pk
}
