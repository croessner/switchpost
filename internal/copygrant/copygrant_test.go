package copygrant

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"strings"
	"testing"
	"time"
)

var (
	key = bytes.Repeat([]byte("k"), MinKey)
	now = time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
)

func testCopy() Copy {
	return Copy{ID: BranchID("p", "c", 1, "b"), Digest: sha256.Sum256([]byte("message")), Expires: now.Add(time.Hour),
		Sender: "srs@example.test", Recipient: "to@example.test", DSN: " RET=HDRS NOTIFY=NEVER", RequireTLS: true}
}

func TestRoundTrip(t *testing.T) {
	c := testCopy()
	tok := c.Sign(key)

	// An esmtp-value: printable, without "=" and space (RFC 5321 §4.1.2).
	if len(tok) > 200 || strings.ContainsAny(tok, "= \t") {
		t.Fatalf("token %q", tok)
	}

	p, err := Parse(tok, now)
	if err != nil {
		t.Fatal(err)
	}

	got, err := p.Verify(key, c.Sender, c.Recipient, c.DSN, true)
	if err != nil || got != c || got.Binding() != c.Binding() {
		t.Fatalf("verified %+v: %v", got, err)
	}
}

// TestBound: a token serves only the envelope, TLS requirement, bytes,
// expiry and key it was issued for.
func TestBound(t *testing.T) {
	c := testCopy()

	p, err := Parse(c.Sign(key), now)
	if err != nil {
		t.Fatal(err)
	}

	for name, verify := range map[string]func() (Copy, error){
		"sender":    func() (Copy, error) { return p.Verify(key, "other@example.test", c.Recipient, c.DSN, true) },
		"recipient": func() (Copy, error) { return p.Verify(key, c.Sender, "other@example.test", c.DSN, true) },
		"tls":       func() (Copy, error) { return p.Verify(key, c.Sender, c.Recipient, c.DSN, false) },
		"dsn":       func() (Copy, error) { return p.Verify(key, c.Sender, c.Recipient, " RET=HDRS", true) },
		"key": func() (Copy, error) {
			return p.Verify(bytes.Repeat([]byte("x"), MinKey), c.Sender, c.Recipient, c.DSN, true)
		},
		"short key": func() (Copy, error) { return p.Verify(key[:MinKey-1], c.Sender, c.Recipient, c.DSN, true) },
		// The boundary between two fields is part of what is signed.
		"shifted": func() (Copy, error) { return p.Verify(key, c.Sender+"t", c.Recipient[1:], c.DSN, true) },
	} {
		if _, err := verify(); !errors.Is(err, ErrRefused) {
			t.Errorf("%s: %v", name, err)
		}
	}

	f := strings.Split(c.Sign(key), ".")
	other := testCopy()
	other.ID, other.Digest = BranchID("p", "c", 2, "b"), sha256.Sum256([]byte("changed"))
	o := strings.Split(other.Sign(key), ".")

	for i, name := range map[int]string{1: "id", 2: "expiry", 3: "digest"} {
		g := append([]string{}, f...)
		if g[i] = o[i]; i == 2 {
			g[i] = "1797944401"
		}

		p, err := Parse(strings.Join(g, "."), now)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}

		if _, err := p.Verify(key, c.Sender, c.Recipient, c.DSN, true); !errors.Is(err, ErrRefused) {
			t.Errorf("changed %s: %v", name, err)
		}
	}
}

func TestParseRefuses(t *testing.T) {
	good := testCopy().Sign(key)
	f := strings.Split(good, ".")

	for name, s := range map[string]string{
		"empty": "", "version": "2" + good[1:], "fields": good + ".x", "missing": strings.Join(f[:4], "."),
		"short id": strings.Join([]string{f[0], f[1][:42], f[2], f[3], f[4]}, "."), "sign": strings.Join([]string{f[0], f[1], "+" + f[2], f[3], f[4]}, "."),
		"negative": strings.Join([]string{f[0], f[1], "-5", f[3], f[4]}, "."), "padding": strings.Join([]string{f[0], f[1] + "=", f[2], f[3], f[4]}, "."),
	} {
		if _, err := Parse(s, now); !errors.Is(err, ErrMalformed) {
			t.Errorf("%s: %v", name, err)
		}
	}

	for name, at := range map[string]time.Time{"expired": now.Add(time.Hour), "too far ahead": now.Add(time.Hour - MaxLife - time.Second)} {
		if _, err := Parse(good, at); !errors.Is(err, ErrExpired) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// TestDSN: the parameters appear in one order, an absent one not at all.
func TestDSN(t *testing.T) {
	set := map[string]string{"ORCPT": "rfc822;o@example.test", "RET": "FULL", "SIZE": "1", "NOTIFY": ""}

	got := DSN(func(k string) (string, bool) { v, ok := set[k]; return v, ok })
	if got != " RET=FULL NOTIFY= ORCPT=rfc822;o@example.test" {
		t.Fatalf("%q", got)
	}
}

// TestBranchID: names that join to the same text stay apart.
func TestBranchID(t *testing.T) {
	seen := map[[sha256.Size]byte]string{}

	for name, id := range map[string][sha256.Size]byte{
		"a": BranchID("p", "ctx", 1, "b"), "b": BranchID("pc", "tx", 1, "b"), "c": BranchID("p", "ctx1", 1, "b"),
		"d": BranchID("p", "ctx", 11, "b"), "e": BranchID("p", "ctx", 1, "1b"),
	} {
		if other, ok := seen[id]; ok {
			t.Errorf("%s and %s share an ID", name, other)
		}

		seen[id] = name
	}
}

func FuzzParse(f *testing.F) {
	f.Add(testCopy().Sign(key))
	f.Add("1....")
	f.Fuzz(func(t *testing.T, s string) {
		p, err := Parse(s, now)
		if err != nil {
			return
		}

		// Whatever parses has one spelling.
		c := p.copy
		if tok := strings.Split(c.Sign(key), "."); strings.Join(tok[:4], ".") != s[:strings.LastIndexByte(s, '.')] {
			t.Fatalf("%q parses as %q", s, tok[:4])
		}
	})
}

// TestVector fixes the token's form: srsmail carries the same vector for
// its own implementation.
func TestVector(t *testing.T) {
	c := Copy{ID: sha256.Sum256([]byte("branch")), Digest: sha256.Sum256([]byte("Subject: v\r\n\r\nbody\r\n")), Expires: time.Unix(1800000000, 0),
		Sender: "SRS0=x@srs.example", Recipient: "\"a b\"@dest.example", DSN: " RET=HDRS ENVID=e+2B1 NOTIFY=FAILURE,DELAY ORCPT=rfc822;o@dest.example", RequireTLS: true}

	const want = "1.84x2TIqgC2V49CVKTcbZtQ-I-pJuJw6nhZvRtwfNhmI.1800000000.Pn9zY4WbeKhRkNXrVsaWhDfrEX-Okw8ltYZJ1FTb-2g.mR4if8WH4ie2Pzr-pyIfPpj_5p-vfq3TphrPP0qw4fU"
	if got := c.Sign([]byte("0123456789abcdef0123456789abcdef")); got != want {
		t.Fatalf("token %s, want %s", got, want)
	}
}
