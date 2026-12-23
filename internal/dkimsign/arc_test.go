package dkimsign

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

const forwarded = "DKIM-Signature: v=1; a=rsa-sha256; d=author.test; s=x; h=From; bh=x; b=y\r\nFrom: A <a@author.test>\r\nTo: list@example.test\r\nSubject: hello\r\n\tworld\r\nDate: x\r\n\r\nbody \r\n\r\n"

func split(t *testing.T, msg string) ([]string, string) {
	t.Helper()

	head, body, ok := strings.Cut(msg, "\r\n\r\n")
	if !ok {
		t.Fatal("no body")
	}

	return unfold(head), body
}

func verified(t *testing.T, pub crypto.PublicKey, input, b string) bool {
	t.Helper()

	sig, err := base64.StdEncoding.DecodeString(b)
	if err != nil {
		t.Fatal(err)
	}

	sum := sha256.Sum256([]byte(input))

	if k, ok := pub.(ed25519.PublicKey); ok {
		return ed25519.Verify(k, sum[:], sig)
	}

	return rsa.VerifyPKCS1v15(pub.(*rsa.PublicKey), crypto.SHA256, sum[:], sig) == nil
}

var emptied = regexp.MustCompile(`([;\s]b=)[^;]*$`)

func canonical(field string) string {
	k, v, _ := strings.Cut(field, ":")

	return relaxed(k, v)
}

// checkChain verifies every seal of a message and its newest message signature, as
// RFC 8617 §5.2 tells a validator to, and returns the chain statuses.
func checkChain(t *testing.T, pub crypto.PublicKey, msg string) []string {
	t.Helper()

	header, body := split(t, msg)

	sets, err := arcSets(header)
	if err != nil || len(sets) == 0 {
		t.Fatalf("sets %d %v", len(sets), err)
	}

	var (
		status []string
		chain  string
	)

	for i, set := range sets {
		_, seal, _ := strings.Cut(set[2], ":")
		chain += canonical(set[0]) + "\r\n" + canonical(set[1]) + "\r\n"

		if !verified(t, pub, chain+relaxed(arcSeal, emptied.ReplaceAllString(seal, "$1")), tag(seal, "b")) {
			t.Errorf("seal %d does not verify", i+1)
		}

		chain += canonical(set[2]) + "\r\n"

		status = append(status, tag(seal, "cv"))
	}

	_, sig, _ := strings.Cut(sets[len(sets)-1][1], ":")
	hash := NewBodyHash()
	_, _ = hash.Write([]byte(body))

	if tag(sig, "bh") != base64.StdEncoding.EncodeToString(hash.Sum()) {
		t.Error("body hash")
	}

	left := slices.Clone(header)
	input := ""

	for name := range strings.SplitSeq(tag(sig, "h"), ":") {
		for i, f := range slices.Backward(left) {
			if k, _, _ := strings.Cut(f, ":"); sameName(k, name) {
				input += canonical(f) + "\r\n"
				left = slices.Delete(left, i, i+1)

				break
			}
		}
	}

	if !verified(t, pub, input+relaxed(arcMessage, emptied.ReplaceAllString(sig, "$1")), tag(sig, "b")) {
		t.Error("message signature does not verify")
	}

	return status
}

func sealOnce(s *Signer, header []string, body, results string, valid bool) (string, error) {
	h := NewBodyHash()
	_, _ = h.Write([]byte(body))

	set, err := s.Seal(header, h.Sum(), results, valid, time.Unix(1766448000, 0))

	return string(set), err
}

// TestSeal (M17.4): two hops seal one after the other, with either key; the chain
// verifies as a validator reads it, and the report arrives as it was given.
func TestSeal(t *testing.T) {
	rk, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}

	_, ek, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	for _, key := range []crypto.Signer{rk, ek} {
		s, err := New("example.test", "arc", keyPEM(t, key))
		if err != nil {
			t.Fatal(err)
		}

		msg := forwarded

		for hop, want := range []string{"none", "none pass", "none pass pass"} {
			header, body := split(t, msg)

			set, err := sealOnce(s, header, body, `mx.example.test; spf=fail smtp.mailfrom=a@author.test; dkim=pass header.b="x; y" policy.long=`+strings.Repeat("x", 100)+` policy.longer=`+strings.Repeat("y", 100), true)
			if err != nil {
				t.Fatal(err)
			}

			msg = set + msg

			if got := strings.Join(checkChain(t, key.Public(), msg), " "); got != want {
				t.Errorf("hop %d: chain %s, want %s", hop+1, got, want)
			}

			if !strings.Contains(Unfold([]byte(set)), `; mx.example.test;	 spf=fail smtp.mailfrom=a@author.test;	 dkim=pass header.b="x; y"`) || !strings.Contains(set, "\r\n\t policy.longer=y") {
				t.Errorf("report in %q", set)
			}

			for line := range strings.SplitSeq(set, "\r\n") {
				if len(line) > 200 {
					t.Errorf("a line of %d octets", len(line))
				}
			}

			// A list footer after the seal breaks the message signature only.
			if hop == 0 && strings.Contains(tag(set, "h"), "arc") {
				t.Error("the message signature names an ARC field")
			}
		}
	}
}

// TestSealRefuses: a chain nobody vouches for, a failed one and a broken one are
// not continued.
func TestSealRefuses(t *testing.T) {
	_, ek, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	s, err := New("example.test", "arc", keyPEM(t, ek))
	if err != nil {
		t.Fatal(err)
	}

	set := func(i, cv string) string {
		return "ARC-Seal: i=" + i + "; cv=" + cv + "; b=x\r\nARC-Message-Signature: i=" + i + "; b=x\r\nARC-Authentication-Results: i=" + i + "; a.test; none\r\n"
	}

	for name, tc := range map[string]struct {
		before string
		valid  bool
		ok     bool
	}{
		"first":            {"", false, true},
		"valid":            {set("1", "none"), true, true},
		"not vouched for":  {set("1", "none"), false, false},
		"failed":           {set("2", "fail") + set("1", "none"), true, false},
		"gap":              {set("3", "pass") + set("1", "none"), true, false},
		"starts at two":    {set("2", "pass"), true, false},
		"twice":            {set("1", "none") + set("1", "none"), true, false},
		"without a seal":   {strings.SplitN(set("1", "none"), "\r\n", 2)[1], true, false},
		"instance zero":    {set("0", "none"), true, false},
		"instance too big": {set("51", "none"), true, false},
		"no number":        {set("x", "none"), true, false},
	} {
		header, body := split(t, tc.before+forwarded)

		if _, err := sealOnce(s, header, body, "mx.example.test; spf=pass", tc.valid); (err == nil) != tc.ok || err != nil && !errors.Is(err, ErrChain) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestSigned(t *testing.T) {
	header, _ := split(t, forwarded)
	if !Signed(header, "Author.test") || Signed(header, "example.test") {
		t.Error("signature of the domain")
	}
}
