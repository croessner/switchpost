package dkimsign

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"regexp"
	"strings"
	"testing"
	"time"
)

func keyPEM(t *testing.T, key any) []byte {
	t.Helper()

	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}

	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}

const message = "From: <r@example.test>\r\nTo: <x@example.net>\r\nX-Twice: one\r\nX-Twice:  two\t words \r\n" +
	"Subject: Report\r\n\tDomain:   example.net\r\n\r\nLine  one \r\n\r\nlast\t\tline\r\n\r\n\r\n"

// TestCanonical is the example of RFC 6376 §3.4.5.
func TestCanonical(t *testing.T) {
	got := ""

	for _, f := range unfold("A: X\r\nB : Y\t\r\n\tZ  ") {
		k, v, _ := strings.Cut(f, ":")
		got += relaxed(k, v) + "\r\n"
	}

	if got != "a:X\r\nb:Y Z\r\n" {
		t.Errorf("header %q", got)
	}

	for in, want := range map[string]string{" C \r\nD \t E\r\n\r\n\r\n": " C\r\nD E\r\n", "": "", "\r\n\r\n": "", "x": "x\r\n", "a\r\n \t\r\n\r\nb": "a\r\n\r\n\r\nb\r\n", " \t": "", "a \r": "a \r\r\n"} {
		// In one piece and octet by octet.
		sum := sha256.Sum256([]byte(want))
		one, all := NewBodyHash(), NewBodyHash()
		_, _ = all.Write([]byte(in))

		for i := range len(in) {
			_, _ = one.Write([]byte{in[i]})
		}

		if string(all.Sum()) != string(sum[:]) || string(one.Sum()) != string(sum[:]) {
			t.Errorf("body %q is not hashed as %q", in, want)
		}
	}
}

// TestSign: the signature covers what it says, over the bytes a verifier
// computes from the finished message.
func TestSign(t *testing.T) {
	rk, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}

	_, ek, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	for alg, key := range map[string]crypto.Signer{"rsa-sha256": rk, "ed25519-sha256": ek} {
		s, err := New("Example.test", "sel", keyPEM(t, key))
		if err != nil {
			t.Fatal(err)
		}

		field, err := s.Sign([]byte(message), []string{"From", "To", "Subject", "X-Twice"}, time.Unix(1766448000, 0))
		if err != nil {
			t.Fatal(err)
		}

		flat := strings.ReplaceAll(strings.TrimSuffix(string(field), "\r\n"), "\r\n", "")
		value := strings.TrimPrefix(flat, "DKIM-Signature:")
		plain := strings.NewReplacer(" ", "", "\t", "").Replace(value)

		if !strings.HasPrefix(plain, "v=1;a="+alg+";c=relaxed/relaxed;d=example.test;s=sel;t=1766448000;h=From:From:To:To:Subject:Subject:X-Twice:X-Twice:X-Twice;bh=") || strings.Contains(plain, ";l=") {
			t.Errorf("%s: %s", alg, plain)
		}

		body := sha256.Sum256([]byte("Line one\r\n\r\nlast line\r\n"))
		if !strings.Contains(plain, "bh="+base64.StdEncoding.EncodeToString(body[:])+";") {
			t.Errorf("%s: body hash in %s", alg, plain)
		}

		b := plain[strings.LastIndex(plain, ";b=")+3:]
		unsigned := regexp.MustCompile(`b=[^;]*$`).ReplaceAllString(value, "b=")
		digest := sha256.Sum256([]byte("from:<r@example.test>\r\nto:<x@example.net>\r\nsubject:Report Domain: example.net\r\nx-twice:two words\r\nx-twice:one\r\n" + relaxed("dkim-signature", unsigned)))

		sig, err := base64.StdEncoding.DecodeString(b)
		if err != nil {
			t.Fatal(err)
		}

		if alg == "rsa-sha256" && rsa.VerifyPKCS1v15(&rk.PublicKey, crypto.SHA256, digest[:], sig) != nil ||
			alg == "ed25519-sha256" && !ed25519.Verify(ek.Public().(ed25519.PublicKey), digest[:], sig) {
			t.Errorf("%s: the signature does not verify", alg)
		}
	}
}

// TestRefusals: weak and foreign keys and a message with bare line feeds are
// refused, and no error quotes the key.
func TestRefusals(t *testing.T) {
	weak, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}

	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	for what, in := range map[string][]byte{
		"a weak key": keyPEM(t, weak), "another algorithm": keyPEM(t, ec), "no PEM": []byte("s3cr3t"),
		"no key": pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("s3cr3t")}),
	} {
		if _, err := New("example.test", "sel", in); err == nil || strings.Contains(err.Error(), "s3cr3t") {
			t.Errorf("%s: %v", what, err)
		}
	}

	_, ek, _ := ed25519.GenerateKey(rand.Reader)

	s, err := New("example.test", "sel", keyPEM(t, ek))
	if err != nil {
		t.Fatal(err)
	}

	for _, bad := range []string{"From: a\r\n", "From: a\n\r\n\r\nx\r\n", "From: a\r\n\r\nx\ny\r\n"} {
		if _, err := s.Sign([]byte(bad), []string{"From"}, time.Now()); err == nil {
			t.Errorf("signed %q", bad)
		}
	}
}
