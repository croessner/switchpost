// Package dkimsign signs a message that SwitchPost itself wrote with DKIM
// (RFC 6376, RFC 8463), for the reports of the TLS reporting service. Mail
// that passes through is signed elsewhere.
package dkimsign

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Signer signs for one domain and selector.
type Signer struct {
	domain, selector, algorithm string
	key                         crypto.Signer
}

// minRSA is the smallest RSA key to sign with (RFC 8301 §3.2 recommends it).
const minRSA = 2048

// New reads a private key in PEM form, PKCS #8 or PKCS #1: RSA of at least
// 2048 bits or Ed25519. Its errors never quote the key.
func New(domain, selector string, keyPEM []byte) (*Signer, error) {
	block, _ := pem.Decode(keyPEM)
	if block == nil {
		return nil, errors.New("dkim key: no PEM block")
	}

	var key any

	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		if key, err = x509.ParsePKCS1PrivateKey(block.Bytes); err != nil {
			return nil, errors.New("dkim key: neither a PKCS #8 nor a PKCS #1 private key")
		}
	}

	s := &Signer{domain: strings.ToLower(domain), selector: selector}

	switch k := key.(type) {
	case *rsa.PrivateKey:
		if k.N.BitLen() < minRSA {
			return nil, fmt.Errorf("dkim key: RSA with less than %d bits", minRSA)
		}

		s.key, s.algorithm = k, "rsa-sha256"
	case ed25519.PrivateKey:
		s.key, s.algorithm = k, "ed25519-sha256"
	default:
		return nil, errors.New("dkim key: want RSA or Ed25519")
	}

	return s, nil
}

// Sign returns the DKIM-Signature field, with its CRLF, that goes before msg.
// msg has CRLF line ends. Each name of fields is signed as often as the
// message has it and once more, so none can be added later (RFC 6376 §8.15).
// The whole body is signed: there is no l= tag.
func (s *Signer) Sign(msg []byte, fields []string, now time.Time) ([]byte, error) {
	head, body, ok := bytes.Cut(msg, []byte("\r\n\r\n"))
	if !ok {
		return nil, errors.New("dkim: the message has no body")
	}

	if bytes.Contains(bytes.ReplaceAll(msg, []byte("\r\n"), nil), []byte("\n")) {
		return nil, errors.New("dkim: a line does not end with CRLF")
	}

	header := unfold(string(head))

	var names []string

	h := sha256.New()

	for _, name := range fields {
		// The last field of a name is signed first (§5.4.2).
		for _, f := range slices.Backward(header) {
			if k, v, _ := strings.Cut(f, ":"); strings.EqualFold(strings.TrimRight(k, " \t"), name) {
				names = append(names, name)
				_, _ = h.Write([]byte(relaxed(k, v) + "\r\n"))
			}
		}

		names = append(names, name) // the absent one adds nothing to the hash
	}

	sum := sha256.Sum256(relaxedBody(body))
	value := " v=1; a=" + s.algorithm + "; c=relaxed/relaxed; d=" + s.domain + "; s=" + s.selector +
		";\r\n\tt=" + strconv.FormatInt(now.Unix(), 10) + "; h=" + foldNames(names) +
		";\r\n\tbh=" + base64.StdEncoding.EncodeToString(sum[:]) + ";\r\n\tb="

	_, _ = h.Write([]byte(relaxed("DKIM-Signature", strings.ReplaceAll(value, "\r\n", ""))))

	opts := crypto.SignerOpts(crypto.SHA256)
	if s.algorithm == "ed25519-sha256" {
		opts = crypto.Hash(0) // over the hash itself (RFC 8463 §3)
	}

	sig, err := s.key.Sign(rand.Reader, h.Sum(nil), opts)
	if err != nil {
		return nil, fmt.Errorf("dkim: %w", err)
	}

	b := base64.StdEncoding.EncodeToString(sig)

	var out strings.Builder

	out.WriteString("DKIM-Signature:" + value)

	for len(b) > 70 {
		out.WriteString(b[:70] + "\r\n\t ")
		b = b[70:]
	}

	out.WriteString(b + "\r\n")

	return []byte(out.String()), nil
}

// foldNames joins the h= names with colons, folding long lists between them.
func foldNames(names []string) string {
	var b strings.Builder

	width := 40 // the tags before it on the line

	for i, n := range names {
		if i > 0 {
			b.WriteByte(':')
		}

		if width += len(n) + 1; width > 76 {
			b.WriteString("\r\n\t ")

			width = len(n) + 9
		}

		b.WriteString(n)
	}

	return b.String()
}

// unfold splits a header into its fields, each on one line.
func unfold(head string) []string {
	var out []string

	for line := range strings.SplitSeq(head, "\r\n") {
		if len(out) > 0 && line != "" && (line[0] == ' ' || line[0] == '\t') {
			out[len(out)-1] += line

			continue
		}

		out = append(out, line)
	}

	return out
}

// relaxed is the relaxed form of an unfolded field (RFC 6376 §3.4.2).
func relaxed(name, value string) string {
	return strings.ToLower(strings.TrimRight(name, " \t")) + ":" + strings.Trim(squeeze(value), " ")
}

func squeeze(s string) string {
	var b strings.Builder

	space := false

	for i := range len(s) {
		if s[i] == ' ' || s[i] == '\t' {
			space = true

			continue
		}

		if space {
			b.WriteByte(' ')

			space = false
		}

		b.WriteByte(s[i])
	}

	if space {
		b.WriteByte(' ')
	}

	return b.String()
}

// relaxedBody is the relaxed form of a body (RFC 6376 §3.4.4).
func relaxedBody(body []byte) []byte {
	lines := strings.Split(string(body), "\r\n")

	for i, l := range lines {
		lines[i] = strings.TrimRight(squeeze(l), " ")
	}

	for len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}

	if len(lines) == 0 {
		return nil
	}

	return []byte(strings.Join(lines, "\r\n") + "\r\n")
}
