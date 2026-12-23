// Package dkimsign signs with DKIM (RFC 6376, RFC 8463): the reports of the TLS
// reporting service, and what an instance's own users send. It seals what an
// instance passes on with ARC (RFC 8617). It verifies nothing.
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
	"hash"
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
// msg has CRLF line ends. The fields are those of Field; the whole body is signed:
// there is no l= tag.
func (s *Signer) Sign(msg []byte, fields []string, now time.Time) ([]byte, error) {
	head, body, ok := bytes.Cut(msg, []byte("\r\n\r\n"))
	if !ok {
		return nil, errors.New("dkim: the message has no body")
	}

	if bytes.Contains(bytes.ReplaceAll(msg, []byte("\r\n"), nil), []byte("\n")) {
		return nil, errors.New("dkim: a line does not end with CRLF")
	}

	h := NewBodyHash()
	_, _ = h.Write(body)

	return s.Field(unfold(string(head)), h.Sum(), fields, now)
}

// Field returns the DKIM-Signature field, with its CRLF, for a message with these
// header fields, each unfolded to one line, and the hash of its body. Each name
// of fields is signed as often as the message has it and once more, so none can
// be added later (RFC 6376 §8.15).
func (s *Signer) Field(header []string, bodyHash []byte, fields []string, now time.Time) ([]byte, error) {
	return s.signature("DKIM-Signature", "v=1", header, bodyHash, fields, now)
}

// signature signs header fields and the body under a DKIM-Signature, or an
// ARC-Message-Signature, whose tags are the same but for the first.
func (s *Signer) signature(field, first string, header []string, bodyHash []byte, fields []string, now time.Time) ([]byte, error) {
	var names []string

	h := sha256.New()

	for _, name := range fields {
		// The last field of a name is signed first (§5.4.2).
		for _, f := range slices.Backward(header) {
			if k, v, _ := strings.Cut(f, ":"); sameName(k, name) {
				names = append(names, name)
				_, _ = h.Write([]byte(relaxed(k, v) + "\r\n"))
			}
		}

		names = append(names, name) // the absent one adds nothing to the hash
	}

	value := " " + first + "; a=" + s.algorithm + "; c=relaxed/relaxed; d=" + s.domain + "; s=" + s.selector +
		";\r\n\tt=" + strconv.FormatInt(now.Unix(), 10) + "; h=" + foldNames(names) +
		";\r\n\tbh=" + base64.StdEncoding.EncodeToString(bodyHash) + ";\r\n\tb="

	return s.finish(field, value, h)
}

// finish signs what h has taken in and the field itself without its signature,
// and returns the field with it.
func (s *Signer) finish(field, value string, h hash.Hash) ([]byte, error) {
	_, _ = h.Write([]byte(relaxed(field, strings.ReplaceAll(value, "\r\n", ""))))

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

	out.WriteString(field + ":" + value)

	for len(b) > 70 {
		out.WriteString(b[:70] + "\r\n\t ")
		b = b[70:]
	}

	out.WriteString(b + "\r\n")

	return []byte(out.String()), nil
}

func sameName(field, name string) bool {
	return strings.EqualFold(strings.TrimRight(field, " \t"), name)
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

// BodyHash takes a body in pieces and hashes its relaxed form (RFC 6376 §3.4.4).
type BodyHash struct {
	h   hash.Hash
	buf []byte
	// space is white space not yet written, text a line with something in it,
	// empty the empty lines not yet written: those at the end do not count.
	space, text, cr bool
	empty           int
}

// NewBodyHash returns one for an empty body.
func NewBodyHash() *BodyHash { return &BodyHash{h: sha256.New()} }

// Write never fails.
func (b *BodyHash) Write(p []byte) (int, error) {
	for _, c := range p {
		b.octet(c)
	}

	b.flush()

	return len(p), nil
}

func (b *BodyHash) octet(c byte) {
	if b.cr {
		b.cr = false

		if c == '\n' {
			b.line()

			return
		}

		b.char('\r')
	}

	switch c {
	case '\r':
		b.cr = true
	case ' ', '\t':
		b.space = true
	default:
		b.char(c)
	}
}

func (b *BodyHash) line() {
	if b.text {
		b.buf = append(b.buf, '\r', '\n')
	} else {
		b.empty++
	}

	b.text, b.space = false, false
}

func (b *BodyHash) char(c byte) {
	for ; b.empty > 0; b.empty-- {
		b.buf = append(b.buf, '\r', '\n')

		if len(b.buf) > 32<<10 {
			b.flush()
		}
	}

	if b.space {
		b.buf = append(b.buf, ' ')
		b.space = false
	}

	b.buf = append(b.buf, c)
	b.text = true

	if len(b.buf) > 32<<10 {
		b.flush()
	}
}

func (b *BodyHash) flush() {
	_, _ = b.h.Write(b.buf)
	b.buf = b.buf[:0]
}

// Sum ends the body, which counts as ending with a line break.
func (b *BodyHash) Sum() []byte {
	if b.cr {
		b.cr = false
		b.char('\r')
	}

	if b.text {
		b.line()
	}

	b.flush()

	return b.h.Sum(nil)
}
