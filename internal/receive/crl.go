package receive

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"log/slog"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/croessner/switchpost/internal/credfile"
)

// Client certificate revocation (tls.client_crl_file, M5) and
// fingerprints (smtpd.tls_client_fingerprint_in). A certificate whose
// issuer has a CRL in the file is verified only while that CRL is
// current and does not list it; an expired CRL fails closed. An issuer
// without a CRL in the file is not checked. The file is read again when
// it changes, at most every crlRecheck, so a renewed CRL needs no
// restart.

// crlRecheck bounds how often the CRL file's modification time is read.
const crlRecheck = 10 * time.Second

// crlLabel finds the CRL label in text outside the blocks that decoded:
// a damaged, truncated or prefixed delimiter (such as one behind a byte
// order mark) leaves its block undecoded, and any trace of the label
// there refuses the whole file. Annotations must not name the label.
var crlLabel = regexp.MustCompile(`(?i)X509[ \t]*CRL`)

// crlSkew tolerates a CRL issued on a host whose clock runs slightly
// ahead.
const crlSkew = 5 * time.Minute

// crlSet is the parsed CRL file of one listener.
type crlSet struct {
	path string
	cas  []*x509.Certificate // tls.client_ca_file: every CRL is signed by one
	now  func() time.Time
	log  *slog.Logger // a refused renewal; nil logs nothing

	mu      sync.Mutex
	checked time.Time
	mod     time.Time
	refused time.Time // modification time of the last refused renewal
	lists   []*x509.RevocationList
}

func newCRLSet(path string, cas []*x509.Certificate) (*crlSet, error) {
	c := &crlSet{path: path, cas: cas, now: time.Now}
	if err := c.load(); err != nil {
		return nil, err
	}

	return c, nil
}

// load reads and checks the whole file and replaces the lists only when
// every CRL in it is sound: an error changes nothing, so a renewal that
// cannot be read, has a damaged block or signature, or lacks an expiry
// keeps the last good lists and is tried again at the next recheck.
func (c *crlSet) load() error {
	fi, err := os.Stat(c.path)
	if err != nil {
		return errors.New("client CRL: unreadable")
	}

	data, err := credfile.ReadPEM(c.path)
	if err != nil {
		return errors.New("client CRL: unreadable")
	}

	lists, err := parseCRLs(data, c.cas)
	if err != nil {
		return err
	}

	c.lists, c.mod = lists, fi.ModTime()

	return nil
}

// parseCRLs parses every CRL of a PEM file (a CA and CRL bundle also
// holds certificates) and checks it against the client CA certificates.
// A CRL block that does not decode refuses the whole file: pem.Decode
// would skip it silently. Text around the blocks, as openssl -text
// writes it, is allowed.
func parseCRLs(data []byte, cas []*x509.Certificate) ([]*x509.RevocationList, error) {
	var lists []*x509.RevocationList

	for rest := data; ; {
		b, next := pem.Decode(rest)
		if b == nil {
			if crlLabel.Match(rest) {
				return nil, errors.New("client CRL: a block does not decode")
			}

			break
		}

		// The text pem.Decode skipped before the block it decoded.
		seg := rest[:len(rest)-len(next)]
		if crlLabel.Match(seg[:bytes.LastIndex(seg, []byte("-----BEGIN "+b.Type))]) {
			return nil, errors.New("client CRL: a block does not decode")
		}

		rest = next

		switch {
		case b.Type != "X509 CRL" && crlLabel.MatchString(b.Type):
			// A spelling such as "X509  CRL" decodes but is no CRL block.
			return nil, errors.New("client CRL: a block does not decode")
		case b.Type != "X509 CRL":
			continue
		}

		l, err := x509.ParseRevocationList(b.Bytes)
		if err != nil {
			return nil, errors.New("client CRL: a CRL does not parse")
		}

		if err := checkCRL(l, cas); err != nil {
			return nil, err
		}

		lists = append(lists, l)
	}

	if len(lists) == 0 {
		return nil, errors.New("client CRL: no CRL")
	}

	return lists, nil
}

// checkCRL requires an expiry and a signature of a client CA
// certificate with the CRL's issuer name (RFC 5280 §6.3.3).
func checkCRL(l *x509.RevocationList, cas []*x509.Certificate) error {
	if l.NextUpdate.IsZero() {
		return errors.New("client CRL: a CRL without next update")
	}

	for _, ca := range cas {
		if bytes.Equal(ca.RawSubject, l.RawIssuer) && l.CheckSignatureFrom(ca) == nil {
			return nil
		}
	}

	return errors.New("client CRL: a CRL not signed by a certificate of tls.client_ca_file")
}

// current returns the lists, reading the file again after a change.
func (c *crlSet) current() []*x509.RevocationList {
	c.mu.Lock()
	defer c.mu.Unlock()

	now := c.now()
	if now.Sub(c.checked) < crlRecheck {
		return c.lists
	}

	c.checked = now

	if fi, err := os.Stat(c.path); err == nil && !fi.ModTime().Equal(c.mod) {
		if err := c.load(); err != nil && !fi.ModTime().Equal(c.refused) {
			// Once per version of the file, not at every recheck.
			c.refused = fi.ModTime()
			if c.log != nil {
				c.log.Warn("client CRL renewal refused, previous lists stay", "file", c.path, "error", err)
			}
		}
	}

	return c.lists
}

// covers reports whether a CRL here names the certificate's issuer: its
// revocation status is then known only through a verified chain.
func (c *crlSet) covers(cert *x509.Certificate) bool {
	if c == nil {
		return false
	}

	for _, l := range c.current() {
		if bytes.Equal(l.RawIssuer, cert.RawIssuer) {
			return true
		}
	}

	return false
}

// revoked reports whether a verified chain fails the CRL check. A
// certificate below the root is identified by issuer name and serial
// (RFC 5280 §4.1.2.2): every CRL here for its issuer name counts, signed
// by any client CA key of that name (load checked the signatures), so a
// CA key rollover neither splits nor drops revocations. One such CRL
// that is not yet or no longer current fails closed.
func (c *crlSet) revoked(chain []*x509.Certificate) bool {
	if c == nil {
		return false
	}

	lists, now := c.current(), c.now()

	for _, cert := range chain[:max(len(chain)-1, 0)] {
		for _, l := range lists {
			if !bytes.Equal(l.RawIssuer, cert.RawIssuer) {
				continue
			}

			if now.Add(crlSkew).Before(l.ThisUpdate) || now.After(l.NextUpdate) || listed(l, cert) {
				return true
			}
		}
	}

	return false
}

func listed(l *x509.RevocationList, cert *x509.Certificate) bool {
	for _, e := range l.RevokedCertificateEntries {
		if e.SerialNumber.Cmp(cert.SerialNumber) == 0 {
			return true
		}
	}

	return false
}

// certFingerprint is the SHA-256 fingerprint of a DER certificate in
// lower-case hex, as smtpd.tls_client_fingerprint_in compares it.
func certFingerprint(der []byte) string {
	sum := sha256.Sum256(der)

	return hex.EncodeToString(sum[:])
}

// fingerprints is the compared form of configured fingerprints (hex,
// any case, colons allowed); nil without any.
func fingerprints(list []string) map[string]bool {
	if len(list) == 0 {
		return nil
	}

	out := make(map[string]bool, len(list))
	for _, s := range list {
		out[strings.ToLower(strings.ReplaceAll(s, ":", ""))] = true
	}

	return out
}

// certIn: an absent list does not constrain; a list needs the session's
// certificate in it.
func certIn(certs map[string]bool, fp string) bool {
	return certs == nil || certs[fp]
}
