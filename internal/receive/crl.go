package receive

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"os"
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

// crlSet is the parsed CRL file of one listener.
type crlSet struct {
	path string
	now  func() time.Time

	mu      sync.Mutex
	checked time.Time
	mod     time.Time
	lists   []*x509.RevocationList
}

func newCRLSet(path string) (*crlSet, error) {
	c := &crlSet{path: path, now: time.Now}
	if err := c.load(); err != nil {
		return nil, err
	}

	return c, nil
}

// load reads and parses the file; on an error it changes nothing, so a
// renewal that cannot be read keeps the last good lists and is tried
// again at the next recheck.
func (c *crlSet) load() error {
	fi, err := os.Stat(c.path)
	if err != nil {
		return errors.New("client CRL: unreadable")
	}

	data, err := credfile.ReadPEM(c.path)
	if err != nil {
		return errors.New("client CRL: unreadable")
	}

	var lists []*x509.RevocationList

	for rest := data; ; {
		var b *pem.Block

		b, rest = pem.Decode(rest)
		if b == nil {
			break
		}

		if b.Type != "X509 CRL" {
			continue // a CA and CRL bundle also holds certificates
		}

		l, err := x509.ParseRevocationList(b.Bytes)
		if err != nil {
			return errors.New("client CRL: a CRL does not parse")
		}

		lists = append(lists, l)
	}

	if len(lists) == 0 {
		return errors.New("client CRL: no CRL")
	}

	c.lists, c.mod = lists, fi.ModTime()

	return nil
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
		_ = c.load()
	}

	return c.lists
}

// revoked reports whether a verified chain fails the CRL check: a
// certificate below the root whose issuer published a CRL here that is
// expired or lists it.
func (c *crlSet) revoked(chain []*x509.Certificate) bool {
	if c == nil {
		return false
	}

	lists, now := c.current(), c.now()

	for i := 0; i+1 < len(chain); i++ {
		cert, issuer := chain[i], chain[i+1]

		for _, l := range lists {
			if !bytes.Equal(l.RawIssuer, cert.RawIssuer) || l.CheckSignatureFrom(issuer) != nil {
				continue
			}

			if !l.NextUpdate.IsZero() && now.After(l.NextUpdate) {
				return true
			}

			for _, e := range l.RevokedCertificateEntries {
				if e.SerialNumber.Cmp(cert.SerialNumber) == 0 {
					return true
				}
			}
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
