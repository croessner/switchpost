package receive

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"time"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/credfile"
)

// listenerTLS is the server TLS of one listener: the configuration the
// smtp session uses and the pool that decides whether a presented client
// certificate verified.
type listenerTLS struct {
	cfg      *tls.Config
	implicit bool
	required bool
	clientCA *x509.CertPool // nil without client certificates
	crl      *crlSet        // tls.client_crl_file; nil without
}

// buildTLS reads the certificates of every profile the listeners use. A
// missing, oversized or unparsable file or a key that does not match its
// chain stops the role before any listener opens. Errors never contain
// file content.
func buildTLS(ls map[string]config.Listener, profiles map[string]config.TLSProfile) (map[string]*listenerTLS, error) {
	built := map[string]*listenerTLS{}
	cache := map[string]*listenerTLS{}

	for _, name := range sortedNames(ls) {
		l := ls[name]
		if l.TLSMode == "none" || l.TLSMode == "" {
			continue
		}

		ref := string(l.TLSProfile)

		base, ok := cache[ref]
		if !ok {
			p, found := profiles[ref]
			if !found {
				return nil, fmt.Errorf("listener %s: unknown TLS profile %s", name, ref)
			}

			var err error
			if base, err = serverTLS(p); err != nil {
				return nil, fmt.Errorf("TLS profile %s: %w", ref, err)
			}

			cache[ref] = base
		}

		built[name] = &listenerTLS{
			cfg: base.cfg, clientCA: base.clientCA, crl: base.crl,
			implicit: l.TLSMode == "implicit", required: l.TLSMode == "starttls_required",
		}
	}

	return built, nil
}

func serverTLS(p config.TLSProfile) (*listenerTLS, error) {
	if len(p.Certificates) == 0 {
		return nil, errors.New("no certificate")
	}

	cfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if p.MinVersion == "1.3" {
		cfg.MinVersion = tls.VersionTLS13
	}

	for i, c := range p.Certificates {
		chain, err := readPEM(c.Chain.FilePath())
		if err != nil {
			return nil, fmt.Errorf("certificate %d chain: %w", i, err)
		}

		key, err := readPEM(c.PrivateKey.FilePath())
		if err != nil {
			return nil, fmt.Errorf("certificate %d key: %w", i, err)
		}

		pair, err := tls.X509KeyPair(chain, key)
		if err != nil {
			return nil, fmt.Errorf("certificate %d: chain and key do not form a key pair", i)
		}

		cfg.Certificates = append(cfg.Certificates, pair)
	}

	out := &listenerTLS{cfg: cfg}

	switch p.ClientAuth {
	case "none", "":
		return out, nil
	case "request":
		// A certificate only for its fingerprint: nothing verifies it.
		cfg.ClientAuth = tls.RequestClientCert

		return out, nil
	}

	if err := clientAuthTLS(out, p); err != nil {
		return nil, err
	}

	return out, nil
}

// clientAuthTLS adds the client CA, the CRL file and the handshake mode
// of verify_if_given and require_and_verify.
func clientAuthTLS(out *listenerTLS, p config.TLSProfile) error {
	cfg := out.cfg

	ca, err := readPEM(p.ClientCAFile)
	if err != nil {
		return fmt.Errorf("client CA: %w", err)
	}

	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca) {
		return errors.New("client CA: no certificate")
	}

	out.clientCA = pool
	cfg.ClientCAs = pool

	if p.ClientCRLFile != "" {
		if out.crl, err = newCRLSet(p.ClientCRLFile, pemCertificates(ca)); err != nil {
			return err
		}

		// require_and_verify ends the handshake of a revoked
		// certificate too.
		crl := out.crl
		cfg.VerifyConnection = func(st tls.ConnectionState) error {
			for _, chain := range st.VerifiedChains {
				if !crl.revoked(chain) {
					return nil
				}
			}

			if len(st.VerifiedChains) > 0 {
				return errors.New("client certificate revoked")
			}

			return nil
		}
	}

	// verify_if_given requests a certificate and lets the session record
	// whether it verified; only require_and_verify ends the handshake on a
	// missing or invalid certificate.
	cfg.ClientAuth = tls.RequestClientCert
	if p.ClientAuth == "require_and_verify" {
		cfg.ClientAuth = tls.RequireAndVerifyClientCert
	}

	return nil
}

func readPEM(path string) ([]byte, error) { return credfile.ReadPEM(path) }

// clientVerified reports whether the client presented a certificate that
// chains to the listener's client CA for client authentication and that
// tls.client_crl_file does not revoke.
func (t *listenerTLS) clientVerified(st tls.ConnectionState) bool {
	v, _ := t.clientCert(st)

	return v
}

// clientCert reports whether the client's certificate verified, and
// its fingerprint for smtpd.tls_client_fingerprint_in. A certificate that
// chains to the client CA but is revoked neither verifies nor has a
// fingerprint; one outside the CA keeps its fingerprint, as with Postfix
// relay_clientcerts.
func (t *listenerTLS) clientCert(st tls.ConnectionState) (verified bool, fingerprint string) {
	if t == nil || len(st.PeerCertificates) == 0 {
		return false, ""
	}

	fp := certFingerprint(st.PeerCertificates[0].Raw)
	if t.clientCA == nil {
		return false, fp
	}

	chains := st.VerifiedChains // verified in the handshake (require_and_verify)
	if len(chains) == 0 {
		inter := x509.NewCertPool()
		for _, c := range st.PeerCertificates[1:] {
			inter.AddCert(c)
		}

		chains, _ = st.PeerCertificates[0].Verify(x509.VerifyOptions{
			Roots: t.clientCA, Intermediates: inter, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		})
	}

	if len(chains) == 0 {
		// A foreign certificate keeps its fingerprint; one naming an
		// issuer with a CRL here cannot be checked against it (expired,
		// or an intermediate missing) and keeps none.
		if t.crl.covers(st.PeerCertificates[0]) {
			return false, ""
		}

		return false, fp
	}

	for _, chain := range chains {
		if !t.crl.revoked(chain) {
			return true, fp
		}
	}

	return false, ""
}

// warnCertificates logs server certificates outside their validity period.
// They still load: replacing them needs a restart, and refusing to start
// would take the listener down with them.
func warnCertificates(ls map[string]*listenerTLS, now time.Time, log *slog.Logger) {
	seen := map[*x509.Certificate]bool{}

	for _, name := range slices.Sorted(maps.Keys(ls)) {
		for _, c := range ls[name].cfg.Certificates {
			leaf := c.Leaf
			if leaf == nil || seen[leaf] {
				continue
			}

			seen[leaf] = true

			if now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
				log.Warn("server certificate outside its validity period", "listener", name,
					"not_before", leaf.NotBefore.UTC().Format(time.RFC3339), "not_after", leaf.NotAfter.UTC().Format(time.RFC3339))
			}
		}
	}
}

// pemCertificates parses the certificates of a PEM file; blocks that do
// not parse are left out (the pool has refused a file without any).
func pemCertificates(data []byte) []*x509.Certificate {
	var out []*x509.Certificate

	for rest := data; ; {
		var b *pem.Block

		b, rest = pem.Decode(rest)
		if b == nil {
			return out
		}

		if c, err := x509.ParseCertificate(b.Bytes); b.Type == "CERTIFICATE" && err == nil {
			out = append(out, c)
		}
	}
}
