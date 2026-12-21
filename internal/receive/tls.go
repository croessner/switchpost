package receive

import (
	"crypto/tls"
	"crypto/x509"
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
			cfg: base.cfg, clientCA: base.clientCA,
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

	if p.ClientAuth == "none" || p.ClientAuth == "" {
		return out, nil
	}

	ca, err := readPEM(p.ClientCAFile)
	if err != nil {
		return nil, fmt.Errorf("client CA: %w", err)
	}

	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca) {
		return nil, errors.New("client CA: no certificate")
	}

	out.clientCA = pool
	cfg.ClientCAs = pool

	// verify_if_given requests a certificate and lets the session record
	// whether it verified; only require_and_verify ends the handshake on a
	// missing or invalid certificate.
	cfg.ClientAuth = tls.RequestClientCert
	if p.ClientAuth == "require_and_verify" {
		cfg.ClientAuth = tls.RequireAndVerifyClientCert
	}

	return out, nil
}

func readPEM(path string) ([]byte, error) { return credfile.ReadPEM(path) }

// clientVerified reports whether the client presented a certificate that
// chains to the listener's client CA for client authentication.
func (t *listenerTLS) clientVerified(st tls.ConnectionState) bool {
	if t == nil || t.clientCA == nil || len(st.PeerCertificates) == 0 {
		return false
	}

	if len(st.VerifiedChains) > 0 {
		return true // verified in the handshake (require_and_verify)
	}

	inter := x509.NewCertPool()
	for _, c := range st.PeerCertificates[1:] {
		inter.AddCert(c)
	}

	_, err := st.PeerCertificates[0].Verify(x509.VerifyOptions{
		Roots: t.clientCA, Intermediates: inter, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	})

	return err == nil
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
