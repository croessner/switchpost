// Package credfile reads protected files of a configuration: secrets,
// certificates and CA bundles, and builds client TLS configurations from
// TLS profiles. Roles that dial authenticated services share it.
package credfile

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/croessner/switchpost/internal/config"
)

// ReadPEM reads a protected regular file of at most
// config.MaxSecretFileBytes. Errors never carry the content.
func ReadPEM(path string) ([]byte, error) {
	f, err := os.Open(path) //nolint:gosec // a configured protected file
	if err != nil {
		return nil, errors.New("cannot open the file")
	}
	defer f.Close()

	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() || fi.Size() > config.MaxSecretFileBytes {
		return nil, errors.New("not a regular file within the size limit")
	}

	b := make([]byte, fi.Size())
	if _, err := f.ReadAt(b, 0); err != nil && fi.Size() > 0 {
		return nil, errors.New("cannot read the file")
	}

	return b, nil
}

// ReadSecret reads a protected value; one trailing newline is dropped. An
// empty value or a control character is refused.
func ReadSecret(s config.Secret, field string) (string, error) {
	b, err := ReadPEM(s.FilePath())
	if err != nil {
		return "", fmt.Errorf("%s: %w", field, err)
	}

	v := strings.TrimSuffix(strings.TrimSuffix(string(b), "\n"), "\r")
	if v == "" || strings.ContainsFunc(v, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
		return "", fmt.Errorf("%s: empty or not a single line", field)
	}

	return v, nil
}

// ClientTLS is a client configuration from a profile: its CA file or the
// system roots, and its first certificate as the client certificate.
func ClientTLS(p config.TLSProfile, serverName string) (*tls.Config, error) {
	cfg := &tls.Config{ServerName: serverName, MinVersion: tls.VersionTLS12}
	if p.MinVersion == "1.3" {
		cfg.MinVersion = tls.VersionTLS13
	}

	if p.CAFile != "" {
		ca, err := ReadPEM(p.CAFile)
		if err != nil {
			return nil, fmt.Errorf("CA file: %w", err)
		}

		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(ca) {
			return nil, errors.New("CA file: no certificate")
		}

		cfg.RootCAs = pool
	}

	if len(p.Certificates) > 0 {
		c := p.Certificates[0]

		chain, err := ReadPEM(c.Chain.FilePath())
		if err != nil {
			return nil, fmt.Errorf("client certificate chain: %w", err)
		}

		key, err := ReadPEM(c.PrivateKey.FilePath())
		if err != nil {
			return nil, fmt.Errorf("client certificate key: %w", err)
		}

		pair, err := tls.X509KeyPair(chain, key)
		if err != nil {
			return nil, errors.New("client certificate: chain and key do not form a key pair")
		}

		cfg.Certificates = []tls.Certificate{pair}
	}

	return cfg, nil
}

// ServerTLS builds a server configuration from a profile: its first
// certificate, and with tls.client_auth require_and_verify the client CA
// of tls.client_ca_file. Services that authenticate their clients by
// certificate use it (the TLS reporting service, M3.4 WP-7b).
func ServerTLS(p config.TLSProfile) (*tls.Config, error) {
	cfg, err := ClientTLS(config.TLSProfile{MinVersion: p.MinVersion, Certificates: p.Certificates}, "")
	if err != nil {
		return nil, err
	}

	if len(cfg.Certificates) == 0 {
		return nil, errors.New("server certificate: none configured")
	}

	if p.ClientAuth == "require_and_verify" {
		ca, err := ReadPEM(p.ClientCAFile)
		if err != nil {
			return nil, fmt.Errorf("client CA file: %w", err)
		}

		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(ca) {
			return nil, errors.New("client CA file: no certificate")
		}

		cfg.ClientCAs, cfg.ClientAuth = pool, tls.RequireAndVerifyClientCert
	}

	return cfg, nil
}
