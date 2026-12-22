package credfile

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/config"
)

func write(t *testing.T, dir, name string, b []byte) string {
	t.Helper()

	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}

	return p
}

// TestReadSecret: one line, one trailing line break dropped; empty,
// multi-line, control characters, directories and oversized files are
// refused, and no error names the value.
func TestReadSecret(t *testing.T) {
	dir := t.TempDir()

	for name, c := range map[string]struct {
		content string
		want    string
		ok      bool
	}{
		"plain":      {"synthetic-token", "synthetic-token", true},
		"lf":         {"synthetic-token\n", "synthetic-token", true},
		"crlf":       {"synthetic-token\r\n", "synthetic-token", true},
		"empty":      {"", "", false},
		"only lf":    {"\n", "", false},
		"two lines":  {"synthetic\ntoken\n", "", false},
		"control":    {"synthetic\x01token", "", false},
		"delete":     {"synthetic\x7ftoken", "", false},
		"oversized":  {strings.Repeat("a", config.MaxSecretFileBytes+1), "", false},
		"at the cap": {strings.Repeat("a", config.MaxSecretFileBytes), strings.Repeat("a", config.MaxSecretFileBytes), true},
	} {
		p := write(t, dir, strings.ReplaceAll(name, " ", "-"), []byte(c.content))

		got, err := ReadSecret(config.SecretFile(p), "hooks.bearer")
		if (err == nil) != c.ok || got != c.want {
			t.Errorf("%s: %q, %v", name, got, err)
		}

		if err != nil && (!strings.HasPrefix(err.Error(), "hooks.bearer: ") || strings.Contains(err.Error(), "synthetic")) {
			t.Errorf("%s: error %q", name, err)
		}
	}

	if _, err := ReadSecret(config.SecretFile(dir), "f"); err == nil {
		t.Error("a directory was read")
	}

	if _, err := ReadSecret(config.SecretFile(filepath.Join(dir, "missing")), "f"); err == nil {
		t.Error("a missing file was read")
	}
}

func selfSigned(t *testing.T) (certPEM, keyPEM []byte) {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "client.example.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}

	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}

	kd, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}

	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kd})
}

// TestClientTLS: a profile gives the CA pool, the first certificate as
// the client certificate and the minimum version; a CA file without a
// certificate and a chain with another key are refused.
func TestClientTLS(t *testing.T) {
	dir := t.TempDir()
	cert, key := selfSigned(t)
	_, other := selfSigned(t)

	ca := write(t, dir, "ca.pem", cert)
	chain := write(t, dir, "chain.pem", cert)
	keyFile := write(t, dir, "key.pem", key)
	otherKey := write(t, dir, "other.pem", other)
	noCert := write(t, dir, "nocert.pem", []byte("no certificate here\n"))

	pair := func(k string) []config.TLSCertificate {
		return []config.TLSCertificate{{Chain: config.SecretFile(chain), PrivateKey: config.SecretFile(k)}}
	}

	cfg, err := ClientTLS(config.TLSProfile{MinVersion: "1.3", CAFile: ca, Certificates: pair(keyFile)}, "hooks.example.test")
	if err != nil {
		t.Fatal(err)
	}

	if cfg.ServerName != "hooks.example.test" || cfg.MinVersion != tls.VersionTLS13 || cfg.RootCAs == nil || cfg.GetClientCertificate == nil || cfg.InsecureSkipVerify {
		t.Fatalf("config %+v", cfg)
	}

	if cfg, err := ClientTLS(config.TLSProfile{}, "h"); err != nil || cfg.MinVersion != tls.VersionTLS12 || cfg.RootCAs != nil || cfg.GetClientCertificate != nil {
		t.Fatalf("empty profile: %+v, %v", cfg, err)
	}

	for name, p := range map[string]config.TLSProfile{
		"CA without certificate": {CAFile: noCert},
		"missing CA":             {CAFile: filepath.Join(dir, "missing")},
		"key of another pair":    {Certificates: pair(otherKey)},
		"missing key":            {Certificates: pair(filepath.Join(dir, "missing"))},
	} {
		if _, err := ClientTLS(p, "h"); err == nil {
			t.Errorf("%s: accepted", name)
		} else if strings.Contains(err.Error(), "PRIVATE KEY") {
			t.Errorf("%s: error shows key material: %v", name, err)
		}
	}
}
