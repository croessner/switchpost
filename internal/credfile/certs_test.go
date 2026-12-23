package credfile

import (
	"crypto/tls"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/testlog"
	"github.com/croessner/switchpost/internal/testpki"
)

func certAt(t *testing.T, l testpki.Leaf, dir string) config.TLSCertificate {
	t.Helper()

	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}

	chain, key := l.Write(t, dir)

	return config.TLSCertificate{Chain: config.SecretFile(chain), PrivateKey: config.SecretFile(key)}
}

// serverName handshakes and returns the first name of the server's
// certificate.
func serverName(t *testing.T, ca *testpki.CA, srv *tls.Config, sni string) string {
	t.Helper()

	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()

	go func() { _ = tls.Server(b, srv).Handshake() }()

	c := tls.Client(a, &tls.Config{RootCAs: ca.Pool(), ServerName: sni, InsecureSkipVerify: true})
	if err := c.HandshakeContext(t.Context()); err != nil {
		t.Fatal(err)
	}

	return c.ConnectionState().PeerCertificates[0].DNSNames[0]
}

// TestCertificatesSNI (M10.4): a name selects its own list without case, an
// unknown name and none get the default list, in which a certificate
// carrying the name goes first.
func TestCertificatesSNI(t *testing.T) {
	ca, dir := testpki.NewCA(t, "sni"), t.TempDir()
	p := config.TLSProfile{
		Certificates: []config.TLSCertificate{certAt(t, ca.Server(t, "mail.example.test"), dir+"/a"), certAt(t, ca.Server(t, "alt.example.test"), dir+"/b")},
		SNI:          map[string]config.TLSName{"SMTP.customer.test": {Certificates: []config.TLSCertificate{certAt(t, ca.Server(t, "smtp.customer.test"), dir+"/c")}}},
	}

	cfg, err := ServerTLS(p)
	if err != nil {
		t.Fatal(err)
	}

	for sni, want := range map[string]string{
		"smtp.customer.test": "smtp.customer.test", "smtp.CUSTOMER.test": "smtp.customer.test", "mail.example.test": "mail.example.test",
		"alt.example.test": "alt.example.test", "other.customer.test": "mail.example.test", "": "mail.example.test",
	} {
		if got := serverName(t, ca, cfg, sni); got != want {
			t.Errorf("SNI %q: %s, want %s", sni, got, want)
		}
	}
}

// TestCertificatesRotation (M10.4, docs/reload-lua.md): a renewed chain with
// the old key, a missing file and an expired renewal keep the whole old set
// and are reported once, the matching key installs default and SNI chains
// together, a switched symbolic link is a change, and nothing is read before
// the interval is over.
func TestCertificatesRotation(t *testing.T) {
	ca, dir := testpki.NewCA(t, "rotation"), t.TempDir()

	generation := func(n string) string {
		d := filepath.Join(dir, n)
		certAt(t, ca.Server(t, n+".example.test"), d+"/def")
		certAt(t, ca.Server(t, n+".customer.test"), d+"/sni")

		return d
	}

	live := filepath.Join(dir, "live")
	link := func(to string) {
		t.Helper()

		_ = os.Remove(live)

		if err := os.Symlink(to, live); err != nil {
			t.Fatal(err)
		}
	}

	one, two := generation("one"), generation("two")
	link(one)

	def := certAt(t, ca.Server(t, "one.example.test"), live+"/def")
	p := config.TLSProfile{
		Certificates: []config.TLSCertificate{def},
		SNI:          map[string]config.TLSName{"customer.test": {Certificates: []config.TLSCertificate{{Chain: config.SecretFile(live + "/sni/" + filepath.Base(def.Chain.FilePath())), PrivateKey: config.SecretFile(live + "/sni/" + filepath.Base(def.PrivateKey.FilePath()))}}}},
		Reload:       config.TLSReload{CheckInterval: config.Duration(time.Minute)},
	}

	c, err := LoadCertificates(p)
	if err != nil {
		t.Fatal(err)
	}

	var logs testlog.Buffer

	now := time.Now()
	c.now, c.log = func() time.Time { return now }, slog.New(slog.NewTextHandler(&logs, nil))

	expect := func(what, prefix string, refusals int) {
		t.Helper()

		_, _ = c.Get(&tls.ClientHelloInfo{})
		for _, cert := range c.All() {
			if !strings.HasPrefix(cert.Leaf.DNSNames[0], prefix+".") {
				t.Errorf("%s: serves %s", what, cert.Leaf.DNSNames[0])
			}
		}

		if n := strings.Count(logs.String(), "refused"); n != refusals {
			t.Errorf("%s: %d refusals logged, want %d\n%s", what, n, refusals, logs.String())
		}
	}

	link(two)
	expect("before the interval", "one", 0)

	// A chain of the new set with the key of the old one.
	mixed := filepath.Join(dir, "mixed")
	if err := os.CopyFS(mixed, os.DirFS(two)); err != nil {
		t.Fatal(err)
	}

	key := filepath.Base(def.PrivateKey.FilePath())

	old, err := os.ReadFile(filepath.Join(one, "sni", key))
	if err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(filepath.Join(mixed, "sni", key), old, 0o600); err != nil {
		t.Fatal(err)
	}

	link(mixed)

	now = now.Add(time.Minute)

	expect("mismatched SNI key", "one", 1)

	now = now.Add(time.Minute)

	expect("still mismatched", "one", 1)

	link(filepath.Join(dir, "nowhere"))

	now = now.Add(time.Minute)

	expect("missing files", "one", 1)

	link(two)
	expect("before the next check", "one", 1)

	now = now.Add(time.Minute)

	expect("whole set", "two", 1)

	// A chain cut off behind its leaf still matches the key.
	cut := filepath.Join(dir, "cut")
	if err := os.CopyFS(cut, os.DirFS(generation("four"))); err != nil {
		t.Fatal(err)
	}

	chain := filepath.Join(cut, "def", filepath.Base(def.Chain.FilePath()))

	whole, err := os.ReadFile(chain)
	if err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(chain, append(whole, ca.PEM[:len(ca.PEM)/2]...), 0o600); err != nil {
		t.Fatal(err)
	}

	link(cut)

	now = now.Add(time.Minute)

	expect("chain cut off", "two", 2)

	link(two)

	now = now.Add(time.Minute)

	expect("restored", "two", 2)

	// A renewal that has expired by then.
	link(generation("three"))

	now = now.Add(48 * time.Hour)

	expect("expired renewal", "two", 3)

	if strings.Contains(logs.String(), dir) || strings.Contains(logs.String(), "PRIVATE") {
		t.Errorf("log carries more than the finding: %s", logs.String())
	}
}

// TestClientCertificateRotation: a client presents the renewed certificate
// on its next connection.
func TestClientCertificateRotation(t *testing.T) {
	ca, dir := testpki.NewCA(t, "client"), t.TempDir()
	p := config.TLSProfile{Certificates: []config.TLSCertificate{certAt(t, ca.Client(t, "first"), dir)}, Reload: config.TLSReload{CheckInterval: config.Duration(time.Nanosecond)}}

	cfg, err := ClientTLS(p, "server.test")
	if err != nil {
		t.Fatal(err)
	}

	cfg.InsecureSkipVerify = true

	present := func() string {
		a, b := net.Pipe()
		defer a.Close()
		defer b.Close()

		srv := tls.Server(b, &tls.Config{Certificates: []tls.Certificate{ca.Server(t, "server.test").Cert}, ClientAuth: tls.RequireAnyClientCert, MinVersion: tls.VersionTLS12, SessionTicketsDisabled: true})
		done := make(chan error, 1)

		go func() { done <- srv.Handshake() }()

		if err := tls.Client(a, cfg).HandshakeContext(t.Context()); err != nil {
			t.Fatal(err)
		}

		if err := <-done; err != nil {
			t.Fatal(err)
		}

		return srv.ConnectionState().PeerCertificates[0].Subject.CommonName
	}

	if got := present(); got != "first" {
		t.Fatal(got)
	}

	certAt(t, ca.Client(t, "second"), dir)

	if got := present(); got != "second" {
		t.Fatalf("after the renewal: %s", got)
	}
}
