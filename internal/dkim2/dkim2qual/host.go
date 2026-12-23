//go:build dkim2qual

// Package dkim2qual runs pinned dkim2d daemons for qualification tests:
// one per synthetic domain, each with its own synthetic keys, published by
// an in-process DNS authority on 127.0.0.1:53 (M3.5 WP-7c5a, M4.3 WP-3).
// Every message, key and address is synthetic.
package dkim2qual

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"maps"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/croessner/switchpost/internal/dkim2"
)

// generation names a host's protected generation directory; each
// rotation has its own.
func generation(rotation int) string { return fmt.Sprintf("5a17c0de5a17c0de5a17c0de%08x", rotation) }

// Host is one simulated MTA: a domain, its tenant and its daemon.
type Host struct {
	Name, Domain, Tenant string
	Port                 int
	Caps                 map[dkim2.Route]dkim2.Capability
	Client               *dkim2.Client
	// Dir is the host's directory below the root, set by Prepare.
	Dir string
	// Private is a private address of this machine for the daemon's TLS
	// listener; empty listens on loopback. NullSender admits the null
	// reverse-path of automatic mail on the sign route.
	Private    string
	NullSender bool
	// Propagate opens the routes of the daemon project's adapter that passes
	// received reports on (StartPropagator).
	Propagate bool

	ca *x509.CertPool

	rotation int
	stop     func()
}

var capFiles = map[dkim2.Route]string{
	dkim2.RouteProcess: "capability",
	dkim2.RouteSign:    "sign-capability",
	dkim2.RouteRevise:  "revise-capability",
	dkim2.RouteBatch:   "batch-revise-capability",
	dkim2.RouteReport:  "switchpost-dsn-sign-capability",
}

// uses are the signing uses of every host's own domain with the letter of
// their selectors; the digit counts the key generations from 1.
var uses = []struct{ use, letter string }{
	{"originator", "o"}, {"ordinary_transit", "t"}, {"delivery_status", "d"},
}

// CapFile is the path of a route's capability in the host's generation,
// for a SwitchPost configuration that reads it.
func (h *Host) CapFile(r dkim2.Route) string {
	return filepath.Join(h.Dir, generation(h.rotation), capFiles[r])
}

// Endpoint is the daemon's URL: loopback, or with Private its TLS listener.
func (h *Host) Endpoint() string {
	if h.Private != "" {
		return fmt.Sprintf("https://%s:%d", h.Private, h.Port)
	}

	return fmt.Sprintf("http://127.0.0.1:%d", h.Port)
}

// TLS verifies the private listener by its name; nil on loopback.
func (h *Host) TLS() *tls.Config {
	if h.Private == "" {
		return nil
	}

	return &tls.Config{ServerName: h.serverName(), RootCAs: h.ca, MinVersion: tls.VersionTLS13}
}

func (h *Host) serverName() string { return h.Name + "-dkim2d" }

// identity issues the listener's certificate below an intermediate CA: the
// daemon refuses a leaf the root signed itself.
func (h *Host) identity(t testing.TB) (chain, keyPEM, root []byte) {
	t.Helper()

	var (
		parent    *x509.Certificate
		parentKey *ecdsa.PrivateKey
		der       [][]byte
	)

	for i, name := range []string{"internal root", "internal issuing", h.serverName()} {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}

		c := &x509.Certificate{
			SerialNumber: big.NewInt(int64(i + 1)), Subject: pkix.Name{CommonName: name}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
			KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature, IsCA: true, BasicConstraintsValid: true,
		}
		if i == 2 {
			c.KeyUsage, c.IsCA, c.DNSNames, c.ExtKeyUsage = x509.KeyUsageDigitalSignature, false, []string{name}, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		}

		if parent == nil {
			parent, parentKey = c, key
		}

		raw, err := x509.CreateCertificate(rand.Reader, c, parent, &key.PublicKey, parentKey)
		if err != nil {
			t.Fatal(err)
		}

		if parent, err = x509.ParseCertificate(raw); err != nil {
			t.Fatal(err)
		}

		parentKey, der = key, append(der, raw)
	}

	block := func(raw []byte) []byte { return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: raw}) }

	pkcs8, err := x509.MarshalPKCS8PrivateKey(parentKey)
	if err != nil {
		t.Fatal(err)
	}

	return append(block(der[2]), block(der[1])...), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8}), block(der[0])
}

// listener is the server section's address and mode, with a certificate for
// the private one.
func (h *Host) listener(t testing.TB, gen string) string {
	t.Helper()

	if h.Private == "" {
		return fmt.Sprintf("  listen: 127.0.0.1:%d\n", h.Port)
	}

	chain, key, root := h.identity(t)
	write(t, filepath.Join(gen, "server-cert.pem"), chain)
	write(t, filepath.Join(gen, "server-key.pem"), key)
	write(t, filepath.Join(gen, "server-ca.pem"), root)

	h.ca = x509.NewCertPool()
	h.ca.AppendCertsFromPEM(root)

	return fmt.Sprintf(`  listen: %s:%d
  listener_mode: tls_private_network
  tls:
    certificate_file: %[3]s/server-cert.pem
    private_key_file: %[3]s/server-key.pem
    ca_file: %[3]s/server-ca.pem
    server_name: %[4]s
`, h.Private, h.Port, gen, h.serverName())
}

// Prepare writes a host's protected generation and configuration and
// returns the TXT records of its keys.
func (h *Host) Prepare(t testing.TB, root string) map[string]string {
	t.Helper()

	dir := filepath.Join(root, h.Name)
	gen := filepath.Join(dir, generation(h.rotation))
	h.Dir = dir

	if err := os.MkdirAll(gen, 0o700); err != nil {
		t.Fatal(err)
	}

	h.Caps = map[dkim2.Route]dkim2.Capability{}
	for r, name := range capFiles {
		h.Caps[r] = random(t, 32)
		write(t, filepath.Join(gen, name), h.Caps[r])
	}

	write(t, filepath.Join(gen, "replay-hmac"), random(t, 32))

	records := map[string]string{}

	var handles, profiles, policies, entries []any

	for _, u := range uses {
		selector := fmt.Sprintf("%s%d", u.letter, h.rotation+1)

		key, err := rsa.GenerateKey(rand.Reader, 3072)
		if err != nil {
			t.Fatal(err)
		}

		spki, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
		sum := sha256.Sum256(spki)
		pkcs8, _ := x509.MarshalPKCS8PrivateKey(key)
		profile, handle, file := h.Name+"-"+selector, h.Name+"-"+selector+"-key", selector+".pem"

		write(t, filepath.Join(gen, file), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8}))

		handles = append(handles, map[string]any{"id": handle})
		profiles = append(profiles, map[string]any{
			"id": profile, "domain": h.Domain, "status": "active",
			"credentials": []any{map[string]any{
				"algorithm": "rsa-sha256", "selector": selector,
				"public_key_spki": base64.StdEncoding.EncodeToString(spki), "handle_id": handle,
			}},
		})
		policies = append(policies, map[string]any{
			"tenant_id": h.Tenant, "domain": h.Domain, "use": u.use, "profile_id": profile,
			"status": "active", "rollout": "enforce", "compatibility": "strict",
		})
		entries = append(entries, map[string]any{
			"tenant_id": h.Tenant, "domain": h.Domain, "use": u.use, "handle_id": handle,
			"algorithm": "rsa-sha256", "public_spki_sha256": base64.StdEncoding.EncodeToString(sum[:]), "private_key_file": file,
		})
		records[selector+"._domainkey."+h.Domain+"."] = "v=DKIM1; k=rsa; p=" + base64.StdEncoding.EncodeToString(x509.MarshalPKCS1PublicKey(&key.PublicKey))
	}

	writeJSON(t, filepath.Join(gen, "datasource"), map[string]any{"version": "dkim2-datasource-v1", "handles": handles, "profiles": profiles, "policies": policies})
	writeJSON(t, filepath.Join(gen, "private-manifest"), map[string]any{"version": "dkim2-private-keys-v1", "entries": entries})

	listener := h.listener(t, gen)

	// The daemon signs SwitchPost's reports on loopback only.
	reports := fmt.Sprintf("  switchpost_dsn_sign_capability_file: %s/switchpost-dsn-sign-capability\n", gen)
	if h.Private != "" {
		reports = ""
	}

	if h.Propagate {
		write(t, filepath.Join(gen, "dsn-propagate-capability"), random(t, 32))

		reports += fmt.Sprintf("  dsn_propagate_capability_file: %s/dsn-propagate-capability\n", gen)
	}

	policy := ""
	if h.NullSender {
		policy = "  policy:\n    originator:\n      null_sender: header_from\n"
	}

	if err := os.Chmod(gen, 0o500); err != nil { //nolint:gosec // an owner-only directory: read and search for its owner
		t.Fatal(err)
	}

	// Outside a container the generation must not stay behind.
	t.Cleanup(func() {
		_ = os.Chmod(gen, 0o700) //nolint:gosec // owner-only, to remove it
		_ = os.RemoveAll(dir)
	})

	config := fmt.Sprintf(`config:
  version: dkim2d-config-v1
protected:
  generation: %[1]s
server:
%[3]s  capability_file: %[2]s/capability
  sign_capability_file: %[2]s/sign-capability
  revise_capability_file: %[2]s/revise-capability
  batch_revise_capability_file: %[2]s/batch-revise-capability
%[6]sprocess:
  default_tenant: %[4]s
replay:
  backend: memory
  hmac_key_file: %[2]s/replay-hmac
  epoch: 1
signing:
  backend: flat_file
  datasource_file: %[2]s/datasource
  private_manifest_file: %[2]s/private-manifest
%[5]s`, generation(h.rotation), gen, listener, h.Tenant, policy, reports)
	write(t, filepath.Join(dir, "dkim2d.yaml"), []byte(config))

	return records
}

// Start runs a host's daemon until the test ends and waits for its
// readiness.
func (h *Host) Start(t testing.TB, bin, root string) {
	t.Helper()

	var logs bytes.Buffer

	cmd := exec.Command(bin, "serve", "--config", filepath.Join(root, h.Name, "dkim2d.yaml")) //nolint:gosec // the test names the pinned daemon binary
	cmd.Stdout, cmd.Stderr = &logs, &logs

	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}

	h.stop = sync.OnceFunc(func() {
		_ = cmd.Process.Signal(os.Interrupt)
		_ = cmd.Wait()
	})

	t.Cleanup(func() {
		h.stop()

		if t.Failed() {
			t.Logf("%s daemon log:\n%s", h.Name, tail(logs.String(), 40))
		}
	})

	for deadline := time.Now().Add(30 * time.Second); ; {
		resp, err := h.ready()
		if err == nil {
			_ = resp.Body.Close()

			if resp.StatusCode == http.StatusOK {
				break
			}
		}

		if time.Now().After(deadline) || cmd.ProcessState != nil {
			t.Fatalf("%s daemon not ready: %v\n%s", h.Name, err, tail(logs.String(), 40))
		}

		time.Sleep(200 * time.Millisecond)
	}

	c, err := dkim2.New(dkim2.Config{Endpoint: h.Endpoint(), TLS: h.TLS(), Capabilities: h.Caps, Timeout: 20 * time.Second})
	if err != nil {
		t.Fatal(err)
	}

	h.Client = c
}

// StartPropagator runs the daemon project's LMTP adapter: it takes reports on
// socket and hands the rebuilt ones to the SMTP listener reinject.
func (h *Host) StartPropagator(t testing.TB, bin, socket, reinject string) {
	t.Helper()

	conf := filepath.Join(h.Dir, "propagator.yaml")
	write(t, conf, fmt.Appendf(nil, `version: dkim2-dsn-propagator-config-v1
server:
  socket: %s
daemon:
  endpoint: %s
  capability_file: %s
reinjection:
  endpoint: smtp://%s
propagation:
  tenant: %s
  reporting_mta: mx.%s
`, socket, h.Endpoint(), filepath.Join(h.Dir, generation(h.rotation), "dsn-propagate-capability"), reinject, h.Tenant, h.Domain))

	var logs bytes.Buffer

	cmd := exec.Command(bin, "serve", "--config", conf) //nolint:gosec // the test names the pinned binary
	cmd.Stdout, cmd.Stderr = &logs, &logs

	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() {
		_ = cmd.Process.Signal(os.Interrupt)
		_ = cmd.Wait()

		if t.Failed() {
			t.Logf("%s propagator log:\n%s", h.Name, tail(logs.String(), 40))
		}
	})

	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		if _, err := os.Stat(socket); err == nil {
			return
		}

		if time.Now().After(deadline) {
			t.Fatalf("%s propagator not ready:\n%s", h.Name, tail(logs.String(), 40))
		}
	}
}

func (h *Host) ready() (*http.Response, error) {
	if h.Private == "" {
		return http.Get(h.Endpoint() + "/readyz")
	}

	req, err := http.NewRequest(http.MethodGet, h.Endpoint()+"/readyz", nil)
	if err != nil {
		return nil, err
	}

	req.Host = fmt.Sprintf("%s:%d", h.serverName(), h.Port)
	cl := &http.Client{Transport: &http.Transport{TLSClientConfig: h.TLS(), DisableKeepAlives: true}, Timeout: 5 * time.Second}

	return cl.Do(req)
}

// Restart stops the daemon and starts it again, which empties its caches.
func (h *Host) Restart(t testing.TB, bin, root string) {
	t.Helper()
	h.stop()
	h.Start(t, bin, root)
}

// Rotate gives the host a new generation, new keys under new selectors
// and new capabilities, restarts its daemon on it and returns the new
// keys' TXT records.
func (h *Host) Rotate(t testing.TB, bin, root string) map[string]string {
	t.Helper()
	h.stop()
	h.rotation++

	records := h.Prepare(t, root)
	h.Start(t, bin, root)

	return records
}

// Zone holds the TXT records the authority serves.
type Zone struct {
	mu  sync.Mutex
	txt map[string]string
}

// Publish adds records.
func (z *Zone) Publish(records map[string]string) {
	z.mu.Lock()
	defer z.mu.Unlock()

	if z.txt == nil {
		z.txt = map[string]string{}
	}

	maps.Copy(z.txt, records)
}

// Withdraw removes the record name.
func (z *Zone) Withdraw(name string) {
	z.mu.Lock()
	defer z.mu.Unlock()

	delete(z.txt, name)
}

func (z *Zone) lookup(name string) (string, bool) {
	z.mu.Lock()
	defer z.mu.Unlock()

	txt, ok := z.txt[name]

	return txt, ok
}

func tail(s string, n int) string {
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}

	return strings.Join(lines, "\n")
}

func random(t testing.TB, n int) []byte {
	t.Helper()

	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}

	return b
}

func write(t testing.TB, path string, b []byte) {
	t.Helper()

	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func writeJSON(t testing.TB, path string, v any) {
	t.Helper()

	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}

	write(t, path, b)
}

// ServeDNS answers TXT queries for the zone's records on 127.0.0.1:53 over UDP;
// every other name is NXDOMAIN. An RSA-3072 key record fits one UDP
// reply, so no TCP fallback is served.
func ServeDNS(t testing.TB, zone *Zone) func() {
	t.Helper()

	pc, err := net.ListenPacket("udp4", "127.0.0.1:53")
	if err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup

	wg.Go(func() {
		buf := make([]byte, 1500)

		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}

			if out := answer(buf[:n], zone); out != nil {
				_, _ = pc.WriteTo(out, addr)
			}
		}
	})

	return func() {
		_ = pc.Close()

		wg.Wait()
	}
}

// answer builds the authority's reply.
func answer(query []byte, zone *Zone) []byte {
	var p dnsmessage.Parser

	h, err := p.Start(query)
	if err != nil {
		return nil
	}

	q, err := p.Question()
	if err != nil {
		return nil
	}

	rh := dnsmessage.Header{ID: h.ID, Response: true, Authoritative: true, RecursionDesired: h.RecursionDesired}
	txt, ok := zone.lookup(strings.ToLower(q.Name.String()))

	switch {
	case !ok:
		rh.RCode = dnsmessage.RCodeNameError
	case q.Type != dnsmessage.TypeTXT:
		txt = ""
	}

	b := dnsmessage.NewBuilder(nil, rh)
	b.EnableCompression()
	_ = b.StartQuestions()
	_ = b.Question(q)
	_ = b.StartAnswers()

	if txt != "" {
		var parts []string
		for len(txt) > 255 {
			parts, txt = append(parts, txt[:255]), txt[255:]
		}

		_ = b.TXTResource(dnsmessage.ResourceHeader{Name: q.Name, Class: dnsmessage.ClassINET, TTL: 60}, dnsmessage.TXTResource{TXT: append(parts, txt)})
	}

	out, err := b.Finish()
	if err != nil || len(out) > 1232 {
		return nil
	}

	return out
}
