package receive

import (
	"crypto/tls"
	"errors"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/nauthilus/nauthilustest"
	"github.com/croessner/switchpost/internal/testpki"
)

// TestGenerationLifetime: a replaced generation closes only after its
// last user released it; one without users closes at once.
func TestGenerationLifetime(t *testing.T) {
	var closed atomic.Int32

	mk := func(id uint64) *generation {
		return &generation{id: id, lk: &lookups{closers: []func(){func() { closed.Add(1) }}}}
	}

	s := &gens{cur: mk(1)}
	a := s.acquire()
	s.swap(mk(2))

	if closed.Load() != 0 || s.current() != 2 {
		t.Fatal("generation in use closed")
	}

	b := s.acquire()
	s.release(a)

	if closed.Load() != 1 {
		t.Fatal("unused replaced generation not closed")
	}

	s.swap(mk(3)) // b still pins 2
	s.release(b)
	s.swap(mk(4)) // 3 has no users

	if closed.Load() != 3 {
		t.Fatalf("closed %d", closed.Load())
	}

	s.stop()

	if closed.Load() != 4 {
		t.Fatalf("stop closed %d", closed.Load())
	}
}

// TestReload: a valid candidate takes effect at the next MAIL of an open
// session; a candidate that fails to load, fails to build or changes a
// restart-bound setting is refused and the active generation stays.
func TestReload(t *testing.T) {
	var (
		next     func(*config.Instance)
		loadErr  error
		reload   = make(chan struct{})
		reloaded = make(chan [2]any, 1)
		closed   = make(chan uint64, 8)
		levels   = make(chan string, 8)
		tlsNext  map[string]config.TLSProfile
	)

	addrs, _ := pipelineOpts(t, func(ic *config.Instance) {
		ic.MailFromRules = []config.MailFromRule{{ID: "old", Mode: "enforce", When: config.MailCondition{SenderAddresses: []string{"old@example.org"}}, Action: "reject"}}
	}, func(o *RoleOptions) {
		base := o.Config
		o.Reload = reload
		o.Reloaded = func(id uint64, err error) { reloaded <- [2]any{id, err} }
		o.closed = func(id uint64) { closed <- id }
		o.Activated = func(c Candidate) { levels <- c.LogLevel }
		o.Candidates = func() (Candidate, error) {
			c := base
			c.Listeners = maps.Clone(base.Listeners)
			next(&c)

			return Candidate{Config: c, TLS: tlsNext, LogLevel: "debug"}, loadErr
		}
	})

	try := func(mutate func(*config.Instance), lerr error) (uint64, error) {
		next, loadErr = mutate, lerr

		reload <- struct{}{}

		r := <-reloaded
		err, _ := r[1].(error)

		return r[0].(uint64), err
	}

	c := dial(t, addrs["mx"])
	c.ehlo()
	expect(t, c.cmd("MAIL FROM:<old@example.org>"), "553 ")

	id, err := try(func(ic *config.Instance) {
		ic.MailFromRules = []config.MailFromRule{{ID: "new", Mode: "enforce", When: config.MailCondition{SenderAddresses: []string{"new@example.org"}}, Action: "reject"}}
	}, nil)
	if id != 2 || err != nil {
		t.Fatalf("reload: %d %v", id, err)
	}

	if lv := <-levels; lv != "debug" {
		t.Fatalf("activation: %q", lv)
	}

	// The open session still pins generation 1 for its listener, TLS and
	// AUTH settings, so it stays open.
	select {
	case id := <-closed:
		t.Fatalf("generation %d closed while in use", id)
	default:
	}

	// The open session's next transaction uses the new rules.
	expect(t, c.cmd("MAIL FROM:<old@example.org>"), "250 ")
	expect(t, c.cmd("RSET"), "250 ")
	expect(t, c.cmd("MAIL FROM:<new@example.org>"), "553 ")

	refusals := map[string]struct {
		mutate func(*config.Instance)
		err    error
	}{
		"load error": {func(*config.Instance) {}, errors.New("synthetic compile failure")},
		"build error": {func(ic *config.Instance) {
			ic.Connections = map[string]config.LookupConnection{"x": {Type: "bogus"}}
		}, nil},
		"runtime directory": {func(ic *config.Instance) { ic.RuntimeDirectory += "-other" }, nil},
		"listener port": {func(ic *config.Instance) {
			l := ic.Listeners["mx"]
			l.Port++
			ic.Listeners["mx"] = l
		}, nil},
		"listener added": {func(ic *config.Instance) { ic.Listeners["extra"] = ic.Listeners["mx"] }, nil},
		"listener tls": {func(ic *config.Instance) {
			l := ic.Listeners["mx"]
			l.TLSMode = "starttls"
			ic.Listeners["mx"] = l
		}, nil},
		"listener proxy": {func(ic *config.Instance) {
			l := ic.Listeners["mx"]
			l.ProxyProtocol = config.ProxyProtocol{Version: "v2", TrustedPeers: []string{"127.0.0.0/8"}}
			ic.Listeners["mx"] = l
		}, nil},
	}

	for name, r := range refusals {
		if id, err := try(r.mutate, r.err); id != 2 || err == nil {
			t.Errorf("%s: generation %d, %v", name, id, err)
		}
	}

	tlsNext = map[string]config.TLSProfile{"p": {MinVersion: "1.3"}}

	if id, err := try(func(*config.Instance) {}, nil); id != 2 || err == nil {
		t.Errorf("tls profiles: generation %d, %v", id, err)
	}

	tlsNext = nil

	// Refused candidates closed whatever they built; none was active.
	select {
	case id := <-closed:
		t.Fatalf("generation %d closed by a refusal", id)
	default:
	}

	// Still the second generation.
	expect(t, c.cmd("RSET"), "250 ")
	expect(t, c.cmd("MAIL FROM:<new@example.org>"), "553 ")

	// Ending the session releases generation 1.
	expect(t, c.cmd("QUIT"), "221 ")

	if id := <-closed; id != 1 {
		t.Fatalf("closed %d, want 1", id)
	}
}

// TestCredentialRotation (M10.4): a reload reads SwitchPost's own login at
// Nauthilus again from the same path and the next session uses it; a file
// without a credential refuses the reload and keeps the working one.
func TestCredentialRotation(t *testing.T) {
	srv := nauthilustest.Start(t, "switchpost", "new-secret", map[string]nauthilustest.Identity{"anna@example.test": {Password: "p", Account: "a1"}})
	dir := t.TempDir()

	write := func(name, v string) {
		t.Helper()

		if err := os.WriteFile(filepath.Join(dir, name), []byte(v), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("user", "switchpost\n")
	write("pass", "old-secret\n")
	write("ca.pem", string(srv.CA.PEM))

	ca, profiles := tlsProfiles(t, "none")
	profiles["client"] = config.TLSProfile{CAFile: filepath.Join(dir, "ca.pem")}
	auth := map[string]config.NauthilusProfile{"auth": {Password: config.NauthilusPassword{
		Endpoint: srv.Addr, TLSProfile: "client",
		ServiceAuth: config.NauthilusServiceAuth{Method: "basic", Username: config.SecretFile(filepath.Join(dir, "user")), Password: config.SecretFile(filepath.Join(dir, "pass"))},
	}}}

	reload, reloaded := make(chan struct{}), make(chan error, 1)

	addrs, _ := pipelineOpts(t, func(ic *config.Instance) {
		ic.Listeners = map[string]config.Listener{"s465": {Protocol: "submission", Addresses: []string{"127.0.0.1"}, Port: 465, MaxConnections: 10, TLSMode: "implicit", TLSProfile: "mail", AuthMechanisms: []string{"PLAIN"}}}
		ic.Authentication = config.Authentication{Provider: "nauthilus", ProfileRef: "auth", Timeout: config.Duration(5 * time.Second), MaxAttempts: 3}
	}, func(o *RoleOptions) {
		o.TLS, o.Nauthilus = profiles, auth
		base := o.Config
		o.Reload = reload
		o.Reloaded = func(_ uint64, err error) { reloaded <- err }
		o.Candidates = func() (Candidate, error) { return Candidate{Config: base, TLS: profiles, Nauthilus: auth}, nil }
	})

	login := func(want string) {
		t.Helper()

		c := dialTLS(t, addrs["s465"], ca)
		c.ehlo()
		expect(t, c.cmd("AUTH PLAIN "+plain("anna@example.test", "p")), want)
	}

	login("454 4.7.0")

	write("pass", "new-secret\n")
	login("454 4.7.0") // not before the reload

	reload <- struct{}{}

	if err := <-reloaded; err != nil {
		t.Fatal(err)
	}

	login("235 ")

	write("pass", "\n")

	reload <- struct{}{}

	if err := <-reloaded; err == nil {
		t.Fatal("a reload without a credential was accepted")
	}

	login("235 ")
}

// TestReloadCertificates (M10.4): SIGHUP reads the certificates at once, a
// connection opened before gets the new one at STARTTLS, and an unsound
// renewal refuses the reload.
func TestReloadCertificates(t *testing.T) {
	ca, profiles := tlsProfiles(t, "none")
	chain, key := profiles["mail"].Certificates[0].Chain.FilePath(), profiles["mail"].Certificates[0].PrivateKey.FilePath()
	reload, reloaded := make(chan struct{}), make(chan error, 1)

	addrs, _ := pipelineOpts(t, tlsListeners, func(o *RoleOptions) {
		o.TLS = profiles
		base := o.Config
		o.Reload = reload
		o.Reloaded = func(_ uint64, err error) { reloaded <- err }
		o.Candidates = func() (Candidate, error) { return Candidate{Config: base, TLS: profiles}, nil }
	})

	install := func(l testpki.Leaf, tail []byte) error {
		t.Helper()

		if err := errors.Join(os.WriteFile(chain, append(l.ChainPEM, tail...), 0o600), os.WriteFile(key, l.KeyPEM, 0o600)); err != nil {
			t.Fatal(err)
		}

		reload <- struct{}{}

		return <-reloaded
	}

	open := dial(t, addrs["mx"])
	open.ehlo()

	next := ca.Server(t, "mx.example.test")
	if err := install(next, nil); err != nil {
		t.Fatal(err)
	}

	serial := func(c *smtpClient) string {
		t.Helper()
		c.startTLS(ca, nil)

		return c.c.(*tls.Conn).ConnectionState().PeerCertificates[0].SerialNumber.String()
	}

	want := next.Cert.Leaf.SerialNumber.String()
	if got := serial(open); got != want {
		t.Error("STARTTLS on an open connection used the old certificate")
	}

	if err := install(ca.Server(t, "mx.example.test"), ca.PEM[:len(ca.PEM)/2]); err == nil {
		t.Error("a damaged chain was activated")
	}

	c := dial(t, addrs["mx"])
	c.ehlo()

	if got := serial(c); got != want {
		t.Error("the refused certificate is served")
	}
}

// TestControlStart (M16.3): a rollback to the start returns to everything the role
// started with.
func TestControlStart(t *testing.T) {
	o := RoleOptions{
		Config: config.Instance{Hostname: "mx.example.test"}, TLS: map[string]config.TLSProfile{"a": {}}, Nauthilus: map[string]config.NauthilusProfile{"b": {}},
		Routes: map[string]config.Route{"c": {}}, DNS: map[string]config.DNSProfile{"d": {}}, Log: slog.New(slog.DiscardHandler),
	}

	got := (&role{o: o}).control().Active()
	if got.Config.Hostname != "mx.example.test" || len(got.TLS)+len(got.Nauthilus)+len(got.Routes)+len(got.DNS) != 4 {
		t.Errorf("start %+v", got)
	}
}
