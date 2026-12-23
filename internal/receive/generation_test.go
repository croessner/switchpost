package receive

import (
	"bufio"
	"crypto/tls"
	"errors"
	"log/slog"
	"maps"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/credfile"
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

			return Candidate{Config: c, LogLevel: "debug"}, loadErr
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
	}

	for name, r := range refusals {
		if id, err := try(r.mutate, r.err); id != 2 || err == nil {
			t.Errorf("%s: generation %d, %v", name, id, err)
		}
	}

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

// TestReloadListeners (M16.3): a reload opens, closes, moves and renames listeners. An
// address that is taken refuses the candidate and closes nothing; an open session
// goes on, but starts no transaction once its listener is gone or another one.
func TestReloadListeners(t *testing.T) {
	var (
		next     func(map[string]config.Listener)
		reload   = make(chan struct{})
		reloaded = make(chan error, 1)
	)

	ports := make([]int64, 3)
	for i := range ports {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}

		ports[i] = int64(l.Addr().(*net.TCPAddr).Port)
		_ = l.Close()
	}

	at := func(i int) string { return net.JoinHostPort("127.0.0.1", strconv.FormatInt(ports[i], 10)) }

	pipelineOpts(t, func(ic *config.Instance) {
		mx := ic.Listeners["mx"]
		mx.Port, mx.Addresses = ports[0], []string{"127.0.0.1"}
		ic.Listeners = map[string]config.Listener{"mx": mx}
	}, func(o *RoleOptions) {
		base, bound := o.Config, o.Bound
		once := sync.OnceFunc(func() { bound("mx", &net.TCPAddr{}) })
		o.Bound = func(string, net.Addr) { once() }
		o.Listen, o.Reload = net.Listen, reload
		o.Reloaded = func(_ uint64, err error) { reloaded <- err }
		o.Candidates = func() (Candidate, error) {
			c := base
			c.Listeners = maps.Clone(base.Listeners)
			next(c.Listeners)

			return Candidate{Config: c}, nil
		}
	})

	try := func(edit func(map[string]config.Listener)) error {
		next = edit

		reload <- struct{}{}

		return <-reloaded
	}

	closed := func(i int) {
		t.Helper()

		if c, err := net.Dial("tcp", at(i)); err == nil {
			_ = c.Close()

			t.Errorf("port %d still answers", i)
		}
	}

	add := func(name string, port int) func(map[string]config.Listener) {
		return func(ls map[string]config.Listener) {
			l := ls["mx"]
			l.Port = ports[port]
			ls[name] = l
		}
	}

	open := dial(t, at(0))
	open.ehlo()

	if err := try(add("second", 1)); err != nil {
		t.Fatal(err)
	}

	dial(t, at(1)).ehlo()
	expect(t, open.cmd("MAIL FROM:<a@example.org>"), "250 ")
	expect(t, open.cmd("RSET"), "250 ")

	// Something else has the third port: the second one stays open.
	taken, err := net.Listen("tcp", at(2))
	if err != nil {
		t.Fatal(err)
	}

	if err := try(add("third", 2)); err == nil || !strings.Contains(err.Error(), "listener third") {
		t.Errorf("a taken address: %v", err)
	}

	dial(t, at(1)).ehlo()

	_ = taken.Close()

	// Renamed on its port, moved to another one: both without a gap.
	if err := try(func(ls map[string]config.Listener) {
		ls["front"] = ls["mx"]
		delete(ls, "mx")
	}); err != nil {
		t.Fatal(err)
	}

	closed(1)
	dial(t, at(0)).ehlo()
	expect(t, open.cmd("MAIL FROM:<a@example.org>"), "421 ")

	if err := try(func(ls map[string]config.Listener) {
		l := ls["mx"]
		l.Port, l.MaxConnections = ports[2], 1
		ls["mx"] = l
	}); err != nil {
		t.Fatal(err)
	}

	closed(0)

	one := dial(t, at(2))
	one.ehlo()

	c, err := net.Dial("tcp", at(2))
	if err != nil {
		t.Fatal(err)
	}

	defer func() { _ = c.Close() }()

	if line, err := bufio.NewReader(c).ReadString('\n'); err != nil || !strings.HasPrefix(line, "421 ") {
		t.Errorf("a second connection: %q %v", line, err)
	}

	// More room for the same socket.
	if err := try(func(ls map[string]config.Listener) {
		l := ls["mx"]
		l.Port, l.MaxConnections = ports[2], 2
		ls["mx"] = l
	}); err != nil {
		t.Fatal(err)
	}

	dial(t, at(2)).ehlo()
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

	// A new listener has nothing to fall back to: its certificates must be sound.
	bad := &listenerTLS{certs: unsoundCertificates(t)}
	if unsoundRenewal(map[string]*listenerTLS{}, map[string]*listenerTLS{"new": bad}) == nil || unsoundRenewal(map[string]*listenerTLS{"new": bad}, map[string]*listenerTLS{"new": bad}) != nil {
		t.Error("unsound certificates of a new listener")
	}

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

// unsoundCertificates are certificates of which one is damaged.
func unsoundCertificates(t *testing.T) *credfile.Certificates {
	t.Helper()

	ca, profiles := tlsProfiles(t, "none")
	c := profiles["mail"].Certificates[0]
	l := ca.Server(t, "mx.example.test")

	if err := errors.Join(os.WriteFile(c.Chain.FilePath(), append(l.ChainPEM, ca.PEM[:len(ca.PEM)/2]...), 0o600), os.WriteFile(c.PrivateKey.FilePath(), l.KeyPEM, 0o600)); err != nil {
		t.Fatal(err)
	}

	built, err := buildTLS(map[string]config.Listener{"mx": {TLSMode: "starttls", TLSProfile: "mail"}}, profiles)
	if err != nil {
		t.Fatal(err)
	}

	return built["mx"].certs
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

// TestSessionMoved (M16.3): what a session was admitted for decides whether it may go
// on after a reload; limits and rules may change under it.
func TestSessionMoved(t *testing.T) {
	was := config.Listener{Protocol: "smtp", TLSMode: "starttls", Port: 25, MaxConnections: 5}
	s := &session{listener: "mx", admitted: was}

	for name, tc := range map[string]struct {
		edit func(*config.Listener)
		want bool
	}{
		"same":     {func(*config.Listener) {}, false},
		"limits":   {func(l *config.Listener) { l.MaxConnections, l.Port = 9, 2525 }, false},
		"profile":  {func(l *config.Listener) { l.TLSProfile = "other" }, false},
		"protocol": {func(l *config.Listener) { l.Protocol = "submission" }, true},
		"tls":      {func(l *config.Listener) { l.TLSMode = "starttls_required" }, true},
		"prepared": {func(l *config.Listener) { l.Prepared = true }, true},
		"proxy":    {func(l *config.Listener) { l.ProxyProtocol.Version = "v2" }, true},
		"redirect": {func(l *config.Listener) { l.RedirectAccounts = []string{"a"} }, true},
	} {
		l := was
		tc.edit(&l)

		if got := s.moved(config.Instance{Listeners: map[string]config.Listener{"mx": l}}); got != tc.want {
			t.Errorf("%s: moved %t", name, got)
		}
	}

	if !s.moved(config.Instance{}) {
		t.Error("a listener that is gone")
	}
}

// TestListenerLimit (M16.3): a listener's limit counts over all its addresses and
// keeps its count when it moves; another listener has its own.
func TestListenerLimit(t *testing.T) {
	mx := config.Listener{Addresses: []string{"192.0.2.1", "192.0.2.2"}, Port: 25, MaxConnections: 2}
	ic := config.Instance{MaxConnections: 9, MaxHandshakes: 1, Listeners: map[string]config.Listener{"mx": mx, "sub": {Addresses: []string{"192.0.2.1"}, Port: 587}}}
	r := &role{instance: newGate(1), handshakes: newGate(1)}

	sock := func(p plan, host string, port int64) *listener {
		return p.all[address{host: host, port: port}].cur.Load()
	}
	empty := func(at ...address) plan {
		p := plan{all: sockets{}}
		for _, a := range at {
			p.all[a] = &socket{}
		}

		return p
	}

	one := empty(address{host: "192.0.2.1", port: 25}, address{host: "192.0.2.2", port: 25}, address{host: "192.0.2.1", port: 587})
	r.use(one, ic)

	a, b, sub := sock(one, "192.0.2.1", 25), sock(one, "192.0.2.2", 25), sock(one, "192.0.2.1", 587)
	if !a.slots.enter() || !b.slots.enter() || a.slots.enter() || !sub.slots.enter() {
		t.Error("the addresses of a listener count apart, or two listeners together")
	}

	mx.Addresses, mx.Port = []string{"192.0.2.3"}, 26
	ic.Listeners = map[string]config.Listener{"mx": mx}
	two := empty(address{host: "192.0.2.3", port: 26})
	r.open = nil // nothing real to close
	r.use(two, ic)

	if sock(two, "192.0.2.3", 26).slots.enter() {
		t.Error("the count of open sessions is lost with the address")
	}
}
