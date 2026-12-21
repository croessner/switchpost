//go:build unix

package deliver

import (
	"crypto/tls"
	"encoding/base64"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/queue"
	"github.com/croessner/switchpost/internal/queue/filestore"
	"github.com/croessner/switchpost/internal/testpki"
	"github.com/croessner/switchpost/smtp"
)

// Synthetic service account of the test relay.
const (
	relayUser = "relay-user@example.test"
	relayPass = "synthetic-relay-secret"
)

func relayInitial(pass string) string {
	return base64.StdEncoding.EncodeToString([]byte("\x00" + relayUser + "\x00" + pass))
}

// authRelay starts a verified TLS relay that accepts the account.
func authRelay(t *testing.T) (*peer, string, *smtp.ClientTLS) {
	t.Helper()

	ca := testpki.NewCA(t, "relay CA")
	leaf := ca.Server(t, "localhost")
	p := &peer{rcpt: func(string) string { return "250 2.1.5 ok" }, final: all("250 2.0.0 queued"), auth: relayInitial(relayPass),
		tls: &tls.Config{Certificates: []tls.Certificate{leaf.Cert}, MinVersion: tls.VersionTLS12}}
	_, port, _ := net.SplitHostPort(p.listen(t, "tcp", "127.0.0.1:0"))

	return p, "localhost:" + port, &smtp.ClientTLS{Config: &tls.Config{ServerName: "localhost", RootCAs: ca.Pool(), MinVersion: tls.VersionTLS12}, Required: true}
}

// TestRelayAuth (M4.4 WP-3b): the route logs in after STARTTLS and
// before MAIL; a refused login (535) defers as smtp.auth without MAIL
// and logs an operator warning without the credentials.
func TestRelayAuth(t *testing.T) {
	for _, pass := range []string{relayPass, "wrong-synthetic"} {
		f := newFixture(t)
		p, hop, ct := authRelay(t)

		var logs syncBuffer

		f.delivererCfg(map[string]Route{"provider": {NextHop: hop, TLS: ct, Auth: &smtp.ClientAuth{Mechanism: "plain", Username: relayUser, Password: pass}}},
			func(c *Config) { c.Log = slog.New(slog.NewTextHandler(&logs, nil)) })

		qid := f.publish("a@example.test", message, "provider", "x@remote.test")
		r := f.waitFinal(qid, func(j filestore.Job) bool { return j.Rcpts[0].State != queue.StateReady }).Rcpts[0]

		p.mu.Lock()
		auths, mails := len(p.auths), len(p.mails)
		p.mu.Unlock()

		if pass == relayPass {
			if r.State != queue.StateRelayed || auths != 1 || mails != 1 {
				t.Fatalf("login: %+v auths %d mails %d", r, auths, mails)
			}

			continue
		}

		if r.State != queue.StateDeferred || r.Reason != "smtp.auth" || auths != 1 || mails != 0 {
			t.Fatalf("refused login: %+v auths %d mails %d", r, auths, mails)
		}

		out := logs.String()
		if !strings.Contains(out, `msg="outbound session failed before the service login completed"`) || strings.Contains(out, pass) || strings.Contains(out, relayInitial(pass)) || strings.Contains(out, "credentials invalid") {
			t.Fatalf("log:\n%s", out)
		}
	}
}

// authPolicy defers the service login and checks its facts.
const authPolicy = `
local p = { outbound = {} }
function p.outbound.auth(ctx, params)
  if ctx.mechanism ~= "PLAIN" or not ctx.tls.encrypted or ctx.reused ~= false then error("auth facts") end
  return { action = "defer", reason = "ok" }
end
return p
`

// TestOutboundLuaAuth: outbound.auth defers before the credentials are
// sent.
func TestOutboundLuaAuth(t *testing.T) {
	f := newFixture(t)
	p, hop, ct := authRelay(t)

	ic := luaInstance(t, "auth.lua", authPolicy, false, "outbound.auth")
	f.luaDeliverer(map[string]Route{"provider": {NextHop: hop, TLS: ct, Auth: &smtp.ClientAuth{Mechanism: "plain", Username: relayUser, Password: relayPass}}}, ic, slog.New(slog.DiscardHandler))

	qid := f.publish("a@example.test", message, "provider", "x@remote.test")
	r := f.waitFinal(qid, func(j filestore.Job) bool { return j.Rcpts[0].State != queue.StateReady }).Rcpts[0]

	p.mu.Lock()
	defer p.mu.Unlock()

	if r.State != queue.StateDeferred || r.Reason != reasonLuaDeferred || len(p.auths) != 0 || len(p.mails) != 0 {
		t.Fatalf("%+v auths %v", r, p.auths)
	}
}

// TestRouteAuthSecret: the password is read from its file at activation;
// a missing or multi-line file refuses the generation; an mx route never
// gets credentials.
func TestRouteAuthSecret(t *testing.T) {
	dir := t.TempDir()
	good, bad := filepath.Join(dir, "good"), filepath.Join(dir, "bad")

	if err := os.WriteFile(good, []byte(relayPass+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(bad, []byte("a\nb\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// The response line limit: 9,213 octets encode to 12,284, within
	// 12,286; 9,214 encode to 12,288, above it.
	fits, long := filepath.Join(dir, "fits"), filepath.Join(dir, "long")
	for file, n := range map[string]int{fits: 9213 - 2 - len(relayUser), long: 9214 - 2 - len(relayUser)} {
		if err := os.WriteFile(file, []byte(strings.Repeat("p", n)), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	checkRouteAuth(t, dir, good, bad, fits, long)
}

func checkRouteAuth(t *testing.T, dir, good, bad, fits, long string) {
	t.Helper()

	route := func(file, hop string) config.Route {
		return config.Route{Transport: "smtp", NextHop: hop, TLSPolicy: "verify", Auth: config.RouteAuth{Mechanism: "plain", Username: relayUser, Password: config.SecretFile(file)}}
	}

	a, err := routeAuth(route(good, "relay.example.test:587"))
	if err != nil || a == nil || a.Password != relayPass || a.Username != relayUser {
		t.Fatalf("%v %v", a, err)
	}

	if _, err := routeAuth(route(fits, "relay.example.test:587")); err != nil {
		t.Errorf("fits: %v", err)
	}

	for _, file := range []string{bad, long, filepath.Join(dir, "absent")} {
		if _, err := routeAuth(route(file, "relay.example.test:587")); err == nil || strings.Contains(err.Error(), dir) {
			t.Errorf("%s: %v", file, err)
		}
	}

	if a, err := routeAuth(route(good, "mx")); a != nil || err != nil {
		t.Errorf("mx route: %v %v", a, err)
	}

	if a, err := routeAuth(config.Route{Transport: "smtp", NextHop: "relay.example.test:587"}); a != nil || err != nil {
		t.Errorf("no auth: %v %v", a, err)
	}
}

// TestRelayAuthFailures: an
// untrusted certificate, a relay without PLAIN inside TLS and a relay
// that never answers AUTH defer without MAIL, keep their stage in the
// reason and warn the operator once without credentials.
func TestRelayAuthFailures(t *testing.T) {
	for name, tc := range map[string]struct {
		mutate func(*peer, *smtp.ClientTLS)
		reason string
		stage  string
		auths  int
	}{
		"untrusted certificate": {func(_ *peer, ct *smtp.ClientTLS) { ct.Config.RootCAs = testpki.NewCA(t, "other CA").Pool() }, "tls.untrusted", "stage=tls.untrusted", 0},
		"no PLAIN":              {func(p *peer, _ *smtp.ClientTLS) { p.auth = "" }, "smtp.auth", "stage=auth", 0},
		"stalled AUTH":          {func(p *peer, _ *smtp.ClientTLS) { p.authStall = true }, "smtp.auth", "stage=auth", 1},
	} {
		f := newFixture(t)
		p, hop, ct := authRelay(t)
		tc.mutate(p, ct)

		var logs syncBuffer

		f.delivererCfg(map[string]Route{"provider": {NextHop: hop, TLS: ct, Auth: &smtp.ClientAuth{Mechanism: "plain", Username: relayUser, Password: relayPass}}},
			func(c *Config) {
				c.Log = slog.New(slog.NewTextHandler(&logs, nil))
				c.Client = func(cc *smtp.ClientConfig) { cc.HelloTimeout = 300 * time.Millisecond }
			})

		qid := f.publish("a@example.test", message, "provider", "x@remote.test")
		r := f.waitFinal(qid, func(j filestore.Job) bool { return j.Rcpts[0].State != queue.StateReady }).Rcpts[0]

		p.mu.Lock()
		auths, mails := len(p.auths), len(p.mails)
		p.mu.Unlock()

		out := logs.String()

		if r.State != queue.StateDeferred || !strings.HasPrefix(r.Reason, tc.reason) || auths != tc.auths || mails != 0 {
			t.Errorf("%s: %+v auths %d mails %d", name, r, auths, mails)
		}

		if strings.Count(out, `msg="outbound session failed before the service login completed"`) != 1 || !strings.Contains(out, tc.stage) || strings.Contains(out, relayPass) || strings.Contains(out, relayInitial(relayPass)) {
			t.Errorf("%s: log:\n%s", name, out)
		}
	}
}

// TestAuthWarnOnce: one warning per attempt, also when budgets split it
// into several transactions.
func TestAuthWarnOnce(t *testing.T) {
	var logs syncBuffer

	a := &run{s: &Service{cfg: Config{Log: slog.New(slog.NewTextHandler(&logs, nil))}}}
	res := smtp.Result{Err: smtp.ErrAuthRefused, Recipients: []smtp.RecipientResult{{Outcome: smtp.OutcomeTemporary, Phase: smtp.PhaseAuth, Reply: smtp.Reply{Code: 535}}}}

	a.authWarn(res)
	a.authWarn(res)
	a.authWarn(smtp.Result{Err: smtp.ErrAuthRefused, Recipients: []smtp.RecipientResult{{Outcome: smtp.OutcomeTemporary, Phase: smtp.PhaseRcpt}}})

	if n := strings.Count(logs.String(), "outbound session failed before the service login completed"); n != 1 || !strings.Contains(logs.String(), "code=535") {
		t.Fatalf("%d warnings:\n%s", n, logs.String())
	}

	var later syncBuffer

	b := &run{s: &Service{cfg: Config{Log: slog.New(slog.NewTextHandler(&later, nil))}}}
	b.authWarn(smtp.Result{Err: smtp.ErrAuthRefused, Recipients: []smtp.RecipientResult{{Outcome: smtp.OutcomeTemporary, Phase: smtp.PhaseRcpt}}})

	if later.String() != "" {
		t.Fatalf("after MAIL:\n%s", later.String())
	}

	var hello syncBuffer

	c := &run{s: &Service{cfg: Config{Log: slog.New(slog.NewTextHandler(&hello, nil))}}}
	c.authWarn(smtp.Result{Recipients: []smtp.RecipientResult{{Outcome: smtp.OutcomeTemporary, Phase: smtp.PhaseHello, Reply: smtp.Reply{Code: 421}}}})

	if !strings.Contains(hello.String(), "stage=hello") || !strings.Contains(hello.String(), "code=421") {
		t.Fatalf("refused EHLO without an error:\n%s", hello.String())
	}
}
