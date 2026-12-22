//go:build e2e && unix

package e2e

import (
	"bufio"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/nauthilus/nauthilustest"
	"github.com/croessner/switchpost/internal/testpki"
)

// Synthetic test identities; nothing here is a real credential.
const (
	serviceUser     = "switchpost-e2e"
	servicePassword = "synthetic-service-secret"
	senderLogin     = "sender@example.test"
	senderPassword  = "synthetic-user-secret"
	senderAccount   = "u-sender"
)

// authTarget is the Nauthilus a system checks logins with, and the test
// identity it knows.
type authTarget struct {
	endpoint, caPEM          string
	serviceUser, servicePass string
	login, password, account string
	// oauth, when set, is the profile's nauthilus.oauth block; the
	// implicit TLS listener then also offers XOAUTH2 and OAUTHBEARER.
	oauth string
}

// authEnv is a system with submission listeners on implicit TLS (465,
// PLAIN) and STARTTLS (587, PLAIN and LOGIN) whose logins Nauthilus
// checks.
type authEnv struct {
	*env
	auth        *nauthilustest.Server // nil against a real Nauthilus
	tgt         authTarget
	submission  string
	submission2 string // STARTTLS
	ca          *testpki.CA
}

// startAuthenticated runs the system against a synthetic Nauthilus.
func startAuthenticated(t *testing.T, interval string, edits ...func(cfg, dir string) string) *authEnv {
	t.Helper()

	srv := nauthilustest.Start(t, serviceUser, servicePassword, map[string]nauthilustest.Identity{
		senderLogin: {Password: senderPassword, Account: senderAccount},
	})
	a := startAuthTarget(t, interval, authTarget{
		endpoint: srv.Addr, caPEM: string(srv.CA.PEM), serviceUser: serviceUser, servicePass: servicePassword,
		login: senderLogin, password: senderPassword, account: senderAccount,
	}, edits...)
	a.auth = srv

	return a
}

func startAuthTarget(t *testing.T, interval string, tgt authTarget, edits ...func(cfg, dir string) string) *authEnv {
	t.Helper()

	a := &authEnv{tgt: tgt}
	a.ca = testpki.NewCA(t, "submission CA")
	a.submission = fmt.Sprintf("127.0.0.1:%d", freePort(t))
	a.submission2 = fmt.Sprintf("127.0.0.1:%d", freePort(t))

	a.env = startConfig(t, interval, func(cfg, dir string) string {
		chain, key := a.ca.Server(t, "127.0.0.1").Write(t, dir)
		write := func(name, v string) string {
			p := filepath.Join(dir, name)
			if err := os.WriteFile(p, []byte(v), 0o600); err != nil {
				t.Fatal(err)
			}

			return p
		}
		authCA := write("nauthilus-ca.pem", tgt.caPEM)
		user := write("nauthilus-user", tgt.serviceUser+"\n")
		pass := write("nauthilus-pass", tgt.servicePass+"\n")

		top := fmt.Sprintf(`tls.profiles:
  submission:
    tls.certificates:
      - tls.chain: "${file:%s}"
        tls.private_key: "${file:%s}"
  nauthilus-client:
    tls.ca_file: %q
nauthilus.profiles:
  e2e:
    nauthilus.password:
      nauthilus.endpoint: %q
      nauthilus.tls_profile_ref: nauthilus-client
      nauthilus.service_auth:
        nauthilus.method: basic
        nauthilus.username: "${file:%s}"
        nauthilus.password: "${file:%s}"
`, chain, key, authCA, tgt.endpoint, user, pass) + tgt.oauth

		mechs := "[PLAIN]"
		if tgt.oauth != "" {
			mechs = "[PLAIN, XOAUTH2, OAUTHBEARER]"
		}

		port := a.submission[strings.LastIndexByte(a.submission, ':')+1:]
		port2 := a.submission2[strings.LastIndexByte(a.submission2, ':')+1:]
		instance := fmt.Sprintf(`      submission:
        smtpd.protocol: submission
        smtpd.addresses: ["127.0.0.1"]
        smtpd.port: %s
        smtpd.tls_mode: implicit
        smtpd.tls_profile_ref: submission
        smtpd.auth_mechanisms: %s
      submission-587:
        smtpd.protocol: submission
        smtpd.addresses: ["127.0.0.1"]
        smtpd.port: %s
        smtpd.tls_mode: starttls_required
        smtpd.tls_profile_ref: submission
        smtpd.auth_mechanisms: [PLAIN, LOGIN]
    smtpd.authentication:
      smtpd.auth_profile_ref: e2e
    routing.defaults:
      routing.relayhost_ref: relay
    smtpd.relay_rules:
      - smtpd.when:
          smtpd.destination_in: [final]
        smtpd.action: permit
      - smtpd.when:
          smtpd.listener_in_ref: [submission, submission-587]
          smtpd.authenticated: true
        smtpd.action: permit
    smtpd.mail_from_rules:
      - smtpd.when:
          smtpd.ingress_in: [submission]
        smtpd.use: sender_login
        smtpd.map_ref: sender_logins
    lookup.maps:
      sender_logins:
        lookup.entries:
          %q: %s
    smtpd.limits:`, port, mechs, port2, tgt.login, tgt.account)

		cfg = strings.Replace(cfg, "    smtpd.limits:", instance, 1)
		// Ben's domain is no longer served: only the relay rule for an
		// authenticated session lets his recipient through.
		cfg = strings.Replace(cfg, "      - smtpd.domain: \"example.org\"\n        smtpd.route_ref: relay\n", "", 1)

		cfg = top + cfg
		for _, edit := range edits {
			cfg = edit(cfg, dir)
		}

		return cfg
	})

	return a
}

// dialSubmission opens an implicit TLS session and logs in with PLAIN.
// The AUTH line is recorded redacted (POLICY: no AUTH exchange in
// diagnostics).
func (a *authEnv) dialSubmission(t *testing.T, password string) (*client, string) {
	t.Helper()

	return a.dialAuth(t, "PLAIN", base64.StdEncoding.EncodeToString([]byte("\x00"+a.tgt.login+"\x00"+password)))
}

// dialAuth opens an implicit TLS session and sends AUTH mech with the
// initial response, recorded redacted.
func (a *authEnv) dialAuth(t *testing.T, mech, initial string) (*client, string) {
	t.Helper()

	c, err := tls.Dial("tcp", a.submission, &tls.Config{RootCAs: a.ca.Pool(), ServerName: "127.0.0.1", MinVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = c.Close() })

	_ = c.SetDeadline(time.Now().Add(30 * time.Second))

	n := a.clients.Add(1)
	cl := &client{t: t, c: c, r: bufio.NewReader(c), note: func(l string) { a.note(fmt.Sprintf("client%d", n), l) }}
	expect(t, cl.reply(), "220 ")
	expect(t, cl.cmd("EHLO client.example.test"), "250 ")

	record(cl.note, "C:", "AUTH "+mech+" [redacted]")

	if _, err := c.Write([]byte("AUTH " + mech + " " + initial + "\r\n")); err != nil {
		t.Fatal(err)
	}

	return cl, cl.reply()
}

// TestQ17Authenticated runs Q17 with an authenticated test identity (the
// M1.5 deviation, owed with M3.1): the sender logs in on submission,
// Anna's success and Ben's temporary failure persist, and after a restart
// only Ben is delivered. The account reaches the job and the trace says
// ESMTPSA without naming it.
func TestQ17Authenticated(t *testing.T) {
	a := startAuthenticated(t, "3s")

	var refusals atomic.Int32

	a.relay.mu.Lock()
	a.relay.rcpt = func(addr string) string {
		if addr == "ben@example.org" && refusals.Add(1) == 1 {
			return "451 4.7.1 try again later"
		}

		return "250 2.1.5 ok"
	}
	a.relay.mu.Unlock()

	a.waitSocket("cleanup.sock")

	a.checkRefusals(t)

	c, r := a.dialSubmission(t, senderPassword)
	expect(t, r, "235 2.7.0")
	expect(t, c.cmd("MAIL FROM:<other@example.test>"), "553 5.7.1")

	reply := send(t, c, senderLogin, []string{"anna@example.net", "ben@example.org"}, message)
	expect(t, reply, "250 2.0.0 Queued as ")
	qid := strings.TrimPrefix(reply, "250 2.0.0 Queued as ")

	anna := a.mx.wait(t, 1)
	if !strings.Contains(anna[0].data, "with ESMTPSA (TLS 1.3 ") || strings.Contains(anna[0].data, senderAccount) {
		t.Fatalf("trace field: %q", strings.SplitN(anna[0].data, "\r\n\r\n", 2)[0])
	}

	for refusals.Load() == 0 {
		time.Sleep(50 * time.Millisecond)
	}

	before := a.deferralRecorded()

	a.stopAll()

	if got := a.store.account(t, a.dir, qid); got != senderAccount {
		t.Fatalf("job account %q", got)
	}

	if n := a.relay.count(); n != 0 {
		t.Fatalf("relay deliveries before the restart: %d", n)
	}

	for _, r := range roles {
		a.restart(r)
	}

	got := a.relay.wait(t, 1)
	if len(got[0].to) != 1 || got[0].to[0] != "ben@example.org" {
		t.Fatalf("relay delivery %+v", got[0].to)
	}

	time.Sleep(2 * time.Second)

	if n := a.mx.count(); n != 1 {
		t.Fatalf("anna delivered %d times", n)
	}

	q17Trace(t, a.env, qid, string(before))
	a.checkAuthLogs(t)
}

// checkRefusals: a wrong password, the unauthenticated MX and a foreign
// sender are refused before anything is queued.
func (a *authEnv) checkRefusals(t *testing.T) {
	t.Helper()

	if _, r := a.dialSubmission(t, "wrong"); !strings.HasPrefix(r, "535 5.7.8") {
		t.Fatalf("wrong password: %q", r)
	}

	mx := a.dial()
	expect(t, mx.cmd("MAIL FROM:<sender@example.test>"), "250 ")
	expect(t, mx.cmd("RCPT TO:<ben@example.org>"), "550 5.7.1")
}

// deferralRecorded waits until the queue logged both outcomes and the
// metrics file shows the deferral, and returns that metrics file.
func (a *authEnv) deferralRecorded() []byte {
	for range 200 {
		if len(a.logLines("queue", "recipient outcome")) == 2 {
			break
		}

		time.Sleep(50 * time.Millisecond)
	}

	var before []byte

	for range 100 {
		before, _ = os.ReadFile(filepath.Join(a.dir, "metrics", "queue.prom"))
		if strings.Contains(string(before), `outcome="deferred"} 1`) {
			break
		}

		time.Sleep(50 * time.Millisecond)
	}

	return before
}

// checkAuthLogs: receive logs the login with the account and the
// mechanism, Nauthilus saw the service credential and the TLS facts, and
// no log or evidence file holds a password.
func (a *authEnv) checkAuthLogs(t *testing.T) {
	t.Helper()

	ok := a.logLines("receive", "authentication succeeded")
	if len(ok) != 1 || ok[0]["account"] != senderAccount || ok[0]["mechanism"] != "PLAIN" || ok[0]["listener"] != "submission" {
		t.Fatalf("login log: %v", ok)
	}

	if failed := a.logLines("receive", "authentication failed"); len(failed) != 1 || failed[0]["cause"] != "refused" {
		t.Fatalf("refusal log: %v", failed)
	}

	reqs := a.auth.Requests()
	if len(reqs) != 2 || reqs[1].Username != senderLogin || reqs[1].Protocol != "smtp" || reqs[1].SSL != "on" || reqs[1].ClientIP != "127.0.0.1" {
		t.Fatalf("nauthilus requests: %+v", reqs)
	}

	a.noCredentials(t)
}

// noCredentials checks every file of the run but the service credential
// files themselves: logs, evidence, spool, metrics.
func (a *authEnv) noCredentials(t *testing.T, extra ...string) {
	t.Helper()

	secrets := append([]string{a.tgt.password, a.tgt.servicePass, base64.StdEncoding.EncodeToString([]byte("\x00" + a.tgt.login + "\x00" + a.tgt.password))}, extra...)

	err := filepath.WalkDir(a.dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || d.Name() == "nauthilus-pass" || d.Type()&fs.ModeSocket != 0 {
			return err
		}

		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}

		for _, s := range secrets {
			if strings.Contains(string(b), s) {
				t.Errorf("%s holds a credential", p)
			}
		}

		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// TestAuthOutage: an unreachable Nauthilus answers 454 and queues
// nothing; after recovery the same login succeeds.
func TestAuthOutage(t *testing.T) {
	a := startAuthenticated(t, "1m")
	a.waitSocket("cleanup.sock")
	a.auth.SetDown(true)

	_, r := a.dialSubmission(t, senderPassword)
	expect(t, r, "454 4.7.0")

	if u := a.logLines("receive", "authentication unavailable"); len(u) != 1 || u[0]["cause"] != "unavailable" {
		t.Fatalf("outage log: %v", u)
	}

	a.auth.SetDown(false)

	c, r := a.dialSubmission(t, senderPassword)
	expect(t, r, "235 2.7.0")
	expect(t, send(t, c, senderLogin, []string{"anna@example.net"}, message), "250 2.0.0 Queued as ")
	a.mx.wait(t, 1)
}

// dialLogin opens a session on the STARTTLS listener, upgrades it and
// logs in with LOGIN; the exchange is recorded redacted.
func (a *authEnv) dialLogin(t *testing.T, password string) (*client, string) {
	t.Helper()

	raw, err := net.Dial("tcp", a.submission2)
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = raw.Close() })

	_ = raw.SetDeadline(time.Now().Add(30 * time.Second))

	n := a.clients.Add(1)
	note := func(l string) { a.note(fmt.Sprintf("client%d", n), l) }
	cl := &client{t: t, c: raw, r: bufio.NewReader(raw), note: note}
	expect(t, cl.reply(), "220 ")
	expect(t, cl.cmd("EHLO client.example.test"), "250 ")
	expect(t, cl.cmd("MAIL FROM:<"+a.tgt.login+">"), "530 5.7.0")
	expect(t, cl.cmd("STARTTLS"), "220 ")

	c := tls.Client(raw, &tls.Config{RootCAs: a.ca.Pool(), ServerName: "127.0.0.1", MinVersion: tls.VersionTLS12})
	cl = &client{t: t, c: c, r: bufio.NewReader(c), note: note}
	expect(t, cl.cmd("EHLO client.example.test"), "250 ")
	expect(t, cl.cmd("AUTH LOGIN"), "334 ")

	for _, v := range []string{a.tgt.login, password} {
		record(note, "C:", "[redacted]")

		if _, err := c.Write([]byte(base64.StdEncoding.EncodeToString([]byte(v)) + "\r\n")); err != nil {
			t.Fatal(err)
		}

		if r := cl.reply(); !strings.HasPrefix(r, "334 ") {
			return cl, r
		}
	}

	return cl, ""
}

// TestLoginOnStartTLS: submission on 587 refuses MAIL before a login,
// then LOGIN after STARTTLS succeeds and the session can submit.
func TestLoginOnStartTLS(t *testing.T) {
	a := startAuthenticated(t, "1m")
	a.waitSocket("cleanup.sock")

	c, r := a.dialLogin(t, senderPassword)
	expect(t, r, "235 2.7.0")
	expect(t, send(t, c, senderLogin, []string{"anna@example.net"}, message), "250 2.0.0 Queued as ")
	a.mx.wait(t, 1)
}
