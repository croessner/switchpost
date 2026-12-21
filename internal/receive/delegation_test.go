package receive

import (
	"encoding/base64"
	"strings"
	"testing"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/queue"
)

func plainAs(authzid, user, pass string) string {
	return base64.StdEncoding.EncodeToString([]byte(authzid + "\x00" + user + "\x00" + pass))
}

// TestDelegatedLogin (RFC 4616 §2; M4.2 WP-2): a service listed in
// smtpd.auth_proxy_accounts logs in with its own password and names a
// user as authorization identity; the session and the job take the
// user's account. Refused: a foreign identity on a listener without
// proxy accounts (without any call), a service not listed, a wrong
// service password, an unknown user; an unavailable lookup is 454.
func TestDelegatedLogin(t *testing.T) {
	addrs, ca, f, logs, st := authPipelineStore(t, "none", func(ic *config.Instance) {
		l := ic.Listeners["s587"]
		l.AuthProxyAccounts, l.AuthProxyDomains = []string{"svc-relay", "svc-other"}, []string{"Example.TEST."}
		ic.Listeners["s587"] = l
	})

	login := func(addr, b64, want string) *smtpClient {
		var c *smtpClient

		if addr == addrs["s587"] {
			c = dial(t, addr)
			c.ehlo()
			c.startTLS(ca, nil)
		} else {
			c = dialTLS(t, addr, ca)
		}

		c.ehlo()

		expect(t, c.cmd("AUTH PLAIN "+b64), want)

		return c
	}

	c := login(addrs["s587"], plainAs("anna@example.test", "relay@example.test", marker), "235")
	qid := send(t, c)

	if j, ok := st.Job(queue.QueueID(qid)); !ok || j.Env.Account != "u-anna" {
		t.Fatalf("job account: %+v", j.Env)
	}

	if !strings.Contains(logs.String(), "account=u-anna service=svc-relay") {
		t.Errorf("delegation not logged")
	}

	login(addrs["s587"], plainAs("ben@example.test", "anna@example.test", marker), "535")
	login(addrs["s587"], plainAs("nobody@example.test", "relay@example.test", marker), "535")
	login(addrs["s587"], plainAs("ben@example.test", "relay@example.test", marker), "454")
	// Scope: a user outside the permitted domains
	// is refused without a lookup, and a service never becomes another
	// service.
	before := f.count()

	login(addrs["s587"], plainAs("anna@example.org", "relay@example.test", marker), "535")

	if f.count() != before+1 {
		t.Errorf("a user outside the domains was looked up")
	}

	login(addrs["s587"], plainAs("other@example.test", "relay@example.test", marker), "535")

	// An unavailable service login stays temporary.
	login(addrs["s587"], plainAs("anna@example.test", "ben@example.test", marker), "454")

	before = f.count()

	login(addrs["s465"], plainAs("anna@example.test", "relay@example.test", marker), "535")

	if f.count() != before {
		t.Errorf("a foreign identity on a listener without proxy accounts reached Nauthilus")
	}
}

// TestXClientRefused (ARCHITECTURE "SMTP transition"): XCLIENT is not
// offered, and the command is refused before and after AUTH; the job
// keeps the account of the login.
func TestXClientRefused(t *testing.T) {
	addrs, ca, _, _, st := authPipelineStore(t, "none", nil)
	c := dial(t, addrs["s587"])
	c.ehlo()
	c.startTLS(ca, nil)

	if r := c.ehlo(); strings.Contains(r, "XCLIENT") {
		t.Fatalf("XCLIENT offered: %q", r)
	}

	expect(t, c.cmd("XCLIENT LOGIN=ben@example.test"), "5")
	expect(t, c.cmd("AUTH PLAIN "+plain("anna@example.test", marker)), "235")
	expect(t, c.cmd("XCLIENT LOGIN=ben@example.test ADDR=192.0.2.9"), "5")

	qid := send(t, c)
	if j, ok := st.Job(queue.QueueID(qid)); !ok || j.Env.Account != "u-anna" {
		t.Fatalf("job account: %+v", j.Env)
	}
}
