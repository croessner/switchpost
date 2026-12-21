package smtp

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"strings"
	"testing"
	"time"
)

// TestServerRequireTLS (M3.4 WP-5): REQUIRETLS is advertised and
// accepted only inside TLS (RFC 8689 §4.1); a value is a syntax error.
func TestServerRequireTLS(t *testing.T) {
	p, _, _ := tlsSetup(t, func(c *ServerConfig) { c.RequireTLS = true })

	if got := p.cmd("EHLO client.example.test"); strings.Contains(got, "REQUIRETLS") {
		t.Fatalf("REQUIRETLS before TLS: %q", got)
	}

	if got := p.cmd("MAIL FROM:<a@example.test> REQUIRETLS"); !strings.HasPrefix(got, "555 ") {
		t.Fatalf("REQUIRETLS accepted before TLS: %q", got)
	}

	if got := p.cmd("STARTTLS"); !strings.HasPrefix(got, "220 ") {
		t.Fatalf("STARTTLS: %q", got)
	}

	if err := p.upgrade(); err != nil {
		t.Fatal(err)
	}

	if got := p.cmd("EHLO client.example.test"); !strings.Contains(got, "REQUIRETLS") {
		t.Fatalf("REQUIRETLS not offered inside TLS: %q", got)
	}

	if got := p.cmd("MAIL FROM:<a@example.test> REQUIRETLS=yes"); !strings.HasPrefix(got, "501 ") {
		t.Fatalf("REQUIRETLS with a value: %q", got)
	}

	if got := p.cmd("MAIL FROM:<a@example.test> REQUIRETLS"); !strings.HasPrefix(got, "250 ") {
		t.Fatalf("REQUIRETLS inside TLS: %q", got)
	}
}

// TestClientRequireTLS (M3.4 WP-5): the client sends REQUIRETLS inside
// TLS to a peer that offers it, and refuses locally with 5.7.30 and
// ErrRequireTLS when TLS is missing or the peer does not offer it
// (RFC 8689 §4.2.1), without sending MAIL.
func TestClientRequireTLS(t *testing.T) {
	pool, cert := serverCert(t)
	server := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	verify := &tls.Config{RootCAs: pool, ServerName: "mx.example.test", MinVersion: tls.VersionTLS12}

	for name, tc := range map[string]struct {
		script *tlsScript
		ct     *ClientTLS
		ok     bool
	}{
		"offered inside TLS": {&tlsScript{offer: true, startReply: "220 go\r\n", cfg: server, requireTLS: true}, &ClientTLS{Config: verify, Required: true}, true},
		"not offered":        {&tlsScript{offer: true, startReply: "220 go\r\n", cfg: server}, &ClientTLS{Config: verify, Required: true}, false},
		"no TLS":             {&tlsScript{requireTLS: true}, nil, false},
	} {
		addr := tc.script.serve(t)

		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}

		cfg := ClientConfig{LocalName: "out.example.test", TLS: tc.ct, GreetingTimeout: 5 * time.Second, HelloTimeout: 5 * time.Second}
		env := envelope("a@x.test", "b@y.test")
		env.RequireTLS = true
		res := cfg.Send(context.Background(), c, env, strings.NewReader("hi\r\n"), Hooks{})
		_ = c.Close()

		mail := tc.script.mailLine()

		switch {
		case tc.ok && (res.Recipients[0].Outcome != OutcomeAccepted || !strings.Contains(mail, "REQUIRETLS")):
			t.Errorf("%s: %+v mail %q", name, res.Recipients[0], mail)
		case !tc.ok && (res.Recipients[0].Outcome != OutcomePermanent || res.Recipients[0].Reply.Enhanced != (EnhancedCode{5, 7, 30}) || !errors.Is(res.Err, ErrRequireTLS) || mail != ""):
			t.Errorf("%s: %+v err %v mail %q", name, res.Recipients[0], res.Err, mail)
		}
	}
}
