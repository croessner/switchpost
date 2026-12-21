package smtp

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"testing"
	"time"
)

// Synthetic credentials of a test relay.
const (
	authUser = "relay-user@example.test"
	authPass = "synthetic-secret"
)

func authSend(t *testing.T, addr string, ct *ClientTLS, hooks Hooks) Result {
	t.Helper()

	return authSendAs(t, addr, ct, hooks, authUser, authPass)
}

func authSendAs(t *testing.T, addr string, ct *ClientTLS, hooks Hooks, user, pass string) Result {
	t.Helper()

	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	cfg := ClientConfig{
		LocalName: "out.example.test", TLS: ct, GreetingTimeout: 5 * time.Second, HelloTimeout: 5 * time.Second,
		Auth: &ClientAuth{Mechanism: "plain", Username: user, Password: pass},
	}

	return cfg.Send(context.Background(), c, envelope("a@x.test", "b@y.test"), strings.NewReader("hi\r\n"), hooks)
}

// TestClientAuth: PLAIN after STARTTLS and the second EHLO, before MAIL
// (RFC 4954 §4, RFC 4616 §2); without TLS, without the mechanism inside
// TLS (also when it is offered only before), and with 535, 454 or a
// challenge the recipients defer temporarily without MAIL.
func TestClientAuth(t *testing.T) {
	pool, cert := serverCert(t)
	server := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	verify := &ClientTLS{Config: &tls.Config{ServerName: "mx.example.test", RootCAs: pool, MinVersion: tls.VersionTLS12}, Required: true}

	s := &tlsScript{offer: true, startReply: "220 go\r\n", cfg: server, authTLS: "LOGIN PLAIN"}
	res := authSend(t, s.serve(t), verify, Hooks{})

	initial := base64.StdEncoding.EncodeToString([]byte("\x00" + authUser + "\x00" + authPass))
	if want := "EHLO out.example.test|STARTTLS|EHLO out.example.test|AUTH PLAIN " + initial + "|MAIL FROM:<a@x.test>|RCPT TO:<b@y.test>|DATA|QUIT"; outcomes(res) != "accepted@final" || s.seen() != want {
		t.Fatalf("login: %s %v %s", outcomes(res), res.Err, s.seen())
	}

	for name, tc := range map[string]struct {
		script *tlsScript
		ct     *ClientTLS
		err    error
		local  bool
		code   int
	}{
		"no TLS":              {&tlsScript{authPlain: "PLAIN"}, nil, ErrAuthUnavailable, true, 451},
		"offered only before": {&tlsScript{offer: true, startReply: "220 go\r\n", cfg: server, authPlain: "PLAIN"}, verify, ErrAuthUnavailable, true, 451},
		"other mechanism":     {&tlsScript{offer: true, startReply: "220 go\r\n", cfg: server, authTLS: "LOGIN"}, verify, ErrAuthUnavailable, true, 451},
		"535":                 {&tlsScript{offer: true, startReply: "220 go\r\n", cfg: server, authTLS: "PLAIN", authReply: "535 5.7.8 bad credentials\r\n"}, verify, ErrAuthRefused, false, 535},
		"454":                 {&tlsScript{offer: true, startReply: "220 go\r\n", cfg: server, authTLS: "PLAIN", authReply: "454 4.7.0 later\r\n"}, verify, ErrAuthRefused, false, 454},
		"challenge":           {&tlsScript{offer: true, startReply: "220 go\r\n", cfg: server, authTLS: "PLAIN", authReply: "334 \r\n"}, verify, ErrAuthRefused, true, 451},
		"unverified TLS": {&tlsScript{offer: true, startReply: "220 go\r\n", cfg: server, authTLS: "PLAIN"},
			&ClientTLS{Config: &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}}, ErrAuthUnavailable, true, 451},
	} {
		res := authSend(t, tc.script.serve(t), tc.ct, Hooks{})
		r := res.Recipients[0]

		if outcomes(res) != "temporary@auth" || r.Local != tc.local || r.Reply.Code != tc.code || !errors.Is(res.Err, tc.err) || strings.Contains(tc.script.seen(), "MAIL") {
			t.Errorf("%s: %s %+v %v %s", name, outcomes(res), r, res.Err, tc.script.seen())
		}

		if leak := fmt.Sprintf("%v %+v", res.Err, res); strings.Contains(leak, authPass) || strings.Contains(leak, initial) {
			t.Errorf("%s: credentials rendered", name)
		}

		if len(r.Reply.Lines) != 0 && !r.Local {
			t.Errorf("%s: peer text kept: %q", name, r.Reply.Lines)
		}
	}

	// Without Auth no AUTH is sent, although the peer offers it.
	s = &tlsScript{offer: true, startReply: "220 go\r\n", cfg: server, authTLS: "PLAIN"}
	if res := tlsSend(t, s.serve(t), verify); outcomes(res) != "accepted@final" || strings.Contains(s.seen(), "AUTH") {
		t.Fatalf("no auth: %s %s", outcomes(res), s.seen())
	}
}

// TestClientAuthRedacted: no rendering of ClientAuth shows the password:
// text, %#v, JSON and structured logs.
func TestClientAuthRedacted(t *testing.T) {
	var logged bytes.Buffer

	js, err := json.Marshal(struct{ Auth *ClientAuth }{&ClientAuth{Password: authPass}})
	if err != nil {
		t.Fatal(err)
	}

	slog.New(slog.NewJSONHandler(&logged, nil)).Info("x", "auth", ClientAuth{Password: authPass}, "cfg", ClientConfig{Auth: &ClientAuth{Password: authPass}})

	if leak := fmt.Sprintf("%v %+v %#v %s %s", ClientAuth{Password: authPass}, &ClientAuth{Password: authPass}, ClientAuth{Password: authPass}, js, logged.String()); strings.Contains(leak, authPass) {
		t.Fatalf("credentials rendered: %s", leak)
	}
}

// TestClientAuthHook: BeforeAuth sees the mechanism and can defer before
// the credentials are sent.
func TestClientAuthHook(t *testing.T) {
	pool, cert := serverCert(t)
	server := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	verify := &ClientTLS{Config: &tls.Config{ServerName: "mx.example.test", RootCAs: pool, MinVersion: tls.VersionTLS12}, Required: true}

	var mech string

	s := &tlsScript{offer: true, startReply: "220 go\r\n", cfg: server, authTLS: "PLAIN"}
	res := authSend(t, s.serve(t), verify, Hooks{BeforeAuth: func(m string) error { mech = m; return errHook }})

	if mech != "PLAIN" || outcomes(res) != "temporary@auth" || !res.Recipients[0].Hooked || strings.Contains(s.seen(), "AUTH") {
		t.Fatalf("%q %s %s", mech, outcomes(res), s.seen())
	}
}

// TestClientAuthLineLimit: the initial response goes on the AUTH line
// while that line stays within 512 octets with CRLF; one octet more
// sends AUTH PLAIN, waits for the empty challenge and sends the response
// alone (RFC 4954 §4).
func TestClientAuthLineLimit(t *testing.T) {
	pool, cert := serverCert(t)
	server := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	verify := &ClientTLS{Config: &tls.Config{ServerName: "mx.example.test", RootCAs: pool, MinVersion: tls.VersionTLS12}, Required: true}

	// "AUTH PLAIN " (11) + base64 + CRLF (2): base64 grows in steps of
	// four, so 372 octets give a 509-octet line and 373 one of 513.
	for _, tc := range []struct {
		raw     int
		initial bool
	}{{372, true}, {373, false}} {
		pass := strings.Repeat("p", tc.raw-2-len(authUser))
		resp := base64.StdEncoding.EncodeToString([]byte("\x00" + authUser + "\x00" + pass))
		s := &tlsScript{offer: true, startReply: "220 go\r\n", cfg: server, authTLS: "PLAIN"}

		res := authSendAs(t, s.serve(t), verify, Hooks{}, authUser, pass)

		want := "AUTH PLAIN " + resp + "|MAIL"
		if !tc.initial {
			want = "AUTH PLAIN|" + resp + "|MAIL"
		}

		if outcomes(res) != "accepted@final" || !strings.Contains(s.seen(), want) {
			t.Errorf("%d: %s %v", tc.raw, outcomes(res), res.Err)
		}

		if n := len("AUTH PLAIN " + resp + "\r\n"); (n <= 512) != tc.initial {
			t.Errorf("%d: line of %d octets on the wrong side of the limit", tc.raw, n)
		}
	}
}

// TestClientAuthChallenge: without an initial
// response, a success before the response, a multi-line or nonempty
// challenge never lead to MAIL and never carry the credentials.
func TestClientAuthChallenge(t *testing.T) {
	pool, cert := serverCert(t)
	server := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	verify := &ClientTLS{Config: &tls.Config{ServerName: "mx.example.test", RootCAs: pool, MinVersion: tls.VersionTLS12}, Required: true}
	pass := strings.Repeat("p", 400)
	resp := base64.StdEncoding.EncodeToString([]byte("\x00" + authUser + "\x00" + pass))

	for name, ch := range map[string]string{
		"premature success": "235 2.7.0 ok\r\n",
		"multi-line":        "334-\r\n334 ZGF0YQ==\r\n",
		"server data":       "334 ZGF0YQ==\r\n",
		"blank data":        "334  \r\n",
	} {
		s := &tlsScript{offer: true, startReply: "220 go\r\n", cfg: server, authTLS: "PLAIN", authChallenge: ch}
		res := authSendAs(t, s.serve(t), verify, Hooks{}, authUser, pass)

		if outcomes(res) != "temporary@auth" || strings.Contains(s.seen(), "MAIL") || strings.Contains(s.seen(), resp) || !errors.Is(res.Err, ErrAuthRefused) {
			t.Errorf("%s: %s %v %s", name, outcomes(res), res.Err, s.seen())
		}
	}
}
