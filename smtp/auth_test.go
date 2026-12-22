package smtp

import (
	"context"
	"encoding/base64"
	"strings"
	"testing"
)

// authHandler offers mechs and answers with result, recording calls.
type authHandler struct {
	recHandler
	mechs  []string
	result AuthResult
	creds  []Credentials
}

func (h *authHandler) AuthMechanisms(context.Context) []string { return h.mechs }

func (h *authHandler) Authenticate(_ context.Context, c Credentials) AuthResult {
	h.creds = append(h.creds, c)

	return h.result
}

func b64(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

func authRun(t *testing.T, h *authHandler, mutate func(*ServerConfig), in ...string) string {
	t.Helper()

	cfg := testConfig()
	if mutate != nil {
		mutate(&cfg)
	}

	out, _, _ := run(t, cfg, h, chunks(in...))

	return out
}

func allMechs() []string { return []string{MechOAuthBearer, MechXOAUTH2, MechPlain, MechLogin} }

func TestAuthPlain(t *testing.T) {
	h := &authHandler{mechs: allMechs(), result: AuthOK}
	out := authRun(t, h, nil,
		"EHLO c.example\r\n",
		"AUTH PLAIN "+b64("\x00anna\x00secret")+"\r\n",
		"AUTH PLAIN "+b64("\x00anna\x00secret")+"\r\n",
		"MAIL FROM:<anna@example.test> AUTH=<>\r\n",
		"QUIT\r\n")

	for _, want := range []string{
		"250 AUTH OAUTHBEARER XOAUTH2 PLAIN LOGIN\r\n",
		"235 2.7.0 Authentication successful\r\n",
		"503 5.5.1 Bad sequence of commands\r\n", // AUTH once per session
		"250 2.1.0 Sender OK\r\n",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in\n%s", want, out)
		}
	}

	if len(h.creds) != 1 || h.creds[0] != (Credentials{Mechanism: MechPlain, Username: "anna", Secret: "secret"}) {
		t.Fatalf("credentials %+v", h.creds)
	}
}

func TestAuthChallenges(t *testing.T) {
	for name, tc := range map[string]struct {
		in   []string
		want Credentials
	}{
		"PLAIN without initial response": {
			[]string{"AUTH PLAIN\r\n", b64("anna\x00anna\x00pw") + "\r\n"},
			Credentials{Mechanism: MechPlain, Username: "anna", AuthzID: "anna", Secret: "pw"},
		},
		// The handler decides on an identity for another user (M4.2
		// WP-2); the parser passes it on.
		"PLAIN authzid for another": {
			[]string{"AUTH PLAIN " + b64("ben\x00anna\x00pw") + "\r\n"},
			Credentials{Mechanism: MechPlain, Username: "anna", AuthzID: "ben", Secret: "pw"},
		},
		"LOGIN with prompts": {
			[]string{"AUTH LOGIN\r\n", b64("anna") + "\r\n", b64("pw") + "\r\n"},
			Credentials{Mechanism: MechLogin, Username: "anna", Secret: "pw"},
		},
		"LOGIN with the user name as initial response": {
			[]string{"AUTH LOGIN " + b64("anna") + "\r\n", b64("pw") + "\r\n"},
			Credentials{Mechanism: MechLogin, Username: "anna", Secret: "pw"},
		},
		"XOAUTH2": {
			[]string{"AUTH XOAUTH2 " + b64("user=anna@example.test\x01auth=Bearer tok\x01\x01") + "\r\n"},
			Credentials{Mechanism: MechXOAUTH2, Username: "anna@example.test", AuthzID: "anna@example.test", Secret: "tok"},
		},
		"OAUTHBEARER with authzid": {
			[]string{"AUTH OAUTHBEARER " + b64("n,a=anna=2Cx@example.test,\x01host=mx\x01port=587\x01auth=Bearer tok\x01\x01") + "\r\n"},
			Credentials{Mechanism: MechOAuthBearer, AuthzID: "anna,x@example.test", Secret: "tok"},
		},
		"OAUTHBEARER without authzid": {
			[]string{"AUTH OAUTHBEARER\r\n", b64("n,,\x01auth=Bearer tok\x01\x01") + "\r\n"},
			Credentials{Mechanism: MechOAuthBearer, Secret: "tok"},
		},
	} {
		h := &authHandler{mechs: allMechs(), result: AuthOK}

		in := append([]string{"EHLO c.example\r\n"}, tc.in...)

		out := authRun(t, h, nil, append(in, "QUIT\r\n")...)

		if !strings.Contains(out, "235 2.7.0") || len(h.creds) != 1 || h.creds[0] != tc.want {
			t.Errorf("%s: %+v\n%s", name, h.creds, out)
		}

		// An empty challenge is "334" SP CRLF.
		if strings.HasPrefix(tc.in[0], "AUTH PLAIN\r") && !strings.Contains(out, "\r\n334 \r\n") {
			t.Errorf("%s: empty challenge\n%q", name, out)
		}
	}
}

// Refusals before the verifier: none of them reaches Authenticate, all are
// charged to the error budget.
func TestAuthRefusedBeforeVerifier(t *testing.T) {
	for name, tc := range map[string]struct {
		in   []string
		want string
	}{
		"hidden mechanism":       {[]string{"AUTH LOGIN\r\n"}, "504 5.5.4"},
		"unknown mechanism":      {[]string{"AUTH CRAM-MD5\r\n"}, "504 5.5.4"},
		"cancel":                 {[]string{"AUTH PLAIN\r\n", "*\r\n"}, "501 5.0.0"},
		"cancel initial":         {[]string{"AUTH PLAIN *\r\n"}, "501 5.0.0"},
		"bad base64":             {[]string{"AUTH PLAIN %%%\r\n"}, "501 5.5.2"},
		"empty response":         {[]string{"AUTH PLAIN\r\n", "\r\n"}, "501 5.5.2"},
		"empty password":         {[]string{"AUTH PLAIN " + b64("\x00anna\x00") + "\r\n"}, "535 5.7.8"},
		"control character":      {[]string{"AUTH PLAIN " + b64("\x00an\nna\x00pw") + "\r\n"}, "535 5.7.8"},
		"channel binding":        {[]string{"AUTH OAUTHBEARER " + b64("p=tls-unique,,\x01auth=Bearer t\x01\x01") + "\r\n"}, "535 5.7.8"},
		"no bearer":              {[]string{"AUTH XOAUTH2 " + b64("user=a\x01auth=Basic x\x01\x01") + "\r\n"}, "535 5.7.8"},
		"XOAUTH2 without user":   {[]string{"AUTH XOAUTH2 " + b64("auth=Bearer t\x01\x01") + "\r\n"}, "535 5.7.8"},
		"no mechanism":           {[]string{"AUTH\r\n"}, "501 5.5.4"},
		"oversized secret":       {[]string{"AUTH PLAIN " + b64("\x00anna\x00"+strings.Repeat("x", maxAuthSecret+1)) + "\r\n"}, "535 5.7.8"},
		"in a transaction":       {[]string{"MAIL FROM:<a@example.test>\r\n", "AUTH PLAIN " + b64("\x00a\x00b") + "\r\n"}, "503 5.5.1"},
		"MAIL AUTH= bad xtext":   {[]string{"MAIL FROM:<a@example.test> AUTH=a+zz\r\n"}, "501 5.5.4"},
		"MAIL AUTH= empty value": {[]string{"MAIL FROM:<a@example.test> AUTH=\r\n"}, "501 5."},
	} {
		h := &authHandler{mechs: []string{MechPlain, MechXOAUTH2, MechOAuthBearer}, result: AuthOK}

		in := append([]string{"EHLO c.example\r\n"}, tc.in...)

		out := authRun(t, h, nil, append(in, "QUIT\r\n")...)

		if !strings.Contains(out, "\r\n"+tc.want) || len(h.creds) != 0 {
			t.Errorf("%s: calls %d\n%s", name, len(h.creds), out)
		}
	}
}

func TestAuthOAuthFailureChallenge(t *testing.T) {
	h := &authHandler{mechs: allMechs(), result: AuthInvalid}
	out := authRun(t, h, nil,
		"EHLO c.example\r\n",
		"AUTH OAUTHBEARER "+b64("n,,\x01auth=Bearer bad\x01\x01")+"\r\n",
		"AQ==\r\n",
		"QUIT\r\n")

	if !strings.Contains(out, "334 "+oauthError+"\r\n535 5.7.8") {
		t.Fatalf("OAUTHBEARER failure:\n%s", out)
	}

	// A temporary refusal (soft bounce) keeps the error challenge for
	// both OAuth mechanisms and ends with 454.
	for _, first := range []string{
		"AUTH OAUTHBEARER " + b64("n,,\x01auth=Bearer bad\x01\x01"),
		"AUTH XOAUTH2 " + b64("user=a\x01auth=Bearer bad\x01\x01"),
	} {
		h = &authHandler{mechs: allMechs(), result: AuthInvalidTemporary}
		out = authRun(t, h, nil, "EHLO c.example\r\n", first+"\r\n", "AQ==\r\n", "QUIT\r\n")

		if !strings.Contains(out, "334 "+oauthError+"\r\n454 4.7.0") || strings.Contains(out, "535") {
			t.Fatalf("temporary OAuth refusal:\n%s", out)
		}
	}

	// A cancellation of the error challenge is 501, for a permanent and a
	// temporary refusal alike (RFC 4954 §4).
	for _, res := range []AuthResult{AuthInvalid, AuthInvalidTemporary} {
		h = &authHandler{mechs: allMechs(), result: res}
		out = authRun(t, h, nil, "EHLO c.example\r\n", "AUTH OAUTHBEARER "+b64("n,,\x01auth=Bearer bad\x01\x01")+"\r\n", "*\r\n", "QUIT\r\n")

		if !strings.Contains(out, "334 "+oauthError+"\r\n501 5.0.0") {
			t.Fatalf("cancelled challenge %d:\n%s", res, out)
		}
	}

	// A plain temporary refusal has no challenge.
	h = &authHandler{mechs: allMechs(), result: AuthInvalidTemporary}
	if out = authRun(t, h, nil, "EHLO c.example\r\n", "AUTH PLAIN "+b64("\x00a\x00b")+"\r\n", "QUIT\r\n"); strings.Contains(out, "334 ") || !strings.Contains(out, "454 4.7.0") {
		t.Fatalf("temporary PLAIN refusal:\n%s", out)
	}

	// A verifier outage is 454 at once, without the error challenge.
	h = &authHandler{mechs: allMechs(), result: AuthUnavailable}
	out = authRun(t, h, nil, "EHLO c.example\r\n", "AUTH XOAUTH2 "+b64("user=a\x01auth=Bearer t\x01\x01")+"\r\n", "QUIT\r\n")

	if strings.Contains(out, "334 ") || !strings.Contains(out, "454 4.7.0") {
		t.Fatalf("XOAUTH2 outage:\n%s", out)
	}
}

// TestAuthAttemptLimit: three verifier calls, 535 or 454 alike, then the
// next AUTH closes the session without a call.
func TestAuthAttemptLimit(t *testing.T) {
	for _, res := range []AuthResult{AuthInvalid, AuthUnavailable} {
		h := &authHandler{mechs: allMechs(), result: res}
		try := "AUTH PLAIN " + b64("\x00anna\x00pw") + "\r\n"
		out := authRun(t, h, nil, "EHLO c.example\r\n", try, "RSET\r\n", try, "EHLO c.example\r\n", try, try)

		if len(h.creds) != 3 || !strings.HasSuffix(out, "421 4.7.0 Too many errors or commands, closing connection\r\n") {
			t.Fatalf("result %d: calls %d\n%s", res, len(h.creds), out)
		}
	}
}

func TestAuthRequired(t *testing.T) {
	h := &authHandler{mechs: []string{MechPlain}, result: AuthOK}
	out := authRun(t, h, func(c *ServerConfig) { c.AuthRequired = true },
		"EHLO c.example\r\n",
		"MAIL FROM:<a@example.test>\r\n",
		"AUTH PLAIN "+b64("\x00a\x00b")+"\r\n",
		"EHLO c.example\r\n",
		"MAIL FROM:<a@example.test>\r\n",
		"QUIT\r\n")

	if !strings.Contains(out, "530 5.7.0 Authentication required\r\n") || !strings.Contains(out, "250 2.1.0") {
		t.Fatalf("out:\n%s", out)
	}

	// After the login EHLO no longer offers AUTH.
	if strings.Count(out, "AUTH PLAIN") != 1 {
		t.Fatalf("AUTH offered after login:\n%s", out)
	}
}

// waiverHandler answers LoginWaived with waived.
type waiverHandler struct {
	recHandler
	waived bool
}

func (h *waiverHandler) LoginWaived(context.Context) bool { return h.waived }

// TestAuthRequiredWaived: a Handler that vouches for the client lets MAIL
// start without AUTH; one that does not keeps the 530.
func TestAuthRequiredWaived(t *testing.T) {
	for _, waived := range []bool{true, false} {
		cfg := testConfig()
		cfg.AuthRequired = true

		out, _, _ := run(t, cfg, &waiverHandler{waived: waived}, chunks("EHLO c.example\r\n", "MAIL FROM:<a@example.test>\r\n", "QUIT\r\n"))
		if got := strings.Contains(out, "250 2.1.0"); got != waived || strings.Contains(out, "530 5.7.0") == waived {
			t.Errorf("waived %v:\n%s", waived, out)
		}
	}
}

func TestAuthNotOffered(t *testing.T) {
	// No AuthHandler, or an empty set: no EHLO line, AUTH 502, MAIL AUTH=
	// unknown, and the long AUTH line limit does not apply.
	for name, h := range map[string]Handler{"plain handler": &recHandler{}, "empty set": &authHandler{}} {
		out, _, _ := run(t, testConfig(), h, chunks(
			"EHLO c.example\r\n",
			"AUTH PLAIN "+b64("\x00a\x00b")+"\r\n",
			"MAIL FROM:<a@example.test> AUTH=<>\r\n",
			"AUTH PLAIN "+strings.Repeat("A", 600)+"\r\n",
			"QUIT\r\n"))

		for _, want := range []string{"502 5.5.1", "555 5.5.4", "500 5.5.2 Line too long"} {
			if !strings.Contains(out, want) || strings.Contains(out, "250-AUTH") || strings.Contains(out, "250 AUTH") {
				t.Errorf("%s: missing %q\n%s", name, want, out)
			}
		}
	}

	// With AUTH offered a long initial response is a normal AUTH line.
	h := &authHandler{mechs: []string{MechXOAUTH2}, result: AuthOK}
	long := b64("user=a\x01auth=Bearer " + strings.Repeat("t", 4000) + "\x01\x01")
	out := authRun(t, h, nil, "EHLO c.example\r\n", "AUTH XOAUTH2 "+long+"\r\n", "QUIT\r\n")

	if !strings.Contains(out, "235 2.7.0") {
		t.Fatalf("long initial response:\n%s", out)
	}
}

// TestAuthReviewRev39: an over-long response is 500 5.5.6 (W2); AUTH=
// stays valid after a login and a new EHLO (W4).
func TestAuthReviewRev39(t *testing.T) {
	h := &authHandler{mechs: allMechs(), result: AuthOK}
	out := authRun(t, h, nil, "EHLO c.example\r\n", "AUTH PLAIN\r\n", strings.Repeat("A", MaxAuthLine+10)+"\r\n",
		"AUTH PLAIN "+b64("\x00a\x00b")+"\r\n", "EHLO c.example\r\n", "MAIL FROM:<a@example.test> AUTH=<>\r\n", "QUIT\r\n")

	for _, want := range []string{"500 5.5.6", "235 2.7.0", "250 2.1.0"} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q\n%s", want, out)
		}
	}
}

func TestValidXtext(t *testing.T) {
	for v, ok := range map[string]bool{"anna@example.test": true, "a+2Bb": true, "a+2b": false, "a+2": false, "a=b": false, "a b": false, "": false} {
		if validXtext(v) != ok {
			t.Errorf("%q: %v", v, !ok)
		}
	}
}
