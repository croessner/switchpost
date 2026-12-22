package smtp

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// tlsScript is a scripted peer on loopback. offer advertises STARTTLS;
// startReply answers it ("" closes the connection); afterwards the peer
// accepts one message and records every command it read.
type tlsScript struct {
	offer      bool
	startReply string
	cfg        *tls.Config
	// requireTLS advertises REQUIRETLS in every EHLO reply.
	requireTLS bool
	// authTLS and authPlain advertise "AUTH <list>" inside TLS and in
	// cleartext; authReply answers AUTH ("" is 235).
	authTLS, authPlain, authReply string
	// authChallenge answers AUTH without an initial response ("" is an
	// empty 334); a reply other than 334 ends the exchange.
	authChallenge string

	mu       sync.Mutex
	commands []string
}

func (s *tlsScript) record(line string) {
	s.mu.Lock()
	s.commands = append(s.commands, line)
	s.mu.Unlock()
}

// mailLine returns the MAIL command the peer saw, "" for none.
func (s *tlsScript) mailLine() string {
	s.mu.Lock()
	defer s.mu.Unlock()

	for _, c := range s.commands {
		if strings.HasPrefix(strings.ToUpper(c), "MAIL") {
			return c
		}
	}

	return ""
}

func (s *tlsScript) seen() string {
	s.mu.Lock()
	defer s.mu.Unlock()

	return strings.Join(s.commands, "|")
}

func (s *tlsScript) serve(t *testing.T) string {
	t.Helper()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()

		var conn = c

		r := bufio.NewReader(conn)
		write := func(s string) { _, _ = conn.Write([]byte(s)) }

		write("220 peer.test ESMTP\r\n")

		tlsOn := false

		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}

			line = strings.TrimRight(line, "\r\n")
			s.record(line)

			switch verb := strings.ToUpper(strings.Fields(line + " x")[0]); verb {
			case "EHLO":
				write(s.ehlo(tlsOn))
			case "STARTTLS":
				tc, ok, done := s.upgrade(c, write)
				if done {
					return
				}

				if ok {
					conn, r, tlsOn = tc, bufio.NewReader(tc), true
				}
			case "AUTH":
				if !s.login(line, r, write) {
					return
				}
			case "MAIL", "RCPT", "RSET":
				write("250 ok\r\n")
			case "DATA":
				write("354 go\r\n")
				skipContent(r)
				write("250 queued\r\n")
			case "QUIT":
				write("221 bye\r\n")

				return
			default:
				write("500 what\r\n")
			}
		}
	}()

	return ln.Addr().String()
}

// login answers AUTH; without an initial response it sends an empty
// challenge and reads the response line (RFC 4954 §4).
func (s *tlsScript) login(line string, r *bufio.Reader, write func(string)) bool {
	if strings.EqualFold(line, "AUTH PLAIN") {
		ch := s.authChallenge
		if ch == "" {
			ch = "334 \r\n"
		}

		write(ch)

		if !strings.HasPrefix(ch, "334") {
			return true
		}

		resp, err := r.ReadString('\n')
		if err != nil {
			return false
		}

		s.record(strings.TrimRight(resp, "\r\n"))
	}

	rp := s.authReply
	if rp == "" {
		rp = "235 2.7.0 ok\r\n"
	}

	write(rp)

	return true
}

// ehlo is the peer's EHLO reply, before or inside TLS.
func (s *tlsScript) ehlo(tlsOn bool) string {
	extra := ""
	if s.requireTLS {
		extra = "250-REQUIRETLS\r\n"
	}

	if a := map[bool]string{true: s.authTLS, false: s.authPlain}[tlsOn]; a != "" {
		extra += "250-AUTH " + a + "\r\n"
	}

	if s.offer && !tlsOn {
		return "250-peer.test\r\n" + extra + "250-PIPELINING\r\n250 STARTTLS\r\n"
	}

	return "250-peer.test\r\n" + extra + "250 PIPELINING\r\n"
}

func skipContent(r *bufio.Reader) {
	for {
		l, err := r.ReadString('\n')
		if err != nil || l == ".\r\n" {
			return
		}
	}
}

// upgrade answers STARTTLS; done ends the session.
func (s *tlsScript) upgrade(c net.Conn, write func(string)) (*tls.Conn, bool, bool) {
	if s.startReply == "" {
		return nil, false, true
	}

	write(s.startReply)

	if !strings.HasPrefix(s.startReply, "220") {
		return nil, false, false
	}

	tc := tls.Server(c, s.cfg)
	if tc.Handshake() != nil {
		return nil, false, true
	}

	return tc, true, false
}

func checkTLSFailure(t *testing.T, name string, res Result, want error, kind, startReply string) {
	t.Helper()

	if want != nil && !errors.Is(res.Err, want) {
		t.Errorf("%s: error %v", name, res.Err)
	}

	if got := TLSFailure(res.Err); got != kind {
		t.Errorf("%s: kind %q, want %q", name, got, kind)
	}

	// A refused STARTTLS keeps the peer's reply as sent.
	if kind == TLSFailureRefused && !strings.HasPrefix(startReply, strconv.Itoa(res.Recipients[0].Reply.Code)) {
		t.Errorf("%s: stored reply %+v", name, res.Recipients[0].Reply)
	}
}

func tlsSend(t *testing.T, addr string, ct *ClientTLS) Result {
	t.Helper()

	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	cfg := ClientConfig{LocalName: "out.example.test", TLS: ct, GreetingTimeout: 5 * time.Second, HelloTimeout: 5 * time.Second}

	return cfg.Send(context.Background(), c, envelope("a@x.test", "b@y.test"), strings.NewReader("hi\r\n"), Hooks{})
}

// TestClientStartTLS (M3.4 WP-2a): STARTTLS with a verified peer, EHLO
// again inside TLS; a required TLS without the offer, a refused STARTTLS
// and a failed handshake defer without one cleartext MAIL; cleartext is
// used only when TLS is not required and not offered.
func TestClientStartTLS(t *testing.T) {
	pool, cert := serverCert(t)
	server := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	verify := &tls.Config{ServerName: "mx.example.test", RootCAs: pool, MinVersion: tls.VersionTLS12}

	s := &tlsScript{offer: true, startReply: "220 go ahead\r\n", cfg: server}
	res := tlsSend(t, s.serve(t), &ClientTLS{Config: verify, Required: true})

	if outcomes(res) != "accepted@final" || res.TLS == nil || res.TLS.Version < tls.VersionTLS12 || s.seen() != "EHLO out.example.test|STARTTLS|EHLO out.example.test|MAIL FROM:<a@x.test>|RCPT TO:<b@y.test>|DATA|QUIT" {
		t.Fatalf("verified: %s %+v %s", outcomes(res), res.Err, s.seen())
	}

	other, _ := serverCert(t)

	for name, tc := range map[string]struct {
		script *tlsScript
		ct     *ClientTLS
		err    error
		local  bool
		kind   string
	}{
		"required, not offered": {&tlsScript{}, &ClientTLS{Config: verify, Required: true}, ErrTLSUnavailable, true, TLSFailureUnavailable},
		"refused":               {&tlsScript{offer: true, startReply: "454 4.7.0 not now\r\n"}, &ClientTLS{Config: verify}, ErrTLSRefused, false, TLSFailureRefused},
		"refused with 5xx":      {&tlsScript{offer: true, startReply: "554 5.7.0 never\r\n"}, &ClientTLS{Config: verify}, ErrTLSRefused, false, TLSFailureRefused},
		"wrong CA":              {&tlsScript{offer: true, startReply: "220 go\r\n", cfg: server}, &ClientTLS{Config: &tls.Config{ServerName: "mx.example.test", RootCAs: other, MinVersion: tls.VersionTLS12}}, nil, false, TLSFailureUntrusted},
		"wrong name":            {&tlsScript{offer: true, startReply: "220 go\r\n", cfg: server}, &ClientTLS{Config: &tls.Config{ServerName: "mx.other.test", RootCAs: pool, MinVersion: tls.VersionTLS12}}, nil, false, TLSFailureName},
		"injection":             {&tlsScript{offer: true, startReply: "220 go\r\n250 forged\r\n", cfg: server}, &ClientTLS{Config: verify}, ErrTLSInjection, false, TLSFailureHandshake},
		"obsolete TLS":          {&tlsScript{offer: true, startReply: "220 go\r\n", cfg: &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS11}}, &ClientTLS{Config: verify}, nil, false, TLSFailureHandshake},
	} {
		res := tlsSend(t, tc.script.serve(t), tc.ct)

		if outcomes(res) != "temporary@hello" || res.Recipients[0].Local != tc.local || strings.Contains(tc.script.seen(), "MAIL") {
			t.Errorf("%s: %s local %t %s", name, outcomes(res), res.Recipients[0].Local, tc.script.seen())
		}

		checkTLSFailure(t, name, res, tc.err, tc.kind, tc.script.startReply)
	}

	// Not required and not offered: cleartext.
	s = &tlsScript{}

	res = tlsSend(t, s.serve(t), &ClientTLS{Config: verify})
	if outcomes(res) != "accepted@final" || res.TLS != nil {
		t.Fatalf("cleartext: %s %+v", outcomes(res), res.TLS)
	}
}
