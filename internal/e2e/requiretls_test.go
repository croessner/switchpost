//go:build e2e && unix

package e2e

import (
	"bufio"
	"crypto/tls"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/testpki"
)

// strictPeer is a downstream server that records every command with the
// security it came under. Its zero value offers neither STARTTLS nor
// REQUIRETLS.
type strictPeer struct {
	cert       *tls.Config // STARTTLS, when set
	requireTLS bool        // REQUIRETLS inside TLS

	mu       sync.Mutex
	commands []string // "tls MAIL FROM:..." or "plain EHLO ..."
	contents int
}

func (p *strictPeer) listen(t *testing.T) string {
	t.Helper()

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = l.Close() })

	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}

			go p.session(c)
		}
	}()

	return l.Addr().String()
}

// extensions is the EHLO reply for the connection's state.
func (p *strictPeer) extensions(secured bool) string {
	out := "250-localhost\r\n"

	if p.cert != nil && !secured {
		out += "250-STARTTLS\r\n"
	}

	if p.requireTLS && secured {
		out += "250-REQUIRETLS\r\n"
	}

	return out + "250 8BITMIME\r\n"
}

func (p *strictPeer) session(c net.Conn) {
	defer func() { _ = c.Close() }()

	_ = c.SetDeadline(time.Now().Add(30 * time.Second))
	r, state := bufio.NewReader(c), "plain"

	_, _ = c.Write([]byte("220 localhost ready\r\n"))

	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}

		line = strings.TrimSpace(line)

		p.mu.Lock()
		p.commands = append(p.commands, state+" "+line)
		p.mu.Unlock()

		reply := "250 2.0.0 ok\r\n"

		switch verb, _, _ := strings.Cut(strings.ToUpper(line), " "); verb {
		case "EHLO":
			reply = p.extensions(state == "tls")
		case "STARTTLS":
			_, _ = c.Write([]byte("220 2.0.0 go\r\n"))

			s := tls.Server(c, p.cert)
			if s.Handshake() != nil {
				return
			}

			c, r, state = s, bufio.NewReader(s), "tls"

			continue
		case "DATA":
			_, _ = c.Write([]byte("354 go\r\n"))

			for line != ".\r\n" && err == nil {
				line, err = r.ReadString('\n')
			}

			p.mu.Lock()
			p.contents++
			p.mu.Unlock()
		}

		if _, err := c.Write([]byte(reply)); err != nil {
			return
		}
	}
}

// saw returns the recorded commands that contain text.
func (p *strictPeer) saw(text string) []string {
	p.mu.Lock()
	defer p.mu.Unlock()

	var out []string

	for _, c := range p.commands {
		if strings.Contains(c, text) {
			out = append(out, c)
		}
	}

	return out
}

// tlsHop turns the e2e configuration into a host whose listener offers
// STARTTLS with a certificate for localhost and whose routes, one per
// domain, verify their next hop.
func tlsHop(t *testing.T, ca *testpki.CA, routes map[string]string) func(cfg, dir string) string {
	return func(cfg, dir string) string {
		chain, key := ca.Server(t, "localhost").Write(t, dir)

		caPath := filepath.Join(dir, "hop-ca.pem")
		if err := os.WriteFile(caPath, ca.PEM, 0o600); err != nil {
			t.Fatal(err)
		}

		var domains, hops strings.Builder

		for name, addr := range routes {
			_, port, _ := net.SplitHostPort(addr)

			fmt.Fprintf(&domains, "      - smtpd.domain: %q\n        smtpd.route_ref: %s\n", name+".hop.test", name)
			fmt.Fprintf(&hops, "  %s:\n    routing.transport: smtp\n    smtp.next_hop: \"localhost:%s\"\n    smtp.tls_policy: verify\n    smtp.tls_profile_ref: hop\n", name, port)
		}

		cfg = mustReplace(cfg, "routing.routes:\n", "routing.routes:\n"+hops.String())
		cfg = mustReplace(cfg, "    smtpd.inbound_domains:\n", "    smtpd.inbound_domains:\n"+domains.String())
		cfg = mustReplace(cfg, "        smtpd.protocol: smtp\n", "        smtpd.protocol: smtp\n        smtpd.tls_mode: starttls\n        smtpd.tls_profile_ref: hop\n")

		return fmt.Sprintf("tls.profiles:\n  hop:\n    tls.ca_file: %q\n    tls.certificates:\n      - tls.chain: \"${file:%s}\"\n        tls.private_key: \"${file:%s}\"\n",
			caPath, chain, key) + cfg
	}
}

// submitRequireTLS sends one message with REQUIRETLS over STARTTLS and
// returns the reply to its content.
func submitRequireTLS(t *testing.T, e *env, ca *testpki.CA, rcpt string) string {
	t.Helper()

	c := e.dial()
	expect(t, c.cmd("STARTTLS"), "220 ")

	s := tls.Client(c.c, &tls.Config{RootCAs: ca.Pool(), ServerName: "localhost", MinVersion: tls.VersionTLS12})
	if err := s.Handshake(); err != nil {
		t.Fatal(err)
	}

	c.c, c.r = s, bufio.NewReader(s)

	expect(t, c.cmd("EHLO client.example.test"), "250 ")
	expect(t, c.cmd("MAIL FROM:<a@example.org> REQUIRETLS"), "250 ")
	expect(t, c.cmd("RCPT TO:<"+rcpt+">"), "250 ")
	expect(t, c.cmd("DATA"), "354")

	return c.cmd(strings.TrimSuffix(message, "\r\n") + "\r\n.")
}

// TestRequireTLSAcrossHops (release gate 17): a REQUIRETLS message passes
// an internal hop, a hub that hands it to an egress host whose identity
// it verifies, and the requirement reaches the egress host's next hop. A
// broken downstream (no STARTTLS, another host's certificate, no
// REQUIRETLS) and an internal hop that is not the named host stop the
// message there: no envelope and no content, neither in plaintext nor
// inside TLS.
func TestRequireTLSAcrossHops(t *testing.T) {
	ca, stranger := testpki.NewCA(t, "hop CA"), testpki.NewCA(t, "stranger CA")
	server := func(ca *testpki.CA, name string) *tls.Config {
		return &tls.Config{Certificates: []tls.Certificate{ca.Server(t, name).Cert}, MinVersion: tls.VersionTLS12}
	}

	good := &strictPeer{cert: server(ca, "localhost"), requireTLS: true}
	broken := map[string]*strictPeer{
		"plain":    {},
		"renamed":  {cert: server(ca, "other.test"), requireTLS: true},
		"foreign":  {cert: server(stranger, "localhost"), requireTLS: true},
		"optional": {cert: server(ca, "localhost")},
	}

	downstream := map[string]string{"good": good.listen(t)}
	for name, p := range broken {
		downstream[name] = p.listen(t)
	}

	egress := startConfig(t, "1m", tlsHop(t, ca, downstream))
	imposter := &strictPeer{cert: server(stranger, "localhost"), requireTLS: true}
	hops := map[string]string{"imposter": imposter.listen(t)}

	for name := range downstream {
		hops[name] = egress.smtp
	}

	hub := startConfig(t, "1m", tlsHop(t, ca, hops))

	for name := range hops {
		queuedID(t, submitRequireTLS(t, hub, ca, "x@"+name+".hop.test"))
	}

	eventually(t, "the delivery at the end of the chain", func() bool {
		good.mu.Lock()
		defer good.mu.Unlock()

		return good.contents == 1
	})

	if m := good.saw("MAIL FROM"); len(m) != 1 || !strings.HasPrefix(m[0], "tls ") || !strings.HasSuffix(m[0], " REQUIRETLS") {
		t.Errorf("last hop saw %q", m)
	}

	// Every broken hop was tried before its silence means anything.
	broken["imposter"] = imposter

	for name, p := range broken {
		eventually(t, "an attempt at "+name, func() bool { return len(p.saw("EHLO")) > 0 })
	}

	time.Sleep(2 * time.Second)

	for name, p := range broken {
		if m := append(p.saw("MAIL"), append(p.saw("RCPT"), p.saw("DATA")...)...); len(m) != 0 || p.contents != 0 {
			t.Errorf("%s: envelope or content escaped: %q", name, m)
		}
	}
}
