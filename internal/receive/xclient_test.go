package receive

import (
	"strings"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/receive/milter/miltertest"
)

// xclientListener offers XCLIENT on the test listener to trusted.
func xclientListener(trusted string) func(*config.Instance) {
	return func(ic *config.Instance) {
		l := ic.Listeners["mx"]
		l.XClient = config.XClient{TrustedPeers: []string{trusted}, Attributes: []string{"NAME", "ADDR", "PORT"}}
		ic.Listeners["mx"] = l
	}
}

// TestXClientView (docs/addresses-and-provenance.md "XCLIENT for
// delegated inbound checks", acceptance 4 and 5): a trusted
// intermediary's XCLIENT restarts the session for the reported client;
// the intermediary's relay rights do not carry over, the trace field
// names the new client, and a second message on the session keeps the
// view after RSET.
func TestXClientView(t *testing.T) {
	addrs, st := pipelineWith(t, func(ic *config.Instance) {
		xclientListener("127.0.0.0/8")(ic)
		ic.RelayRules = []config.RelayRule{
			{Action: "permit", When: config.RelayCondition{ClientIPs: []string{"127.0.0.0/8"}}},
			{Action: "permit", When: config.RelayCondition{Destinations: []string{"final"}}},
		}
	}, nil)

	c := dial(t, addrs["mx"])

	if ehlo := c.ehlo(); !strings.Contains(ehlo, "XCLIENT NAME ADDR PORT\r\n") {
		t.Fatalf("EHLO %q", ehlo)
	}

	// The intermediary itself may relay; the test instance has no route
	// for it, which is decided only after the relay check.
	expect(t, c.cmd("MAIL FROM:<sender@example.org>"), "250 ")
	expect(t, c.cmd("RCPT TO:<x@foreign.example>"), "451 4.4.0")
	expect(t, c.cmd("RSET"), "250 ")

	expect(t, c.cmd("XCLIENT ADDR=198.51.100.7 NAME=client.example.net PORT=40000"), "220 ")
	expect(t, c.cmd("MAIL FROM:<sender@example.org>"), "503 ")
	c.ehlo()
	expect(t, c.cmd("MAIL FROM:<sender@example.org>"), "250 ")
	expect(t, c.cmd("RCPT TO:<x@foreign.example>"), "550 5.7.1")
	expect(t, c.cmd("RCPT TO:<user@example.test>"), "250 ")
	expect(t, c.cmd("DATA"), "354 ")

	got := c.cmd(content + ".")
	expect(t, got, "250 2.0.0 Queued as ")

	if b := readStored(t, st, strings.TrimPrefix(got, "250 2.0.0 Queued as ")); !strings.HasPrefix(b, "Received: from client.example.test ([198.51.100.7])") {
		t.Fatalf("trace field: %q", strings.SplitN(b, "\r\n", 2)[0])
	}

	expect(t, c.cmd("RSET"), "250 ")
	expect(t, c.cmd("MAIL FROM:<sender@example.org>"), "250 ")
	expect(t, c.cmd("RCPT TO:<x@foreign.example>"), "550 5.7.1")
}

// TestXClientConnectRules: the connect list decides again for the new
// client: client_ip_in sees the reported address, peer_ip_in the
// intermediary; a refused view answers 554 and serves only QUIT.
func TestXClientConnectRules(t *testing.T) {
	addrs, _ := pipelineWith(t, func(ic *config.Instance) {
		xclientListener("127.0.0.0/8")(ic)
		ic.ConnectRules = []config.StageRule{{ID: "blocked", When: config.StageCondition{ClientIPs: []string{"198.51.100.0/24"}, PeerIPs: []string{"127.0.0.0/8"}, AcceptedRcptGT: -1}, Action: "reject"}}
	}, nil)

	c := dial(t, addrs["mx"])
	c.ehlo()
	expect(t, c.cmd("XCLIENT ADDR=203.0.113.9"), "220 ")
	c.ehlo()
	expect(t, c.cmd("XCLIENT ADDR=198.51.100.7"), "554 ")
	expect(t, c.cmd("EHLO client.example.test"), "503 ")
}

// TestXClientUntrusted: a peer outside smtpd.xclient.trusted_peers is
// offered nothing and its XCLIENT is an unknown command.
func TestXClientUntrusted(t *testing.T) {
	addrs, _ := pipelineWith(t, xclientListener("10.0.0.0/8"), nil)

	c := dial(t, addrs["mx"])

	if ehlo := c.ehlo(); strings.Contains(ehlo, "XCLIENT") {
		t.Fatalf("EHLO %q", ehlo)
	}

	expect(t, c.cmd("XCLIENT ADDR=198.51.100.7"), "500 ")
}

// TestXClientPolicyAttributes: a policy service sees the reported client
// address and name.
func TestXClientPolicyAttributes(t *testing.T) {
	ps, ep := startPolicyServer(t, map[string]string{})

	addrs, _ := pipelineWith(t, func(ic *config.Instance) {
		xclientListener("127.0.0.0/8")(ic)
		ic.PolicyServices = map[string]config.PolicyService{"rate": {Endpoint: ep, Timeout: config.Duration(2e9), ConnectTimeout: config.Duration(1e9), IdleTimeout: config.Duration(1e10), MaxAge: config.Duration(1e11), MaxReplyBytes: 4096}}
		ic.RcptRules = []config.RcptRule{{ID: "rate", Mode: "enforce", PolicyServiceRef: "rate"}}
	}, nil)

	c := dial(t, addrs["mx"])
	c.ehlo()
	expect(t, c.cmd("XCLIENT ADDR=IPV6:2001:db8::7 NAME=client.example.net"), "220 ")
	c.ehlo()
	expect(t, c.cmd("MAIL FROM:<a@example.org>"), "250 ")
	expect(t, c.cmd("RCPT TO:<user@example.test>"), "250 ")

	reqs := ps.requests()
	if len(reqs) != 1 || reqs[0]["client_address"] != "2001:db8::7" || reqs[0]["client_name"] != "client.example.net" {
		t.Fatalf("requests %v", reqs)
	}

	// [UNAVAILABLE] forgets the name and the address.
	expect(t, c.cmd("RSET"), "250 ")
	expect(t, c.cmd("XCLIENT NAME=[UNAVAILABLE] ADDR=[UNAVAILABLE]"), "220 ")
	c.ehlo()
	expect(t, c.cmd("MAIL FROM:<a@example.org>"), "250 ")
	expect(t, c.cmd("RCPT TO:<user@example.test>"), "250 ")

	if reqs = ps.requests(); len(reqs) != 2 || reqs[1]["client_name"] != "unknown" || reqs[1]["client_address"] == "2001:db8::7" {
		t.Fatalf("after UNAVAILABLE: %v", reqs[1])
	}
}

// TestXClientAdmission: admission counts the reported client, not the
// intermediary: the new client's own limit applies, and the
// intermediary's slot is given back, so it may open further sessions;
// the reported client's exemption from recipient counting applies.
func TestXClientAdmission(t *testing.T) {
	addrs, _ := pipelineWith(t, func(ic *config.Instance) {
		xclientListener("127.0.0.0/8")(ic)
		ic.Admission = limits(1, 0, 100)
		ic.Admission.MaxConnectionsPerIP = 1
		ic.Admission.RcptExemptClientIPs = []string{"203.0.113.0/24"}
	}, nil)

	// The intermediary itself is not counted: sessions it holds open
	// before XCLIENT are not limited by its own address.
	idle := dial(t, addrs["mx"])
	if r := idle.ehlo(); !strings.HasPrefix(r, "250") {
		t.Fatalf("idle session: %q", r)
	}

	first := dial(t, addrs["mx"])
	first.ehlo()
	expect(t, first.cmd("XCLIENT ADDR=198.51.100.7"), "220 ")

	// Changing only the name or the port keeps the client's slot.
	first.ehlo()
	expect(t, first.cmd("XCLIENT NAME=client.example.net PORT=1"), "220 ")
	first.ehlo()
	expect(t, first.cmd("XCLIENT ADDR=198.51.100.7"), "220 ")

	// The intermediary's slot was released: a second session opens and
	// may not take the same client.
	second := dial(t, addrs["mx"])
	second.ehlo()
	expect(t, second.cmd("XCLIENT ADDR=198.51.100.7"), "421 4.7.0 Too many connections")

	third := dial(t, addrs["mx"])
	third.ehlo()
	expect(t, third.cmd("XCLIENT ADDR=203.0.113.9"), "220 ")
	third.ehlo()
	expect(t, third.cmd("MAIL FROM:<a@example.org>"), "250 ")

	// An exempt client's unknown recipients are not counted.
	for range 3 {
		expect(t, third.cmd("RCPT TO:<x@foreign.example>"), "550 5.7.1")
	}
}

// TestXClientAuthFacts: a submission listener behind a trusted
// intermediary sends Nauthilus the reported client, and the XCLIENT
// view ends before the login: after AUTH, XCLIENT is neither offered
// nor accepted.
func TestXClientAuthFacts(t *testing.T) {
	addrs, ca, f, _ := authPipeline(t, "none", func(ic *config.Instance) {
		l := ic.Listeners["s587"]
		l.XClient = config.XClient{TrustedPeers: []string{"127.0.0.0/8"}, Attributes: []string{"ADDR", "PORT"}}
		ic.Listeners["s587"] = l
	})

	c := dial(t, addrs["s587"])

	// Not offered before the required TLS.
	if r := c.ehlo(); strings.Contains(r, "XCLIENT") {
		t.Fatalf("EHLO before TLS: %q", r)
	}

	c.startTLS(ca, nil)

	if r := c.ehlo(); !strings.Contains(r, "XCLIENT ADDR PORT") {
		t.Fatalf("EHLO after TLS: %q", r)
	}

	expect(t, c.cmd("XCLIENT ADDR=198.51.100.7 PORT=40000"), "220 ")

	if r := c.ehlo(); !strings.Contains(r, "AUTH ") {
		t.Fatalf("EHLO after XCLIENT: %q", r)
	}

	expect(t, c.cmd("AUTH PLAIN "+plain("anna@example.test", marker)), "235 2.7.0")

	f.mu.Lock()
	facts := f.facts[len(f.facts)-1]
	f.mu.Unlock()

	if facts.ClientIP != "198.51.100.7" || facts.ClientPort != "40000" || facts.TLSProtocol != "TLSv1.3" {
		t.Fatalf("facts %+v", facts)
	}

	if r := c.ehlo(); strings.Contains(r, "XCLIENT") {
		t.Fatalf("XCLIENT offered after AUTH: %q", r)
	}

	expect(t, c.cmd("XCLIENT ADDR=203.0.113.9"), "550 5.7.0")
}

// TestXClientMilter: a Milter dialogue opened for the intermediary ends
// at XCLIENT; the next one connects with the reported client and name.
func TestXClientMilter(t *testing.T) {
	f := miltertest.Start(t, miltertest.Options{Answer: func(miltertest.Event) []miltertest.Packet { return []miltertest.Packet{miltertest.Continue} }})

	addrs, _ := pipelineWith(t, func(ic *config.Instance) {
		xclientListener("127.0.0.0/8")(ic)
		ic.MilterFilters = map[string]config.MilterFilter{"rspamd": milterConfig(f)}
		ic.RcptRules = []config.RcptRule{{ID: "filter", Mode: "enforce", MilterRef: "rspamd"}}
		ic.RcptDefault = "permit"
	}, nil)

	c := dial(t, addrs["mx"])
	c.ehlo()
	expect(t, c.cmd("MAIL FROM:<a@example.org>"), "250 ")
	expect(t, c.cmd("RCPT TO:<x@example.test>"), "250 ")
	expect(t, c.cmd("RSET"), "250 ")
	expect(t, c.cmd("XCLIENT ADDR=198.51.100.7 NAME=client.example.net"), "220 ")
	c.ehlo()
	expect(t, c.cmd("MAIL FROM:<a@example.org>"), "250 ")
	expect(t, c.cmd("RCPT TO:<x@example.test>"), "250 ")
	expect(t, c.cmd("QUIT"), "221")
	time.Sleep(100 * time.Millisecond)

	conns := f.Events()
	if len(conns) != 2 {
		t.Fatalf("%d Milter connections", len(conns))
	}

	if m := conns[0][0].Macros; m["{client_addr}"] != "127.0.0.1" || m["{client_name}"] != "unknown" {
		t.Fatalf("first connect: %v", m)
	}

	if m := conns[1][0].Macros; m["{client_addr}"] != "198.51.100.7" || m["{client_name}"] != "client.example.net" || m["_"] != "client.example.net [198.51.100.7]" {
		t.Fatalf("second connect: %v", m)
	}
}
