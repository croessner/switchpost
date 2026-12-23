//go:build e2e && unix && dkim2qual

// M4.3 WP-3: a DKIM2 chain through two SwitchPost forwarders at role
// level. Each forwarder runs the four role programs with its own pinned
// dkim2d; the originator and the final receiver are dkim2d clients only.
// contrib/dkim2-qual/run.sh runs this file in a container without
// network, with a DNS authority on 127.0.0.1:53 for every synthetic key.
// Every message, key and address is synthetic.
package e2e

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/idna"

	"github.com/croessner/switchpost/internal/dkim2"
	"github.com/croessner/switchpost/internal/dkim2/dkim2qual"
)

// chainHost is one SwitchPost forwarder: its daemon and its roles.
type chainHost struct {
	d *dkim2qual.Host
	e *env
}

// forwarderConfig turns the e2e configuration into a forwarder for h:
// its own domain with aliases, a recipients map that confirms only the
// listed mailboxes, DKIM2 verification, signing, revision and signed
// reports through h's daemon, and the next hop as relay host.
func forwarderConfig(h *dkim2qual.Host, aliases map[string][]string, relay string, extra string) func(cfg, dir string) string {
	return func(cfg, _ string) string {
		var entries strings.Builder

		domains := map[string]bool{}

		for k, v := range aliases {
			fmt.Fprintf(&entries, "          %q: [%s]\n", k, quoteAll(v))

			for _, a := range v {
				if d := a[strings.LastIndexByte(a, '@')+1:]; d != h.Domain {
					domains[d] = true
				}
			}
		}

		forward := make([]string, 0, len(domains))
		for d := range domains {
			forward = append(forward, d)
		}

		cfg = mustReplace(cfg, `core.hostname: "mx.example.test"`, fmt.Sprintf("core.hostname: %q", "mx."+h.Domain))
		cfg = mustReplace(cfg, `smtp.ehlo_name: "mx.example.test"`, fmt.Sprintf("smtp.ehlo_name: %q", "mx."+h.Domain))
		cfg = mustReplace(cfg, "    smtpd.inbound_domains:\n", fmt.Sprintf(`    smtpd.inbound_domains:
      - smtpd.domain: %q
        smtpd.route_ref: mailbox
        smtpd.recipients_map_ref: users
`, h.Domain))
		cfg = mustReplace(cfg, "    smtp.max_parallel: 4\n", fmt.Sprintf(`    smtp.max_parallel: 4
    routing.defaults:
      routing.relayhost_ref: %s
    lookup.maps:
      users:
        lookup.entries:
          "forward-bounces@%[2]s": ["ok"]
          "box@%[2]s": ["ok"]
      aliases:
        lookup.entries:
%[3]s    lookup.alias_map_ref: aliases
    lookup.alias_forward_domains: [%[4]s]
    dkim2.daemon:
      dkim2.enabled: true
      dkim2.endpoint: %[5]q
      dkim2.tenant: %[6]q
      dkim2.timeout: "20s"
      dkim2.message_bytes: 1048576
      dkim2.sign: true
      dkim2.sign_capability: "${file:%[7]s}"
      dkim2.verify: true
      dkim2.process_capability: "${file:%[8]s}"
      dkim2.sign_reports: true
      dkim2.dsn_capability: "${file:%[9]s}"
      dkim2.forward: true
      dkim2.revise_capability: "${file:%[10]s}"
      dkim2.forward_return: forward-bounces
      dkim2.batch_revise_capability: "${file:%[11]s}"
%[12]s`, relay, h.Domain, entries.String(), quoteAll(forward), h.Endpoint(), h.Tenant,
			h.CapFile(dkim2.RouteSign), h.CapFile(dkim2.RouteProcess), h.CapFile(dkim2.RouteReport),
			h.CapFile(dkim2.RouteRevise), h.CapFile(dkim2.RouteBatch), extra))

		return cfg
	}
}

func quoteAll(v []string) string {
	q := make([]string, len(v))
	for i, s := range v {
		q[i] = fmt.Sprintf("%q", s)
	}

	return strings.Join(q, ", ")
}

// TestDKIM2RoleChain (M4.3 WP-3, owed by the M3.5 and M3.6 deviations):
//   - chain: a message the originator signed passes two SwitchPost
//     forwarders, each verifying and revising it, and verifies at the
//     final receiver with three signatures;
//   - fanout: an alias at the first forwarder expands to two forwards;
//     each copy is revised for one recipient at both forwarders and
//     verifies alone at the receiver, whose LIMITS RCPTMAX=1 is never
//     exceeded. A revised or signed copy always carries one recipient
//     (one recipient per revision lease), so a LIMITS split of a revised
//     copy cannot arise;
//   - report: a forward the second forwarder refuses makes the first
//     generate a failure report to a sender whose domain arrived as a
//     U-label; the report goes to the A-label, signed, and verifies at
//     the originator.
func TestDKIM2RoleChain(t *testing.T) {
	bin := os.Getenv("SWITCHPOST_DKIM2D")
	if bin == "" {
		t.Skip("set SWITCHPOST_DKIM2D to a dkim2d v0.5.0 binary")
	}

	root := os.Getenv("SWITCHPOST_DKIM2D_ROOT")
	if root == "" {
		t.Fatal("set SWITCHPOST_DKIM2D_ROOT to an owner-only directory")
	}

	uOrigin := "ursprung-\u00fc.test"

	aOrigin, err := idna.Lookup.ToASCII(uOrigin)
	if err != nil {
		t.Fatal(err)
	}

	origin := &dkim2qual.Host{Name: "origin", Domain: "origin.test", Tenant: "t-origin", Port: 8411}
	idn := &dkim2qual.Host{Name: "idn", Domain: aOrigin, Tenant: "t-idn", Port: 8412}
	f1 := &dkim2qual.Host{Name: "fwd1", Domain: "fwd1.test", Tenant: "t-fwd1", Port: 8413, Propagate: true}
	f2 := &dkim2qual.Host{Name: "fwd2", Domain: "fwd2.test", Tenant: "t-fwd2", Port: 8414}
	dest := &dkim2qual.Host{Name: "dest", Domain: "dest.test", Tenant: "t-dest", Port: 8415}
	daemons := []*dkim2qual.Host{origin, idn, f1, f2, dest}

	zone := &dkim2qual.Zone{}

	for _, h := range daemons {
		zone.Publish(h.Prepare(t, root))
	}

	defer dkim2qual.ServeDNS(t, zone)()

	for _, h := range daemons {
		h.Start(t, bin, root)
	}

	// fwd2 first: fwd1's relay host is fwd2's listener.
	fwd2 := &chainHost{d: f2, e: startConfig(t, "1m", forwarderConfig(f2, map[string][]string{
		"alias@fwd2.test": {"final@dest.test"},
		"one@fwd2.test":   {"x@dest.test"},
		"two@fwd2.test":   {"y@dest.test"},
		"lost@fwd2.test":  {"secret@dest.test"},
	}, "relay", ""))}
	fwd2.e.relay.mu.Lock()
	fwd2.e.relay.limits = "RCPTMAX=1"
	fwd2.e.relay.rcpt = func(addr string) string {
		if strings.HasPrefix(addr, "secret@") {
			return "550 5.1.1 no such user secret@dest.test"
		}

		return "250 2.1.5 ok"
	}
	fwd2.e.relay.mu.Unlock()

	// Reports to fwd1's return address go to the daemon project's adapter,
	// one per transaction; the rebuilt ones come back on a listener that
	// changes and verifies nothing.
	socket := filepath.Join(f1.Dir, "propagator.sock")
	next := "  next:\n    routing.transport: smtp\n    smtp.next_hop: \"" + fwd2.e.smtp + "\"\n" +
		"  propagate:\n    routing.transport: lmtp\n    smtp.next_hop: \"unix:" + socket + "\"\n    smtp.final_delivery: true\n    smtp.max_recipients: 1\n"
	// Reports to the IDN originator go to the mx peer.
	selection := fmt.Sprintf("    smtp.route_selection:\n      - smtp.use: transport_map\n        smtp.map_ref: transports\n        smtp.final_recipients: true\n    lookup.maps:\n      transports:\n        lookup.entries:\n          %q: [\"mx\"]\n          \"origin.test\": [\"mx\"]\n          \"forward-bounces@fwd1.test\": [\"propagate\"]\n", aOrigin)
	fwd1 := &chainHost{d: f1, e: startConfig(t, "1m", func(cfg, dir string) string {
		cfg = mustReplace(cfg, "routing.routes:\n", "routing.routes:\n"+next)
		cfg = mustReplace(cfg, "    smtpd.limits:\n", reinjection+"    smtpd.limits:\n")
		cfg = forwarderConfig(f1, map[string][]string{
			"alias@fwd1.test": {"alias@fwd2.test"},
			"pair@fwd1.test":  {"one@fwd2.test", "two@fwd2.test"},
			"gone@fwd1.test":  {"refused@fwd2.test"},
			"lost@fwd1.test":  {"lost@fwd2.test"},
		}, "next", "")(cfg, dir)

		// Two lookup.maps blocks would collide: merge the transport map
		// into the forwarder's.
		return mustReplace(cfg, "    lookup.maps:\n      users:\n", selection+"      users:\n")
	})}

	t.Run("chain", func(t *testing.T) { chainThrough(t, origin, fwd1, fwd2, dest) })
	t.Run("fanout", func(t *testing.T) { chainFanout(t, origin, fwd1, fwd2, dest) })
	t.Run("report", func(t *testing.T) { chainReport(t, idn, uOrigin, fwd1) })

	propagator := os.Getenv("SWITCHPOST_DKIM2_PROPAGATOR")
	if propagator == "" {
		t.Fatal("set SWITCHPOST_DKIM2_PROPAGATOR to the daemon project's dkim2-dsn-propagator")
	}

	f1.StartPropagator(t, propagator, socket, reinjectAddr)
	t.Run("propagation", func(t *testing.T) { chainPropagation(t, origin, fwd1, fwd2) })
}

const (
	reinjectAddr = "127.0.0.1:8425"
	reinjection  = `      reinject:
        smtpd.protocol: smtp
        smtpd.addresses: ["127.0.0.1"]
        smtpd.port: 8425
        smtpd.prepared: true
        smtpd.prepared_client_ip_in: ["127.0.0.1/32"]
    smtpd.relay_rules:
      - smtpd.when:
          smtpd.listener_in_ref: [reinject]
          smtpd.client_ip_in: ["127.0.0.1/32"]
        smtpd.action: permit
      - smtpd.when:
          smtpd.listener_in_ref: [test]
          smtpd.destination_in: [final, relay]
        smtpd.action: permit
`
)

// chainPropagation (M12.5): the last hop refuses a message two forwarders
// passed on. The second one's signed report goes to the first one's return
// address, whose adapter rebuilds it for the originator: signed by the first
// forwarder, about the address the originator wrote to, and without the
// addresses it was forwarded to.
func chainPropagation(t *testing.T, origin *dkim2qual.Host, fwd1, fwd2 *chainHost) {
	before, reports := fwd1.e.mx.count(), fwd2.e.relay.count()
	in := dkim2.Envelope{MailFrom: "a@origin.test", RcptTo: []string{"lost@fwd1.test"}}
	submitTo(t, fwd1, in.MailFrom, "", in.RcptTo, signAt(t, origin, chainMessage("a@origin.test", "lost@fwd1.test"), in))

	// The second forwarder's relay host stands for the network: it carries
	// the report to the first one as it is.
	sent := fwd2.e.relay.wait(t, reports+1)
	rep := sent[len(sent)-1]

	if rep.from != "" || len(rep.to) != 1 || rep.to[0] != "forward-bounces@fwd1.test" || !strings.Contains(rep.data, "lost@fwd2.test") {
		t.Fatalf("the report of the second forwarder: %q %q\n%s", rep.from, rep.to, rep.data)
	}

	submitTo(t, fwd1, "", "", rep.to, rep.data)

	got := fwd1.e.mx.wait(t, before+1)
	d := got[len(got)-1]

	if d.from != "" || len(d.to) != 1 || d.to[0] != "a@origin.test" {
		t.Fatalf("envelope: %q %q", d.from, d.to)
	}

	for _, want := range []string{"Final-Recipient: rfc822;lost@fwd1.test", "Action: failed"} {
		if !strings.Contains(strings.ReplaceAll(d.data, "rfc822; ", "rfc822;"), want) {
			t.Errorf("lacks %q in\n%s", want, d.data)
		}
	}

	for _, hidden := range []string{"secret", "dest.test", "lost@fwd2.test"} {
		if strings.Contains(d.data, hidden) {
			t.Errorf("shows %q", hidden)
		}
	}

	if v := verifyAt(t, origin, d); v.Disposition != "accept" {
		t.Errorf("verdict at the originator %+v", v)
	}
}

func chainMessage(from, to string) string {
	id := make([]byte, 8)
	_, _ = rand.Read(id)

	return "From: <" + from + ">\r\nTo: <" + to + ">\r\nSubject: chain\r\nDate: " + time.Now().UTC().Format(time.RFC1123Z) +
		"\r\nMessage-ID: <" + fmt.Sprintf("%x", id) + "@origin.test>\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=us-ascii\r\n\r\nSynthetic chain body.\r\n"
}

// signAt signs msg at the originator for out and returns the signed
// message.
func signAt(t *testing.T, h *dkim2qual.Host, msg string, out dkim2.Envelope) string {
	t.Helper()

	res, err := h.Client.Sign(context.Background(), []byte(msg), out, h.Tenant, h.Domain)
	if err != nil || !res.Signed {
		t.Fatalf("sign: %+v %v", res, err)
	}

	f, err := dkim2.Fields(res.Actions)
	if err != nil {
		t.Fatal(err)
	}

	return string(f) + msg
}

// submitTo sends a signed message to a forwarder's listener.
func submitTo(t *testing.T, h *chainHost, from, params string, rcpts []string, msg string) {
	t.Helper()

	c := h.e.dial()
	expect(t, c.cmd("MAIL FROM:<"+from+">"+params), "250 ")

	for _, r := range rcpts {
		expect(t, c.cmd("RCPT TO:<"+r+">"), "250 ")
	}

	expect(t, c.cmd("DATA"), "354")
	expect(t, c.cmd(msg+"."), "250 ")
}

// verifyAt has h's daemon verify a delivered message.
func verifyAt(t *testing.T, h *dkim2qual.Host, d delivery) dkim2.Verdict {
	t.Helper()

	v, err := h.Client.Process(context.Background(), []byte(d.data), dkim2.Envelope{MailFrom: d.from, RcptTo: d.to}, h.Tenant, "mx."+h.Domain)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}

	return v
}

// sigPath is the decoded rt= and mf= of one DKIM2-Signature.
type sigPath struct {
	rt []string
	mf string
}

// sigPaths decodes every DKIM2-Signature of a message, topmost first.
func sigPaths(t *testing.T, data string) []sigPath {
	t.Helper()

	head, _, _ := strings.Cut(data, "\r\n\r\n")

	dec := func(v string) string {
		b, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(v), ""))
		if err != nil {
			t.Fatalf("tag value %q: %v", v, err)
		}

		return strings.Trim(string(b), "<>")
	}

	var out []sigPath

	for f := range strings.SplitSeq(strings.ReplaceAll(head, "\r\n\t", " "), "\r\n") {
		sig, ok := strings.CutPrefix(f, "DKIM2-Signature:")
		if !ok {
			continue
		}

		var p sigPath

		for tag := range strings.SplitSeq(sig, ";") {
			name, v, _ := strings.Cut(tag, "=")
			switch strings.TrimSpace(name) {
			case "rt":
				for a := range strings.SplitSeq(v, ",") {
					p.rt = append(p.rt, dec(a))
				}
			case "mf":
				p.mf = dec(v)
			}
		}

		out = append(out, p)
	}

	return out
}

func chainThrough(t *testing.T, origin *dkim2qual.Host, fwd1, fwd2 *chainHost, dest *dkim2qual.Host) {
	in := dkim2.Envelope{MailFrom: "a@origin.test", RcptTo: []string{"alias@fwd1.test"}}
	submitTo(t, fwd1, in.MailFrom, "", in.RcptTo, signAt(t, origin, chainMessage("a@origin.test", "alias@fwd1.test"), in))

	got := fwd2.e.relay.wait(t, 1)
	d := got[0]

	if d.from != "forward-bounces@fwd2.test" || len(d.to) != 1 || d.to[0] != "final@dest.test" {
		t.Fatalf("envelope at the receiver: %q %q", d.from, d.to)
	}

	if v := verifyAt(t, dest, d); v.Disposition != "accept" {
		t.Fatalf("receiver verdict %+v", v)
	}

	// Each hop signs its own paths: fwd2 then fwd1 then the originator.
	want := []sigPath{
		{rt: []string{"final@dest.test"}, mf: "forward-bounces@fwd2.test"},
		{rt: []string{"alias@fwd2.test"}, mf: "forward-bounces@fwd1.test"},
		{rt: []string{"alias@fwd1.test"}, mf: "a@origin.test"},
	}

	if got := sigPaths(t, d.data); fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("signature paths %v, want %v", got, want)
	}
}

// fanoutPaths checks a fan-out copy's complete signature chain: each
// forwarder signed only the one recipient of this copy, so no signature
// names the sibling.
func fanoutPaths(t *testing.T, d delivery) {
	t.Helper()

	via := map[string]string{"x@dest.test": "one@fwd2.test", "y@dest.test": "two@fwd2.test"}
	want := []sigPath{
		{rt: []string{d.to[0]}, mf: "forward-bounces@fwd2.test"},
		{rt: []string{via[d.to[0]]}, mf: "forward-bounces@fwd1.test"},
		{rt: []string{"pair@fwd1.test"}, mf: "a@origin.test"},
	}

	if got := sigPaths(t, d.data); fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("copy for %s: signature paths %v, want %v", d.to[0], got, want)
	}
}

func chainFanout(t *testing.T, origin *dkim2qual.Host, fwd1, fwd2 *chainHost, dest *dkim2qual.Host) {
	before := fwd2.e.relay.count()
	in := dkim2.Envelope{MailFrom: "a@origin.test", RcptTo: []string{"pair@fwd1.test"}}
	submitTo(t, fwd1, in.MailFrom, "", in.RcptTo, signAt(t, origin, chainMessage("a@origin.test", "pair@fwd1.test"), in))

	got := fwd2.e.relay.wait(t, before+2)
	seen := map[string]bool{}

	for _, d := range got {
		if len(d.to) == 1 && d.to[0] != "x@dest.test" && d.to[0] != "y@dest.test" {
			continue
		}

		if len(d.to) != 1 {
			t.Fatalf("a transaction past RCPTMAX=1: %q", d.to)
		}

		seen[d.to[0]] = true

		fanoutPaths(t, d)

		if v := verifyAt(t, dest, d); v.Disposition != "accept" {
			t.Fatalf("copy for %s: %+v", d.to[0], v)
		}
	}

	if !seen["x@dest.test"] || !seen["y@dest.test"] || len(got)-before != 2 {
		t.Fatalf("recipients: %v", seen)
	}
}

func chainReport(t *testing.T, idn *dkim2qual.Host, uOrigin string, fwd1 *chainHost) {
	// Signed with the A-label paths, received under the U-label sender.
	aFrom := "a@" + idn.Domain
	signed := signAt(t, idn, chainMessage(aFrom, "gone@fwd1.test"), dkim2.Envelope{MailFrom: aFrom, RcptTo: []string{"gone@fwd1.test"}})
	submitTo(t, fwd1, "a@"+uOrigin, " SMTPUTF8", []string{"gone@fwd1.test"}, signed)

	got := fwd1.e.mx.wait(t, 1)
	d := got[0]

	if d.from != "" || len(d.to) != 1 || d.to[0] != aFrom {
		t.Fatalf("report envelope: %q %q", d.from, d.to)
	}

	if !strings.Contains(d.data, "DKIM2-Signature:") {
		t.Fatal("report unsigned")
	}

	// The report is about fwd2's RCPT refusal of the forward: the
	// received address as Final-Recipient and fwd2's reply, 550 5.0.0 in
	// the generic disclosure mode, as the remote diagnostic; the returned
	// header shows fwd1 verified the U-label transaction; the message is
	// ASCII (S4).
	for _, want := range []string{
		"Final-Recipient: rfc822; gone@fwd1.test", "Action: failed", "Status: 5.0.0",
		"Diagnostic-Code: smtp; 550 5.0.0", "the destination server refused the recipient",
		"Authentication-Results: mx.fwd1.test; dkim2=pass",
	} {
		if !strings.Contains(d.data, want) {
			t.Errorf("report lacks %q", want)
		}
	}

	for i := range len(d.data) {
		if d.data[i] >= 0x80 {
			t.Fatalf("report not ASCII at octet %d", i)
		}
	}

	if v := verifyAt(t, idn, d); v.Disposition != "accept" {
		t.Fatalf("report verdict at the originator %+v", v)
	}
}
