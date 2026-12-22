package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/croessner/switchpost/internal/ipc/queuewire"
)

// srsmailRoutes adds an srsmail route and a mailbox route for unmarked
// messages beside the fixture's relay route.
func srsmailRoutes(t *testing.T, provider string) string {
	t.Helper()

	return validWith(t, "  \"relay.example.test\":\n", "  forward:\n    routing.transport: srsmail\n    smtp.next_hop: \"unix:/run/srsmail/api.sock\"\n"+provider+
		"  direct:\n    routing.transport: smtp\n    smtp.next_hop: \"[2001:db8::26]:25\"\n  \"relay.example.test\":\n")
}

// TestSRSMailRouteValid: a complete forwarding.srsmail block compiles,
// with the marker field's default, and the token never renders.
func TestSRSMailRouteValid(t *testing.T) {
	token := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(token, []byte("synthetic\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	g, diags := compileString(srsmailRoutes(t, "    forwarding.srsmail:\n      forwarding.token: \"${file:"+token+"}\"\n      forwarding.instance: mx-1\n      forwarding.route: egress\n      forwarding.signing_domain: forward.example.test\n      forwarding.unmarked_route_ref: direct\n"))
	if g == nil {
		t.Fatalf("refused: %v", diags)
	}

	s := g.model.Routes["forward"].SRSMail
	if !s.Set() || s.MarkerField != "X-Sieve-Redirected-From" || s.UnmarkedRoute != "direct" || s.Token.FilePath() != token || s.Timeout.Std().Minutes() != 2 {
		t.Fatalf("%+v", s)
	}
}

// TestSRSMailRoleViews: receive and the queue compute the same egress
// identity of an srsmail route from their own views, since publication
// compares the provider receive validated with the queue's (M6.1); the
// token stays out of receive's view.
func TestSRSMailRoleViews(t *testing.T) {
	token := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(token, []byte("synthetic\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	g, diags := compileString(srsmailRoutes(t, "    forwarding.srsmail:\n      forwarding.token: \"${file:"+token+"}\"\n      forwarding.instance: mx-1\n      forwarding.route: egress\n      forwarding.signing_domain: forward.example.test\n      forwarding.unmarked_route_ref: direct\n"))
	if g == nil {
		t.Fatalf("refused: %v", diags)
	}

	recv, queue := g.View("receive"), g.View("queue")
	name := "mx.Kunde.example"

	ri, qi := recv.Instances[name], queue.Instances[name]
	if a, b := EgressIdentity("forward", recv.Routes["forward"], ri), EgressIdentity("forward", queue.Routes["forward"], qi); a != b || !strings.Contains(a, "instance=mx-1") {
		t.Fatalf("receive %q, queue %q", a, b)
	}

	if recv.Routes["forward"].SRSMail.Token.FilePath() != "" {
		t.Fatal("receive view holds the token")
	}
}

// TestSRSMailRouteRefused: an incomplete provider, a TCP next hop, a
// modified copy, an unmarked route through srsmail and a provider block
// on an SMTP route are load errors.
func TestSRSMailRouteRefused(t *testing.T) {
	token := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(token, []byte("synthetic\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	full := "    forwarding.srsmail:\n      forwarding.token: \"${file:" + token + "}\"\n      forwarding.instance: mx-1\n      forwarding.route: egress\n      forwarding.signing_domain: forward.example.test\n"

	cases := []struct {
		name, src string
		code      Code
		path      string
	}{
		{"no provider", srsmailRoutes(t, ""), CodeRequired, "forward/forwarding.srsmail/forwarding.token"},
		{"bad instance", srsmailRoutes(t, strings.Replace(full, "mx-1", "mx.1", 1)), CodeInvalidValue, "forward/forwarding.srsmail/forwarding.instance"},
		{"no route", srsmailRoutes(t, strings.Replace(full, "      forwarding.route: egress\n", "", 1)), CodeInvalidValue, "forward/forwarding.srsmail/forwarding.route"},
		{"no signing domain", srsmailRoutes(t, strings.Replace(full, "      forwarding.signing_domain: forward.example.test\n", "", 1)), CodeRequired, "forward/forwarding.srsmail/forwarding.signing_domain"},
		{"bad marker", srsmailRoutes(t, full+"      forwarding.marker_field: \"X-A:B\"\n"), CodeInvalidValue, "forward/forwarding.srsmail/forwarding.marker_field"},
		{"received marker", srsmailRoutes(t, full+"      forwarding.marker_field: received\n"), CodeInvalidValue, "forward/forwarding.srsmail/forwarding.marker_field"},
		{"bcc marker", srsmailRoutes(t, full+"      forwarding.marker_field: BCC\n"), CodeInvalidValue, "forward/forwarding.srsmail/forwarding.marker_field"},
		{"date marker", srsmailRoutes(t, full+"      forwarding.marker_field: date\n"), CodeInvalidValue, "forward/forwarding.srsmail/forwarding.marker_field"},
		{"message-id marker", srsmailRoutes(t, full+"      forwarding.marker_field: Message-ID\n"), CodeInvalidValue, "forward/forwarding.srsmail/forwarding.marker_field"},
		{"resent-bcc marker", srsmailRoutes(t, full+"      forwarding.marker_field: Resent-Bcc\n"), CodeInvalidValue, "forward/forwarding.srsmail/forwarding.marker_field"},
		{"long identity", strings.Replace(srsmailRoutes(t, full), "\"unix:/run/srsmail/api.sock\"", "\"unix:/run/"+strings.Repeat("s", 500)+"/api.sock\"", 1), CodeConflict, "forward/smtp.next_hop"},
		// A served domain is local: never on a redirect route, also not
		// with an unmarked route.
		{"served domain on redirect route", strings.Replace(srsmailRoutes(t, full), "        smtpd.route_ref: mailbox\n", "        smtpd.route_ref: forward\n", 1), CodeConflict, "smtpd.inbound_domains/0/smtpd.route_ref"},
		{"served domain with unmarked route", strings.Replace(srsmailRoutes(t, full+"      forwarding.unmarked_route_ref: direct\n"), "        smtpd.route_ref: mailbox\n", "        smtpd.route_ref: forward\n", 1), CodeConflict, "smtpd.inbound_domains/0/smtpd.route_ref"},
		{"second served domain on redirect route", strings.Replace(srsmailRoutes(t, full), "        smtpd.route_ref: \"relay.example.test\"\n", "        smtpd.route_ref: forward\n", 1), CodeConflict, "smtpd.inbound_domains/1/smtpd.route_ref"},
		{"non-ascii identity", strings.Replace(srsmailRoutes(t, full), "\"unix:/run/srsmail/api.sock\"", "\"unix:/run/máil/api.sock\"", 1), CodeConflict, "forward/smtp.next_hop"},
		{"tcp next hop", strings.Replace(srsmailRoutes(t, full), "\"unix:/run/srsmail/api.sock\"", "\"[2001:db8::27]:25\"", 1), CodeConflict, "forward/smtp.next_hop"},
		{"delivery header", srsmailRoutes(t, "    smtp.delivery_headers: {smtp.delivered_to: true}\n"+full), CodeConflict, "routing.routes/forward"},
		{"final delivery", srsmailRoutes(t, "    smtp.final_delivery: true\n"+full), CodeConflict, "forward/smtp.final_delivery"},
		{"unmarked through srsmail", srsmailRoutes(t, full+"      forwarding.unmarked_route_ref: forward\n"), CodeConflict, "forward/forwarding.srsmail/forwarding.unmarked_route_ref"},
		{"unmarked gains x-original-to", strings.Replace(srsmailRoutes(t, full+"      forwarding.unmarked_route_ref: direct\n"), "\"[2001:db8::26]:25\"\n", "\"[2001:db8::26]:25\"\n    smtp.delivery_headers: {smtp.x_original_to: true}\n", 1), CodeConflict, "forward/forwarding.srsmail/forwarding.unmarked_route_ref"},
		{"unmarked unknown", srsmailRoutes(t, full+"      forwarding.unmarked_route_ref: nowhere\n"), CodeUnknownReference, "forwarding.unmarked_route_ref"},
		{"partial block on smtp", validWith(t, "    smtp.next_hop: \"[2001:db8::25]:2525\"\n", "    smtp.next_hop: \"[2001:db8::25]:2525\"\n    forwarding.srsmail: {forwarding.require_tls: true}\n"), CodeConflict, "relay.example.test/forwarding.srsmail"},
		{"working set below a message", srsmailRoutes(t, full+"      forwarding.max_message_bytes: 268435456\n      forwarding.working_set_bytes: 1048576\n"), CodeConflict, "forward/forwarding.srsmail/forwarding.working_set_bytes"},
		// Seven times suffices a redirect; a return also holds an edited
		// copy.
		{"return working set", srsmailRoutes(t, full+"      forwarding.mode: return\n      forwarding.max_message_bytes: 1048576\n      forwarding.working_set_bytes: 7340032\n"), CodeConflict, "forward/forwarding.srsmail/forwarding.working_set_bytes"},
		{"automatic copy through srsmail", strings.Replace(srsmailRoutes(t, full), "    smtpd.inbound_domains:\n", "    bcc.rules:\n      - bcc.id: desk\n        bcc.source: always\n        bcc.target: \"desk@company.example\"\n        bcc.allowed_domains: [\"company.example\"]\n        bcc.route_ref: forward\n    smtpd.inbound_domains:\n", 1), CodeConflict, "bcc.rules/0/bcc.route_ref"},
		{"provider on smtp", validWith(t, "    smtp.next_hop: \"[2001:db8::25]:2525\"\n", "    smtp.next_hop: \"[2001:db8::25]:2525\"\n"+full), CodeConflict, "relay.example.test/forwarding.srsmail"},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			g, diags := compileString(c.src)
			if g != nil || !hasDiag(diags, c.code, c.path) {
				t.Fatalf("want %s at %s, got %v", c.code, c.path, diags)
			}
		})
	}
}

// TestSRSMailEgressIdentity: an srsmail route's identity names its
// provider socket and producer instance, so a recipient attempted with
// one provider never retries with another.
func TestSRSMailEgressIdentity(t *testing.T) {
	r := Route{Transport: "srsmail", NextHop: "unix:/run/srsmail/api.sock", SRSMail: SRSMailRoute{Instance: "mx-1", Mode: "redirect", MarkerField: "X-Sieve-Redirected-From"}}
	id := EgressIdentity("forward", r, Instance{})

	r2 := r
	r2.NextHop = "unix:/run/other/api.sock"

	r3 := r
	r3.SRSMail.Instance = "mx-2"

	// The mode and the marker field classify a queued message.
	r4 := r
	r4.SRSMail.MarkerField = "X-Other-Marker"

	r5 := r
	r5.SRSMail.Mode = "return"

	r6 := r
	r6.SRSMail.MarkerField = "x-sieve-redirected-from"

	if id == "" || id == EgressIdentity("forward", r2, Instance{}) || id == EgressIdentity("forward", r3, Instance{}) ||
		id == EgressIdentity("forward", r4, Instance{}) || id == EgressIdentity("forward", r5, Instance{}) || id != EgressIdentity("forward", r6, Instance{}) {
		t.Fatalf("identity %q", id)
	}

	if EgressIdentity("mbox", Route{Transport: "lmtp", NextHop: "unix:/run/lmtp.sock"}, Instance{}) != "" {
		t.Fatal("an LMTP socket got an identity")
	}
}

// srsmailConnection adds an srsmail lookup connection with conn's
// settings and a map of name on it to the fixture's first instance.
func srsmailConnection(t *testing.T, conn, name string) string {
	t.Helper()

	return validWith(t, "    core.hostname: \"mx.example.test\"\n", "    core.hostname: \"mx.example.test\"\n    lookup.connections:\n      srs:\n        lookup.type: srsmail\n"+conn+
		"    lookup.maps:\n      returns:\n        lookup.connection_ref: srs\n        lookup.name: "+name+"\n")
}

// TestSRSMailConnection: an srsmail lookup connection is a Unix socket
// with a token and serves only srs_return; a token belongs to it alone.
func TestSRSMailConnection(t *testing.T) {
	token := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(token, []byte("synthetic\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	sock := "        lookup.endpoint: \"unix:/run/srsmail/api.sock\"\n"
	tok := "        lookup.token: \"${file:" + token + "}\"\n"

	if g, diags := compileString(srsmailConnection(t, sock+tok, "srs_return")); g == nil {
		t.Fatalf("refused: %v", diags)
	}

	for _, c := range []struct {
		name, src string
		code      Code
		path      string
	}{
		{"no token", srsmailConnection(t, sock, "srs_return"), CodeConflict, "lookup.connections/srs/lookup.token"},
		{"tcp endpoint", srsmailConnection(t, "        lookup.endpoint: \"127.0.0.1:9000\"\n"+tok, "srs_return"), CodeInvalidValue, "lookup.connections/srs/lookup.endpoint"},
		{"unclean endpoint", srsmailConnection(t, "        lookup.endpoint: \"unix:/run/link/../srsmail/api.sock\"\n"+tok, "srs_return"), CodeInvalidValue, "lookup.connections/srs/lookup.endpoint"},
		{"private network", srsmailConnection(t, sock+tok+"        lookup.network: private\n", "srs_return"), CodeConflict, "lookup.connections/srs"},
		{"other map", srsmailConnection(t, sock+tok, "transport"), CodeConflict, "lookup.maps/returns/lookup.name"},
		{"token on socketmap", strings.Replace(srsmailConnection(t, sock+tok, "srs_return"), "lookup.type: srsmail", "lookup.type: socketmap", 1), CodeConflict, "lookup.connections/srs/lookup.token"},
		{"list member", strings.Replace(srsmailConnection(t, sock+tok, "srs_return"), "lookup.name: srs_return\n", "lookup.name: srs_return\n      both: {lookup.type: list, lookup.maps_ref: [returns]}\n", 1), CodeConflict, "lookup.maps/both/lookup.maps_ref/0"},
		{"token on grpc", strings.Replace(srsmailConnection(t, "        lookup.endpoint: \"directory.example.test:8443\"\n"+tok, "srs_return"), "lookup.type: srsmail", "lookup.type: grpc", 1), CodeConflict, "lookup.connections/srs/lookup.token"},
	} {
		t.Run(c.name, func(t *testing.T) {
			g, diags := compileString(c.src)
			if g != nil || !hasDiag(diags, c.code, c.path) {
				t.Fatalf("want %s at %s, got %v", c.code, c.path, diags)
			}
		})
	}
}

// TestSRSMailReturnRoute: a return route needs srsmail's routes and
// takes no setting of the redirect mode; the classic local route and
// its domains come together; neither is allowed on a redirect route.
func TestSRSMailReturnRoute(t *testing.T) {
	token := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(token, []byte("synthetic\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	base := "    forwarding.srsmail:\n      forwarding.mode: return\n      forwarding.token: \"${file:" + token + "}\"\n      forwarding.instance: mx-1\n      forwarding.route: return\n"
	classic := "      forwarding.classic_local_route: return-classic-local\n      forwarding.local_domains: [\"example.test\"]\n"

	g, diags := compileString(srsmailRoutes(t, base+classic))
	if g == nil {
		t.Fatalf("refused: %v", diags)
	}

	if s := g.model.Routes["forward"].SRSMail; s.Mode != "return" || s.ClassicLocalRoute != "return-classic-local" || len(s.LocalDomains) != 1 {
		t.Fatalf("%+v", s)
	}

	redirect := "    forwarding.srsmail:\n      forwarding.token: \"${file:" + token + "}\"\n      forwarding.instance: mx-1\n      forwarding.route: egress\n      forwarding.signing_domain: forward.example.test\n"

	for _, c := range []struct {
		name, src string
		code      Code
		path      string
	}{
		{"signing domain", srsmailRoutes(t, base+"      forwarding.signing_domain: forward.example.test\n"), CodeConflict, "forward/forwarding.srsmail"},
		{"unmarked route", srsmailRoutes(t, base+"      forwarding.unmarked_route_ref: direct\n"), CodeConflict, "forward/forwarding.srsmail"},
		{"classic without domains", srsmailRoutes(t, base+"      forwarding.classic_local_route: return-classic-local\n"), CodeRequired, "forward/forwarding.srsmail/forwarding.local_domains"},
		{"domains without classic", srsmailRoutes(t, base+"      forwarding.local_domains: [\"example.test\"]\n"), CodeRequired, "forward/forwarding.srsmail/forwarding.classic_local_route"},
		{"bad classic", srsmailRoutes(t, base+"      forwarding.classic_local_route: \"a.b\"\n      forwarding.local_domains: [\"example.test\"]\n"), CodeInvalidValue, "forward/forwarding.srsmail/forwarding.classic_local_route"},
		{"classic on redirect", srsmailRoutes(t, redirect+classic), CodeConflict, "forward/forwarding.srsmail/forwarding.classic_local_route"},
		{"no route", srsmailRoutes(t, strings.Replace(base, "      forwarding.route: return\n", "", 1)), CodeInvalidValue, "forward/forwarding.srsmail/forwarding.route"},
		{"too many srsmail routes", srsmailRoutes(t, base+manySRSRoutes(t, token)), CodeConflict, "routing.routes"},
		{"return route as relay host", strings.Replace(srsmailRoutes(t, base), "core.instances:\n", "routing.defaults:\n  routing.relayhost_ref: forward\ncore.instances:\n", 1), CodeConflict, "routing.defaults/routing.relayhost_ref"},
	} {
		t.Run(c.name, func(t *testing.T) {
			g, diags := compileString(c.src)
			if g != nil || !hasDiag(diags, c.code, c.path) {
				t.Fatalf("want %s at %s, got %v", c.code, c.path, diags)
			}
		})
	}
}

// TestSRSMailReturnDomain: a served domain on a return route needs
// srsmail's return validation as its recipients map, and a domain
// validated that way needs a return route.
func TestSRSMailReturnDomain(t *testing.T) {
	token := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(token, []byte("synthetic\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	src := srsmailRoutes(t, "    forwarding.srsmail:\n      forwarding.mode: return\n      forwarding.token: \"${file:"+token+"}\"\n      forwarding.instance: mx-1\n      forwarding.route: return\n")
	conn := "    core.hostname: \"mx.example.test\"\n    lookup.connections:\n      srs:\n        lookup.type: srsmail\n        lookup.endpoint: \"unix:/run/srsmail/api.sock\"\n        lookup.token: \"${file:" + token + "}\"\n" +
		"    lookup.maps:\n      returns:\n        lookup.connection_ref: srs\n        lookup.name: srs_return\n"
	domains := "    smtpd.inbound_domains:\n"

	with := func(domain string) string {
		s := strings.Replace(src, "    core.hostname: \"mx.example.test\"\n", conn, 1)

		return strings.Replace(s, domains, domains+domain, 1)
	}

	// A redirect route is no return route.
	redirect := strings.Replace(with("      - smtpd.domain: \"srs.example.test\"\n        smtpd.route_ref: forward\n        smtpd.recipients_map_ref: returns\n"),
		"      forwarding.mode: return\n", "      forwarding.signing_domain: forward.example.test\n", 1)
	if g, diags := compileString(redirect); g != nil || !hasDiag(diags, CodeConflict, "smtpd.inbound_domains/0/smtpd.route_ref") {
		t.Errorf("redirect route: %v", diags)
	}

	if g, diags := compileString(with("      - smtpd.domain: \"srs.example.test\"\n        smtpd.route_ref: forward\n        smtpd.recipients_map_ref: returns\n")); g == nil {
		t.Fatalf("refused: %v", diags)
	}

	// Validation and delivery reach the same srsmail.
	other := strings.Replace(with("      - smtpd.domain: \"srs.example.test\"\n        smtpd.route_ref: forward\n        smtpd.recipients_map_ref: returns\n"),
		`lookup.endpoint: "unix:/run/srsmail/api.sock"`, `lookup.endpoint: "unix:/run/srsmail-b/api.sock"`, 1)
	if g, diags := compileString(other); g != nil || !hasDiag(diags, CodeConflict, "smtpd.inbound_domains/0/smtpd.route_ref") {
		t.Errorf("another provider: %v", diags)
	}

	// Postmaster never lives at the return domain.
	pm := strings.Replace(with("      - smtpd.domain: \"srs.example.test\"\n        smtpd.route_ref: forward\n        smtpd.recipients_map_ref: returns\n"),
		`core.postmaster: "postmaster@example.test"`, `core.postmaster: "postmaster@srs.example.test"`, 1)
	if g, diags := compileString(pm); g != nil || !hasDiag(diags, CodeConflict, "core.postmaster") {
		t.Errorf("postmaster at the return domain: %v", diags)
	}

	for name, c := range map[string]struct{ domain, path string }{
		"route without validation": {"      - smtpd.domain: \"srs.example.test\"\n        smtpd.route_ref: forward\n", "smtpd.inbound_domains/0/smtpd.recipients_map_ref"},
		"validation without route": {"      - smtpd.domain: \"srs.example.test\"\n        smtpd.route_ref: mailbox\n        smtpd.recipients_map_ref: returns\n", "smtpd.inbound_domains/0/smtpd.route_ref"},
	} {
		if g, diags := compileString(with(c.domain)); g != nil || !hasDiag(diags, CodeConflict, c.path) {
			t.Errorf("%s: want conflict at %s, got %v", name, c.path, diags)
		}
	}
}

// TestSRSMailRedirectAccounts: redirect accounts log in on a submission
// listener, and their instance relays through an srsmail redirect route.
func TestSRSMailRedirectAccounts(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "token"), []byte("synthetic\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	route := "  forward:\n    routing.transport: srsmail\n    smtp.next_hop: \"unix:/run/srsmail/api.sock\"\n    forwarding.srsmail:\n" +
		"      forwarding.token: \"${file:" + dir + "/token}\"\n      forwarding.instance: mx-1\n      forwarding.route: egress\n      forwarding.signing_domain: forward.example.test\n"
	src := strings.Replace(submissionConfig(t, dir), "routing.routes:\n", "routing.routes:\n"+route, 1)
	src = strings.Replace(src, `        smtpd.auth_mechanisms: ["OAUTHBEARER", "XOAUTH2", "PLAIN", "LOGIN"]`+"\n",
		`        smtpd.auth_mechanisms: ["OAUTHBEARER", "XOAUTH2", "PLAIN", "LOGIN"]`+"\n        smtpd.redirect_accounts: [svc-shardpost]\n", 1)
	relayed := strings.Replace(src, "core.instances:\n", "routing.defaults:\n  routing.relayhost_ref: forward\ncore.instances:\n", 1)

	g, diags := compileString(relayed)
	if g == nil {
		t.Fatalf("refused: %v", diags)
	}

	// Receive records the marker with a redirect input's message; the
	// token stays out of its view.
	if r := g.View("receive").Routes["forward"]; r.SRSMail.MarkerField != "X-Sieve-Redirected-From" || r.SRSMail.Token.IsSet() {
		t.Fatalf("receive view %+v", r.SRSMail)
	}

	in := "core.instances/mx.Kunde.example/"
	for name, c := range map[string]struct{ src, path string }{
		"no provider":         {src, "routing.defaults/routing.relayhost_ref"},
		"ordinary relay host": {strings.Replace(relayed, "routing.relayhost_ref: forward", "routing.relayhost_ref: mailbox", 1), "routing.defaults/routing.relayhost_ref"},
		"smtp listener":       {strings.Replace(relayed, "        smtpd.tls_mode: starttls\n", "        smtpd.tls_mode: starttls\n        smtpd.redirect_accounts: [svc-shardpost]\n", 1), in + "smtpd.listeners/starttls/smtpd.protocol"},
		// Nothing that can change the marker reaches the redirect input.
		"milter":      {strings.Replace(relayed, "        smtpd.redirect_accounts: [svc-shardpost]\n", "        smtpd.redirect_accounts: [svc-shardpost]\n        smtpd.milter_service: rspamd\n", 1), in + "smtpd.listeners/submission/smtpd.milter_service"},
		"rcpt policy": {strings.Replace(relayed, "    smtpd.authentication:\n", "    smtpd.rcpt_rules:\n      - smtpd.policy_service_ref: policy\n    smtpd.authentication:\n", 1), in + "smtpd.rcpt_rules/0"},
		// Vacation replies take the unmarked route: it may not loop back.
		"unmarked loop": {strings.Replace(strings.Replace(relayed, "      forwarding.signing_domain: forward.example.test\n", "      forwarding.signing_domain: forward.example.test\n      forwarding.unmarked_route_ref: back\n", 1), "routing.routes:\n", "routing.routes:\n  back:\n    routing.transport: smtp\n    smtp.next_hop: \"127.0.0.1:2526\"\n", 1), "routing.defaults/routing.relayhost_ref"},
		"cleanup edit":  {strings.Replace(relayed, "    smtpd.authentication:\n", "    lookup.maps:\n      hdr:\n        lookup.type: regexp\n        lookup.entries:\n          \"/^X-A:/\": [\"IGNORE\"]\n    cleanup.before_queue_rules:\n      - cleanup.header_map_ref: hdr\n    smtpd.authentication:\n", 1), in + "cleanup.before_queue_rules/0"},
	} {
		if g, diags := compileString(c.src); g != nil || !hasDiag(diags, CodeConflict, c.path) {
			t.Errorf("%s: want conflict at %s, got %v", name, c.path, diags)
		}
	}
}

// manySRSRoutes appends more srsmail routes than a message may carry.
func manySRSRoutes(t *testing.T, token string) string {
	t.Helper()

	var b strings.Builder
	for i := range queuewire.MaxSRSRoutes {
		fmt.Fprintf(&b, "  extra-%d:\n    routing.transport: srsmail\n    smtp.next_hop: \"unix:/run/srsmail/api.sock\"\n    forwarding.srsmail:\n      forwarding.token: \"${file:%s}\"\n      forwarding.instance: mx-1\n      forwarding.route: return\n      forwarding.mode: return\n", i, token)
	}

	return b.String()
}
