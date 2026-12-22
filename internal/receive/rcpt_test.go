package receive

import (
	"context"
	"log/slog"
	"maps"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/lookup/lookuptest"
	"github.com/croessner/switchpost/internal/lookup/lookupv1"
	"github.com/croessner/switchpost/internal/lookuphelper"
	"github.com/croessner/switchpost/smtp"
)

// recipientData is the directory and access data of the "two recipients"
// case, served by every source alike.
var (
	recipientDir    = map[string]string{"anna@example.test": "u-anna", "ben@example.test": "u-ben", "dora@example.test": "u-dora", "empty@example.test": "", "postmaster@example.test": "u-ops"}
	recipientAccess = map[string]string{
		"anna@example.test": "DUNNO", "ben@example.test": "REJECT spam trap", "other.example": "DEFER",
		"bad@example.test": "MAYBE", "ok@relay.example": "OK", "tls@relay.example": "REJECT_PLAINTEXT_SESSION",
		"quota@relay.example": "452 4.2.2 over quota", "gone@relay.example": "550 5.1.1 gone", "class@relay.example": "enforce_tls",
		"odd@relay.example": "45x later",
	}
)

// sources builds the directory map "dir" and the access map "acc" as
// static maps, over Socketmap and over gRPC.
func sources(t *testing.T) map[string]func(*config.Instance) {
	t.Helper()

	static := func(ic *config.Instance) {
		dir, acc := map[string][]string{}, map[string][]string{}

		for k, v := range recipientDir {
			if v != "" {
				dir[k] = []string{v}
			}
		}

		for k, v := range recipientAccess {
			acc[k] = []string{v}
		}

		ic.Maps = map[string]config.LookupMap{"dir": {Type: "static", Entries: dir}, "acc": {Type: "static", Entries: acc}}
	}

	replies := map[string]string{}
	for _, k := range []string{"carla@example.test", "example.test", "relay.example", "x@other.example", "who@relay.example"} {
		replies["recipients "+k], replies["access "+k] = netstring("NOTFOUND "), netstring("NOTFOUND ")
	}

	for k, v := range recipientDir {
		replies["recipients "+k] = netstring("OK " + v)
	}

	for k, v := range recipientAccess {
		replies["access "+k] = netstring("OK " + v)
	}

	for _, k := range []string{"dora@example.test", "Dora@example.test", "postmaster@example.test"} {
		replies["access "+k] = netstring("NOTFOUND ")
	}

	path := socketmapPeer(t, replies)
	socketmap := func(ic *config.Instance) {
		ic.Connections = map[string]config.LookupConnection{"maps": socketmapConn("unix:" + path)}
		ic.Maps = map[string]config.LookupMap{
			"dir": {Type: "static", ConnectionRef: "maps", Name: "recipients"},
			"acc": {Type: "static", ConnectionRef: "maps", Name: "access"},
		}
		ic.LookupParallel, ic.LookupWaiting, ic.LookupWait = 4, 4, config.Duration(1e8)
	}

	srv := lookuptest.Start(t, 1<<20)
	srv.Map = func(r *lookupv1.LookupRequest) (*lookupv1.LookupResponse, error) {
		if r.GetMapName() == "down" {
			return nil, lookuptest.Unavailable()
		}

		if v, ok := recipientDir[string(r.GetKey())]; ok {
			return &lookupv1.LookupResponse{Result: &lookupv1.LookupResponse_Value{Value: []byte(v)}}, nil
		}

		return &lookupv1.LookupResponse{Result: &lookupv1.LookupResponse_Miss{Miss: &lookupv1.Miss{}}}, nil
	}
	srv.Access = func(r *lookupv1.AccessRequest) (*lookupv1.AccessResponse, error) {
		actions := map[string]lookupv1.AccessAction{"DUNNO": lookupv1.AccessAction_DUNNO, "REJECT spam trap": lookupv1.AccessAction_REJECT,
			"DEFER": lookupv1.AccessAction_DEFER, "OK": lookupv1.AccessAction_PERMIT, "MAYBE": lookupv1.AccessAction_UNSPECIFIED}
		if v, ok := recipientAccess[string(r.GetKey())]; ok {
			return &lookupv1.AccessResponse{Result: &lookupv1.AccessResponse_Action{Action: actions[v]}}, nil
		}

		return &lookupv1.AccessResponse{Result: &lookupv1.AccessResponse_Miss{Miss: &lookupv1.Miss{}}}, nil
	}

	dir := t.TempDir()
	chain, key := srv.Client.Write(t, dir)
	caFile := filepath.Join(dir, "ca.pem")

	if err := os.WriteFile(caFile, srv.CA.PEM, 0o600); err != nil {
		t.Fatal(err)
	}

	grpc := func(ic *config.Instance) {
		ic.Connections = map[string]config.LookupConnection{"dir": {
			Type: "grpc", Endpoint: srv.Addr, MaxQueryBytes: 10000, MaxReplyBytes: 10000,
			ConnectTimeout: config.Duration(1e9), LookupTimeout: config.Duration(2e9),
			MTLS: config.LookupMTLS{ServerName: "127.0.0.1", CAFile: caFile, Chain: config.SecretFile(chain), PrivateKey: config.SecretFile(key)},
		}}
		ic.Maps = map[string]config.LookupMap{
			"dir": {Type: "static", ConnectionRef: "dir", Name: "recipients", Service: "map"},
			"acc": {Type: "static", ConnectionRef: "dir", Name: "access", Service: "access"},
		}
		ic.LookupParallel, ic.LookupWaiting, ic.LookupWait = 4, 4, config.Duration(1e8)
	}

	// The own lookup program (M4.4 WP-1) serves the same data over
	// Socketmap (ARCHITECTURE "Required Docker tests for both Socketmap
	// servers"; its database side runs in make pgtest).
	hpath := helperPeer(t, map[string]lookuphelper.Provider{"recipients": helperData(recipientDir), "access": helperData(recipientAccess)})
	helper := func(ic *config.Instance) {
		ic.Connections = map[string]config.LookupConnection{"maps": socketmapConn("unix:" + hpath)}
		ic.Maps = map[string]config.LookupMap{
			"dir": {Type: "static", ConnectionRef: "maps", Name: "recipients"},
			"acc": {Type: "static", ConnectionRef: "maps", Name: "access"},
		}
		ic.LookupParallel, ic.LookupWaiting, ic.LookupWait = 4, 4, config.Duration(1e8)
	}

	// The same data as anchored patterns of regexp maps (M5).
	patterns := func(ic *config.Instance) {
		var dir, acc []config.MapPattern

		for _, k := range slices.Sorted(maps.Keys(recipientDir)) {
			if v := recipientDir[k]; v != "" {
				dir = append(dir, config.MapPattern{Expr: "^" + regexp.QuoteMeta(k) + "$", Values: []string{v}})
			}
		}

		for _, k := range slices.Sorted(maps.Keys(recipientAccess)) {
			acc = append(acc, config.MapPattern{Expr: "^" + regexp.QuoteMeta(k) + "$", Values: []string{recipientAccess[k]}})
		}

		ic.Maps = map[string]config.LookupMap{"dir": {Type: "regexp", Patterns: dir}, "acc": {Type: "regexp", Patterns: acc}}
	}

	return map[string]func(*config.Instance){"static": static, "socketmap": socketmap, "grpc": grpc, "helper": helper, "regexp": patterns}
}

// TestRecipientChain runs the "two recipients" case and the access map
// cases against static, Socketmap and gRPC sources: the same data gives
// the same replies (ARCHITECTURE "Regular RCPT rule chain").
func TestRecipientChain(t *testing.T) {
	for name, src := range sources(t) {
		r, logs := testRules(t, func(ic *config.Instance) {
			src(ic)
			ic.InboundDomains = []config.InboundDomain{{Domain: "Example.test", Route: "mailbox", RecipientsMap: "dir"}}
			ic.RcptDefault = "permit"
			ic.RestrictionClasses = map[string]string{"enforce_tls": "REJECT_PLAINTEXT_SESSION"}
			ic.RcptRules = []config.RcptRule{
				{ID: "access", Mode: "enforce", Use: "access_map", MapRef: "acc"},
				{ID: "after-dunno", Mode: "enforce", When: config.RcptCondition{RecipientDomains: []string{"example.test"}}, Action: "permit"},
				{ID: "rest", Mode: "enforce", Action: "reject"},
			}
		})

		mx := sessionFacts{listener: "mx", ingress: "smtp", client: netip.MustParseAddr("198.51.100.1")}
		auth := sessionFacts{listener: "s587", ingress: "submission", account: "u-anna", client: netip.MustParseAddr("198.51.100.1")}
		authTLS := auth
		authTLS.encrypted = true

		for _, tc := range []struct {
			f     sessionFacts
			rcpt  string
			final bool
			want  string
		}{
			{mx, "anna@example.test", true, ""},           // directory hit, DUNNO, next rule permits
			{mx, "ben@example.test", true, "550 5.7.1"},   // directory hit, access REJECT
			{mx, "carla@example.test", true, "550 5.1.1"}, // directory miss: no rule runs
			{mx, "Dora@Example.TEST", true, ""},
			{mx, "dora@example.test", true, ""},                // directory keys fold case
			{mx, "postmaster@example.test", true, ""},          // RFC 5321 §4.5.1
			{auth, "x@other.example", false, "450 4.7.1"},      // address miss, domain DEFER
			{auth, "ok@relay.example", false, ""},              // access OK
			{auth, "who@relay.example", false, "550 5.7.1"},    // complete miss: next rules, rest rejects
			{auth, "tls@relay.example", false, "450 4.7.1"},    // REJECT_PLAINTEXT_SESSION without TLS defers
			{authTLS, "tls@relay.example", false, "550 5.7.1"}, // with TLS it continues to the next rules
			{auth, "quota@relay.example", false, "450 4.7.1"},  // a Postfix 4NN code defers
			{auth, "gone@relay.example", false, "550 5.7.1"},   // a 5NN code rejects, with SwitchPost's own text
			{auth, "class@relay.example", false, "450 4.7.1"},  // a restriction class acts as its action
			{authTLS, "class@relay.example", false, "550 5.7.1"},
			{auth, "odd@relay.example", false, "451 4.3.0"}, // not a reply code: a contract error
		} {
			if name == "grpc" && slices.Contains([]string{"tls", "quota", "gone", "class", "odd"}, strings.Split(tc.rcpt, "@")[0]) {
				continue // AccessService has only its own actions
			}

			got := recipientReply(r, tc.f, tc.rcpt, tc.final)
			if g := got; g != tc.want {
				t.Errorf("%s: %s: %q, want %q", name, tc.rcpt, g, tc.want)
			}
		}

		// An empty directory value and an invalid access value are contract
		// errors, not misses or permits.
		if name != "static" && name != "regexp" {
			if got := recipientReply(r, mx, "empty@example.test", true); got != "451 4.3.0" {
				t.Errorf("%s: empty value: %q", name, got)
			}
		}

		if got := recipientReply(r, mx, "bad@example.test", false); got != "451 4.3.0" {
			t.Errorf("%s: invalid access value: %q", name, got)
		}

		if strings.Contains(logs.String(), "spam trap") || strings.Contains(logs.String(), "anna@") {
			t.Errorf("%s: key or value in the log:\n%s", name, logs)
		}
	}
}

// TestRecipientChainFailures: an unavailable directory or access map
// defers with rcpt.lookup_unavailable and never falls through; an
// observed rule logs and continues; smtpd.rcpt_default reject applies at
// the end of the list.
func TestRecipientChainFailures(t *testing.T) {
	path := socketmapPeer(t, map[string]string{"access anna@example.test": netstring("OK REJECT")})

	r, logs := testRules(t, func(ic *config.Instance) {
		ic.Connections = map[string]config.LookupConnection{"maps": socketmapConn("unix:" + path)}
		ic.Maps = map[string]config.LookupMap{
			"dir": {Type: "static", ConnectionRef: "maps", Name: "gone"},
			"acc": {Type: "static", ConnectionRef: "maps", Name: "access"},
		}
		ic.LookupParallel, ic.LookupWaiting, ic.LookupWait = 4, 4, config.Duration(1e8)
		ic.InboundDomains = []config.InboundDomain{{Domain: "example.test", Route: "mailbox", RecipientsMap: "dir"}}
		ic.RcptDefault = "reject"
		ic.RcptRules = []config.RcptRule{
			{ID: "watch", Mode: "observe", Use: "access_map", MapRef: "acc"},
			{ID: "lan", Mode: "enforce", When: config.RcptCondition{ClientIPs: []string{"192.0.2.0/24"}}, Action: "permit"},
		}
	})

	mx := sessionFacts{listener: "mx", ingress: "smtp", client: netip.MustParseAddr("192.0.2.9")}

	if got := recipientReply(r, mx, "anna@example.test", true); got != "451 4.3.0" {
		t.Fatalf("directory outage: %q", got)
	}

	// Not final: no directory; the observed REJECT logs and continues.
	if got := recipientReply(r, mx, "anna@example.test", false); got != "" {
		t.Fatalf("observed reject: %q", got)
	}

	if !strings.Contains(logs.String(), "rule=watch") || !strings.Contains(logs.String(), "intended=reject") {
		t.Fatalf("observation not logged:\n%s", logs)
	}

	other := sessionFacts{listener: "mx", ingress: "smtp", client: netip.MustParseAddr("198.51.100.1")}
	if got := recipientReply(r, other, "x@else.example", false); got != "550 5.7.1" {
		t.Fatalf("rcpt_default reject: %q", got)
	}
}

// TestMailAccessMap: an access map at MAIL FROM searches the sender,
// then its domain; the null sender has no key and continues; an error
// defers.
func TestMailAccessMap(t *testing.T) {
	r, _ := testRules(t, func(ic *config.Instance) {
		ic.Maps["acc"] = config.LookupMap{Type: "static", Entries: map[string][]string{
			"Spam@Example.test": {"REJECT"}, "blocked.example": {"reject"}, "later.example": {"DEFER"}, "bad.example": {"NOPE"},
		}}
		ic.MailFromRules = []config.MailFromRule{{ID: "acc", Mode: "enforce", Use: "access_map", MapRef: "acc"}}
	})

	mx := sessionFacts{listener: "mx", ingress: "smtp"}

	for sender, want := range map[string]string{
		"Spam@example.TEST": "553 5.7.1", "spam@example.test": "", "x@Blocked.Example": "553 5.7.1",
		"x@later.example": "451 4.7.1", "x@bad.example": "451 4.7.1", "": "",
	} {
		if got := replyText(r.mail(context.Background(), mx, sender, nil)); got != want {
			t.Errorf("%q: %q, want %q", sender, got, want)
		}
	}
}

// replyText is the code and enhanced code of a reply, empty for success.
func replyText(rp smtp.Reply) string {
	if rp.Code == 0 {
		return ""
	}

	return strconv.Itoa(rp.Code) + " " + rp.Enhanced.String()
}

// TestRecipientDirectorySession: over SMTP, an unknown mailbox is 550
// 5.0.0 (the generic disclosure default) for that recipient only, an access REJECT is 550 5.7.1, and the
// transaction carries on with the accepted recipient. VRFY stays 252
// without asking the directory.
func TestRecipientDirectorySession(t *testing.T) {
	addrs, _, _, _, _ := authPipelineStore(t, "none", func(ic *config.Instance) {
		ic.Maps = map[string]config.LookupMap{
			"dir": {Type: "static", Entries: map[string][]string{"anna@example.test": {"u-anna"}, "ben@example.test": {"u-ben"}, "postmaster@example.test": {"u-ops"}}},
			"acc": {Type: "static", Entries: map[string][]string{"ben@example.test": {"REJECT"}}},
		}
		ic.InboundDomains[0].RecipientsMap = "dir"
		ic.RcptRules = []config.RcptRule{{ID: "access", Mode: "enforce", Use: "access_map", MapRef: "acc"}}
	})

	c := dial(t, addrs["mx"])
	c.ehlo()
	expect(t, c.cmd("VRFY carla@example.test"), "252 ")
	expect(t, c.cmd("MAIL FROM:<sender@example.net>"), "250 ")
	expect(t, c.cmd("RCPT TO:<anna@example.test>"), "250 ")
	expect(t, c.cmd("RCPT TO:<carla@example.test>"), "550 5.0.0 Recipient unavailable")
	expect(t, c.cmd("RCPT TO:<ben@example.test>"), "550 5.7.1")
	expect(t, c.cmd("RCPT TO:<postmaster@example.test>"), "250 ")
	expect(t, c.cmd("RCPT TO:<anna@example.test>"), "250 ")
}

// recipientReply is the reply text of recipient with the instance
// postmaster ops@example.test.
func recipientReply(r *rules, f sessionFacts, rcpt string, final bool) string {
	_, rp := r.recipient(context.Background(), f, rcpt, final, "ops@example.test")

	return replyText(rp)
}

// TestPostmasterRecipient: postmaster at a served domain is looked up
// like any address; a miss goes to the instance's postmaster target, a
// directory failure defers, an explicit rule can refuse an abusive
// client, and smtpd.rcpt_default reject does not refuse it (ARCHITECTURE "Receiving mail for Postmaster").
func TestPostmasterRecipient(t *testing.T) {
	path := socketmapPeer(t, map[string]string{"recipients ops@example.test": netstring("OK u-ops"), "recipients postmaster@example.test": netstring("NOTFOUND ")})

	for _, tc := range []struct {
		name, mapName, target string
		client                string
		wantEff, want         string
	}{
		{"own mailbox", "static", "ops@example.test", "198.51.100.1", "PostMaster@example.test", ""},
		{"miss goes to the target", "recipients", "ops@example.test", "198.51.100.1", "ops@example.test", ""},
		{"target without mailbox", "recipients", "nobody@example.test", "198.51.100.1", "", "451 4.3.0"},
		{"directory down", "gone", "ops@example.test", "198.51.100.1", "", "451 4.3.0"},
		{"abusive client", "static", "ops@example.test", "192.0.2.9", "", "550 5.7.1"},
	} {
		r, _ := testRules(t, func(ic *config.Instance) {
			ic.Connections = map[string]config.LookupConnection{"maps": socketmapConn("unix:" + path)}
			ic.LookupParallel, ic.LookupWaiting, ic.LookupWait = 4, 4, config.Duration(1e8)
			ic.Maps = map[string]config.LookupMap{"dir": {Type: "static", Entries: map[string][]string{"postmaster@example.test": {"u-ops"}}}}

			if tc.mapName != "static" {
				ic.Maps["dir"] = config.LookupMap{Type: "static", ConnectionRef: "maps", Name: tc.mapName}
			}

			ic.InboundDomains = []config.InboundDomain{{Domain: "example.test", Route: "mailbox", RecipientsMap: "dir"}}
			ic.RcptDefault = "reject"
			ic.RcptRules = []config.RcptRule{{ID: "abuse", Mode: "enforce", When: config.RcptCondition{ClientIPs: []string{"192.0.2.0/24"}}, Action: "reject"}}
		})

		f := sessionFacts{listener: "mx", ingress: "smtp", client: netip.MustParseAddr(tc.client)}

		eff, rp := r.recipient(context.Background(), f, "PostMaster@example.test", true, tc.target)
		if replyText(rp) != tc.want || (tc.want == "" && eff != tc.wantEff) {
			t.Errorf("%s: %q %q, want %q %q", tc.name, eff, replyText(rp), tc.wantEff, tc.want)
		}
	}
}

// TestRuleOutcomes: an access-map permit at MAIL still runs an enforced
// sender_login behind it; an observed access rule logs intended=error
// for a lookup failure at RCPT.
func TestRuleOutcomes(t *testing.T) {
	r, _ := testRules(t, func(ic *config.Instance) {
		ic.Maps["acc"] = config.LookupMap{Type: "static", Entries: map[string][]string{"example.test": {"OK"}}}
		ic.MailFromRules = append([]config.MailFromRule{{ID: "acc", Mode: "enforce", Use: "access_map", MapRef: "acc"}}, ic.MailFromRules...)
	})

	sub := sessionFacts{listener: "s587", ingress: "submission", account: "u-ben"}
	if got := replyText(r.mail(context.Background(), sub, "anna@example.test", nil)); got != "553 5.7.1" {
		t.Fatalf("permit skipped sender_login: %q", got)
	}

	path := socketmapPeer(t, map[string]string{})

	r, logs := testRules(t, func(ic *config.Instance) {
		ic.Connections = map[string]config.LookupConnection{"maps": socketmapConn("unix:" + path)}
		ic.LookupParallel, ic.LookupWaiting, ic.LookupWait = 4, 4, config.Duration(1e8)
		ic.Maps = map[string]config.LookupMap{"acc": {Type: "static", ConnectionRef: "maps", Name: "access"}}
		ic.RcptRules = []config.RcptRule{{ID: "watch", Mode: "observe", Use: "access_map", MapRef: "acc"}}
	})

	if got := recipientReply(r, sessionFacts{listener: "mx", ingress: "smtp"}, "anna@example.test", false); got != "" {
		t.Fatalf("observed failure: %q", got)
	}

	if !strings.Contains(logs.String(), "intended=error") {
		t.Fatalf("observed failure not logged:\n%s", logs)
	}
}

// helperData answers a map from fixed data; "down" keys fail.
type helperData map[string]string

func (h helperData) Lookup(_ context.Context, key string) lookuphelper.Answer {
	if key == "down@example.test" {
		return lookuphelper.Answer{Outcome: lookuphelper.Temporary, Reason: "database unavailable"}
	}

	if v, ok := h[key]; ok {
		return lookuphelper.Answer{Outcome: lookuphelper.Found, Value: []byte(v)}
	}

	return lookuphelper.Answer{Outcome: lookuphelper.NotFound}
}

// helperPeer serves maps with the lookup helper's server on a socket.
func helperPeer(t *testing.T, maps map[string]lookuphelper.Provider) string {
	t.Helper()

	path := filepath.Join(shortDir(t), "maps.sock")

	l, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())

	t.Cleanup(func() { cancel(); _ = l.Close() })

	srv := &lookuphelper.Server{Maps: maps, Log: slog.New(slog.DiscardHandler), Limits: lookuphelper.Limits{
		MaxQuery: 1000, MaxReply: 1000, MaxDigits: 10, IdleTimeout: 10 * time.Second, MaxConnections: 16,
	}}

	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}

			go srv.Serve(ctx, c)
		}
	}()

	return path
}

// TestRecipientHelperOutage (M4.4 WP-1): a temporary failure of the
// lookup helper's directory map defers the recipient.
func TestRecipientHelperOutage(t *testing.T) {
	path := helperPeer(t, map[string]lookuphelper.Provider{"recipients": helperData(recipientDir)})

	r, _ := testRules(t, func(ic *config.Instance) {
		ic.Connections = map[string]config.LookupConnection{"maps": socketmapConn("unix:" + path)}
		ic.Maps = map[string]config.LookupMap{"dir": {Type: "static", ConnectionRef: "maps", Name: "recipients"}}
		ic.LookupParallel, ic.LookupWaiting, ic.LookupWait = 4, 4, config.Duration(1e8)
		ic.InboundDomains = []config.InboundDomain{{Domain: "example.test", Route: "mailbox", RecipientsMap: "dir"}}
		ic.RcptDefault = "permit"
	})

	mx := sessionFacts{listener: "mx", ingress: "smtp", client: netip.MustParseAddr("198.51.100.1")}

	for rcpt, want := range map[string]string{"anna@example.test": "", "down@example.test": "451 4.3.0", "nobody@example.test": "550 5.1.1"} {
		if got := recipientReply(r, mx, rcpt, true); got != want {
			t.Errorf("%s: %q, want %q", rcpt, got, want)
		}
	}
}
