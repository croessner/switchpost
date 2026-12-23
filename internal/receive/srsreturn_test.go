package receive

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/lookup"
)

// srsReturnPeer answers /v1/returns/validate: an address with "forged"
// in its local part is refused, one with "valid" issued, anything else
// finds the store down.
func srsReturnPeer(t *testing.T) string {
	t.Helper()

	sock := filepath.Join(shortDir(t), "srs.sock")

	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}

	srv := &http.Server{ReadHeaderTimeout: time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var in struct{ Recipient string }

		_ = json.NewDecoder(r.Body).Decode(&in)

		switch {
		case strings.Contains(in.Recipient, "MiXed"), strings.Contains(in.Recipient, "MIXED"):
			_ = json.NewEncoder(w).Encode(map[string]string{"recipient": "user@origin.test"})
		case strings.Contains(in.Recipient, "forged"), strings.Contains(in.Recipient, "mixed"):
			w.WriteHeader(http.StatusForbidden)
			_ = json.NewEncoder(w).Encode(map[string]string{"status": "error", "code": "invalid_srs_token"})
		case strings.HasPrefix(in.Recipient, "postmaster@"):
			w.WriteHeader(http.StatusForbidden)
			_ = json.NewEncoder(w).Encode(map[string]string{"status": "error", "code": "return_not_authorized"})
		case strings.Contains(in.Recipient, "valid"):
			_ = json.NewEncoder(w).Encode(map[string]string{"recipient": "user@origin.test"})
		default:
			w.WriteHeader(http.StatusServiceUnavailable)
			_ = json.NewEncoder(w).Encode(map[string]string{"status": "error", "code": "store_unavailable"})
		}
	})}

	go func() { _ = srv.Serve(l) }()

	t.Cleanup(func() { _ = srv.Close() })

	return sock
}

// TestSRSReturnRecipients (M6.1): the SRS domain's recipients map on an
// srsmail connection accepts an issued return address, rejects a forged
// one as unknown and defers when srsmail cannot answer.
func TestSRSReturnRecipients(t *testing.T) {
	token := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(token, []byte("synthetic\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	sock := srsReturnPeer(t)

	r, logs := testRules(t, func(ic *config.Instance) {
		ic.Connections = map[string]config.LookupConnection{"srs": {Type: "srsmail", Endpoint: "unix:" + sock, Token: config.SecretFile(token),
			MaxReplyBytes: 4096, LookupTimeout: config.Duration(2 * time.Second)}}
		ic.Maps["returns"] = config.LookupMap{ConnectionRef: "srs", Name: lookup.SRSReturnMap, Service: "map"}
		ic.InboundDomains = []config.InboundDomain{{Domain: "srs.example.test", RecipientsMap: "returns"}}
		ic.LookupParallel, ic.LookupWaiting, ic.LookupWait = 4, 4, config.Duration(1e8)
		ic.RecipientDelimiter = "+"
	})

	for rcpt, want := range map[string]int{
		"SRS0=valid=AA=origin.test=user@srs.example.test":  0,
		"SRS0=forged=AA=origin.test=user@srs.example.test": 550,
		"SRS0=down=AA=origin.test=user@srs.example.test":   451,
	} {
		rp, _ := r.directory(context.Background(), sessionFacts{}, rcpt)
		if rp.Code != want {
			t.Errorf("%s: %d, want %d", rcpt, rp.Code, want)
		}
	}

	// At RCPT only the null sender reaches a return address, and an
	// extension never falls back to an issued base address.
	valid := "SRS0=valid=AA=origin.test=user@srs.example.test"
	for _, c := range []struct {
		rcpt string
		null bool
		want int
	}{
		{valid, true, 0},
		{valid, false, 550},
		{"SRS0=valid=AA=origin.test=user+x@srs.example.test", true, 0},
		{"SRS0=valid=AA=origin.test=user+forged@srs.example.test", true, 550},
		// The token keeps its case; only the domain folds.
		{"SRS0=MiXed=AA=origin.test=user@SRS.example.test", true, 0},
		// Postmaster stays reachable from any sender.
		{"postmaster@srs.example.test", false, 0},
	} {
		if _, rp := r.recipient(context.Background(), sessionFacts{nullSender: c.null}, c.rcpt, true, "admin@example.test"); rp.Code != c.want {
			t.Errorf("%s null=%v: %d, want %d", c.rcpt, c.null, rp.Code, c.want)
		}
	}

	if strings.Contains(logs.String(), "origin.test") {
		t.Fatalf("log shows an address: %s", logs)
	}
}

// TestSRSReturnMappedPostmaster: a postmaster address mapped to an
// issued return address is no postmaster any more: it needs the null
// sender like every return address.
func TestSRSReturnMappedPostmaster(t *testing.T) {
	token := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(token, []byte("synthetic\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	sock := srsReturnPeer(t)

	r, _ := testRules(t, func(ic *config.Instance) {
		ic.Connections = map[string]config.LookupConnection{"srs": {Type: "srsmail", Endpoint: "unix:" + sock, Token: config.SecretFile(token),
			MaxReplyBytes: 4096, LookupTimeout: config.Duration(2 * time.Second)}}
		ic.Maps["returns"] = config.LookupMap{ConnectionRef: "srs", Name: lookup.SRSReturnMap, Service: "map"}
		ic.InboundDomains = []config.InboundDomain{{Domain: "srs.example.test", Route: "returns", RecipientsMap: "returns"}, {Domain: "example.test", Route: "mailbox"}}
		ic.LookupParallel, ic.LookupWaiting, ic.LookupWait = 4, 4, config.Duration(1e8)
	})
	domains := map[string]string{"srs.example.test": "returns", "example.test": "mailbox"}
	target := "SRS0=valid=AA=origin.test=user@srs.example.test"

	// Canonical mapped the received postmaster to the return address.
	for null, want := range map[bool]int{false: 550, true: 0} {
		if _, _, rp := r.recipientLeaves(context.Background(), sessionFacts{nullSender: null}, "postmaster@example.test", target, true, "admin@example.test", domains); rp.Code != want {
			t.Errorf("null=%v: %d, want %d", null, rp.Code, want)
		}
	}
}

// TestSRSReturnAddedAndLeaves: an envelope change that adds a return
// address, and an alias leaf at the return domain, need the null
// sender too.
func TestSRSReturnAddedAndLeaves(t *testing.T) {
	token := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(token, []byte("synthetic\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	sock := srsReturnPeer(t)

	r, logs := testRules(t, func(ic *config.Instance) {
		ic.Connections = map[string]config.LookupConnection{"srs": {Type: "srsmail", Endpoint: "unix:" + sock, Token: config.SecretFile(token),
			MaxReplyBytes: 4096, LookupTimeout: config.Duration(2 * time.Second)}}
		ic.Maps["returns"] = config.LookupMap{ConnectionRef: "srs", Name: lookup.SRSReturnMap, Service: "map"}
		ic.InboundDomains = []config.InboundDomain{{Domain: "srs.example.test", Route: "returns", RecipientsMap: "returns"}, {Domain: "example.test", Route: "mailbox"}}
		ic.LookupParallel, ic.LookupWaiting, ic.LookupWait = 4, 4, config.Duration(1e8)
		ic.Maps["aliases"] = config.LookupMap{Type: "static", Entries: map[string][]string{"fwd@example.test": {"SRS0=valid=AA=origin.test=user@srs.example.test"},
			"down@example.test": {"SRS0=down=AA=origin.test=user@srs.example.test"}, "bad@example.test": {"SRS0=forged=AA=origin.test=user@srs.example.test"},
			"forged@srs.example.test": {"user@example.test"}, "SRS0=valid=AA=origin.test=user@srs.example.test": {"user@example.test"}}}
		ic.AliasMap = "aliases"
		ic.AliasLimits = config.AliasLimits{MaxDepth: 4, MaxDirectTargets: 10, MaxReferences: 50, MaxCalls: 50, Timeout: config.Duration(5 * time.Second)}
	})

	domains := map[string]string{"srs.example.test": "returns", "example.test": "mailbox"}
	if _, _, rp := r.recipientLeaves(context.Background(), sessionFacts{}, "fwd@example.test", "fwd@example.test", true, "", domains); rp.Code != 550 {
		t.Fatalf("alias to a return address with a sender: %d", rp.Code)
	}

	if _, leaves, rp := r.recipientLeaves(context.Background(), sessionFacts{nullSender: true}, "fwd@example.test", "fwd@example.test", true, "", domains); rp.Code != 0 || len(leaves) != 1 {
		t.Fatalf("alias to a return address for a bounce: %d %v", rp.Code, leaves)
	}

	checkReturnDomainAliases(t, r, domains)

	// A non-null sender is refused before the lookup, also while srsmail
	// is down; a refused leaf's alarm never carries its token.
	if _, _, rp := r.recipientLeaves(context.Background(), sessionFacts{}, "down@example.test", "down@example.test", true, "", domains); rp.Code != 550 {
		t.Errorf("leaf while srsmail is down: %d", rp.Code)
	}

	if _, _, rp := r.recipientLeaves(context.Background(), sessionFacts{nullSender: true}, "bad@example.test", "bad@example.test", true, "", domains); rp.Code != 451 {
		t.Errorf("forged leaf: %d", rp.Code)
	}

	// Every alarm path keeps the token out, a limit as well.
	r.aliasAlarm("limit of depth or references", "SRS0=secret=AA=origin.test=user@srs.example.test")

	if strings.Contains(logs.String(), "forged") || strings.Contains(logs.String(), "secret") || !strings.Contains(logs.String(), "target without mailbox") {
		t.Errorf("alarm %q", logs.String())
	}

	checkAddedReturn(t, r, domains)

	valid := "SRS0=valid=AA=origin.test=user@srs.example.test"
	if _, rp := r.resolveAdded(context.Background(), sessionFacts{}, valid, true, nil); rp.Code != 550 {
		t.Fatalf("added with a sender: %d", rp.Code)
	}

	if _, rp := r.resolveAdded(context.Background(), sessionFacts{nullSender: true}, valid, true, nil); rp.Code != 0 {
		t.Fatalf("added to a bounce: %d", rp.Code)
	}

	if !r.returnsRefused(sessionFacts{}, []leaf{{address: "a@example.test"}, {address: valid}}) || r.returnsRefused(sessionFacts{nullSender: true}, []leaf{{address: valid}}) ||
		r.returnsRefused(sessionFacts{}, []leaf{{address: "a@example.test"}}) {
		t.Fatal("leaves")
	}
}

// checkReturnDomainAliases: an alias at the return domain is no
// recipient there.
func checkReturnDomainAliases(t *testing.T, r *rules, domains map[string]string) {
	t.Helper()

	// An alias at the return domain is no recipient: never expanded, the
	// sender rule and the exact lookup apply to the address itself.
	for _, c := range []struct {
		rcpt string
		null bool
		want int
	}{
		{"forged@srs.example.test", false, 550},
		{"forged@srs.example.test", true, 550},
		{"SRS0=valid=AA=origin.test=user@srs.example.test", false, 550},
	} {
		if _, leaves, rp := r.recipientLeaves(context.Background(), sessionFacts{nullSender: c.null}, c.rcpt, c.rcpt, true, "", domains); rp.Code != c.want || leaves != nil {
			t.Errorf("%s null=%v: %d %v", c.rcpt, c.null, rp.Code, leaves)
		}
	}

	if _, leaves, rp := r.recipientLeaves(context.Background(), sessionFacts{nullSender: true}, "SRS0=valid=AA=origin.test=user@srs.example.test", "SRS0=valid=AA=origin.test=user@srs.example.test", true, "", domains); rp.Code != 0 || leaves != nil {
		t.Errorf("issued address expanded: %d %v", rp.Code, leaves)
	}

	if _, rp := r.resolveAdded(context.Background(), sessionFacts{nullSender: true}, "forged@srs.example.test", true, domains); rp.Code != 550 {
		t.Errorf("added alias at the return domain: %d", rp.Code)
	}
}

// TestSRSReturnNotRewritten: a canonical mapping of the return domain
// never applies, and an alias keeps two issued addresses that differ
// only in the token's case apart.
func TestSRSReturnNotRewritten(t *testing.T) {
	token := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(token, []byte("synthetic\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	sock := srsReturnPeer(t)
	mixed, upper := "SRS0=MiXed=AA=origin.test=user@srs.example.test", "SRS0=MIXED=AA=origin.test=user@srs.example.test"

	r, _ := testRules(t, func(ic *config.Instance) {
		ic.Connections = map[string]config.LookupConnection{"srs": {Type: "srsmail", Endpoint: "unix:" + sock, Token: config.SecretFile(token),
			MaxReplyBytes: 4096, LookupTimeout: config.Duration(2 * time.Second)}}
		ic.Maps["returns"] = config.LookupMap{ConnectionRef: "srs", Name: lookup.SRSReturnMap, Service: "map"}
		ic.InboundDomains = []config.InboundDomain{{Domain: "srs.example.test", Route: "returns", RecipientsMap: "returns"}, {Domain: "example.test", Route: "mailbox"}}
		ic.LookupParallel, ic.LookupWaiting, ic.LookupWait = 4, 4, config.Duration(1e8)
		ic.Maps["rcpt-names"] = config.LookupMap{Type: "static", Entries: map[string][]string{"@srs.example.test": {"@example.test"}}}
		ic.CanonicalClasses = []string{"envelope_recipient"}
		ic.CanonicalRcptMap = "rcpt-names"
		ic.Maps["aliases"] = config.LookupMap{Type: "static", Entries: map[string][]string{"both@example.test": {mixed, upper}}}
		ic.AliasMap = "aliases"
		ic.AliasLimits = config.AliasLimits{MaxDepth: 4, MaxDirectTargets: 10, MaxReferences: 50, MaxCalls: 50, Timeout: config.Duration(5 * time.Second)}
	})

	if got, ok := r.canonicalRecipient(context.Background(), "forged@srs.example.test"); !ok || got != "forged@srs.example.test" {
		t.Fatalf("rewritten to %q", got)
	}

	domains := map[string]string{"srs.example.test": "returns", "example.test": "mailbox"}

	_, leaves, rp := r.recipientLeaves(context.Background(), sessionFacts{nullSender: true}, "both@example.test", "both@example.test", true, "", domains)
	if rp.Code != 0 || len(leaves) != 2 {
		t.Fatalf("leaves %d %v", rp.Code, leaves)
	}
}

// TestSRSReturnNoCopies: an SRS return gets no automatic copy, neither
// an unconditional one nor one of a recipient rule, and no lookup;
// another recipient of the same message keeps its copies.
func TestSRSReturnNoCopies(t *testing.T) {
	token := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(token, []byte("synthetic\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	sock := srsReturnPeer(t)

	r, _ := testRules(t, func(ic *config.Instance) {
		ic.Connections = map[string]config.LookupConnection{"srs": {Type: "srsmail", Endpoint: "unix:" + sock, Token: config.SecretFile(token),
			MaxReplyBytes: 4096, LookupTimeout: config.Duration(2 * time.Second)}}
		ic.Maps["returns"] = config.LookupMap{ConnectionRef: "srs", Name: lookup.SRSReturnMap, Service: "map"}
		ic.Maps["rcpt-copies"] = config.LookupMap{Type: "static", Entries: map[string][]string{
			"@srs.example.test": {"desk@company.test"}, "user@example.test": {"audit@company.test"},
		}}
		ic.InboundDomains = append(ic.InboundDomains, config.InboundDomain{Domain: "srs.example.test", RecipientsMap: "returns"})
		ic.LookupParallel, ic.LookupWaiting, ic.LookupWait = 4, 4, config.Duration(1e8)
		ic.BccRules = []config.BccRule{
			{ID: "records", Source: "always", Target: "records@company.test", AllowedDomains: []string{"company.test"}, Route: "hub"},
			{ID: "in", Source: "recipient", Key: "original", MapRef: "rcpt-copies", AllowedDomains: []string{"company.test"}, Route: "hub"},
		}
	})

	ret := origin{received: "SRS0=abcd=AA=origin.test=valid@srs.example.test", canonical: "SRS0=abcd=AA=origin.test=valid@srs.example.test", returns: true}

	if got, ok := r.copies(context.Background(), "", "", []origin{ret}); !ok || len(got) != 0 {
		t.Fatalf("return alone: %v %+v", ok, got)
	}

	got, ok := r.copies(context.Background(), "", "", []origin{ret, {received: "user@example.test", canonical: "user@example.test"}})

	targets := map[string]bool{}
	for _, c := range got {
		targets[c.Effective] = true
	}

	if !ok || len(got) != 2 || !targets["records@company.test"] || !targets["audit@company.test"] {
		t.Fatalf("mixed: %v %+v", ok, got)
	}

	checkResolvedReturns(t, r, ret)
}

// checkResolvedReturns: a source rewritten to a return, or resolved only
// to returns, is one; Postmaster at the return domain resolved to the
// ordinary mailbox is not.
func checkResolvedReturns(t *testing.T, r *rules, ret origin) {
	t.Helper()

	s := &session{p: &Policy{Rules: r}}
	s.accepted("user@example.test", ret.received)
	s.accepted("team@example.test", ret.received, ret.received)
	s.accepted("crew@example.test", ret.received, "user@example.test")
	s.target = ret.received
	s.accepted("old@example.test", "user@example.test")

	if !s.sources[0].returns || !s.sources[1].returns || s.sources[2].returns || s.sources[3].returns {
		t.Fatalf("sources %+v", s.sources)
	}

	if got, ok := r.copies(context.Background(), "", "", []origin{s.sources[0], s.sources[1], s.sources[3]}); !ok || len(got) != 0 {
		t.Fatalf("resolved returns: %v %+v", ok, got)
	}

	// Postmaster at the return domain, resolved to the ordinary
	// Postmaster mailbox, is ordinary mail: the copy rules apply.
	s.accepted("postmaster@srs.example.test", "postmaster@company.test")

	if got, ok := r.copies(context.Background(), "a@origin.test", "", []origin{s.sources[4]}); !ok || len(got) != 2 {
		t.Fatalf("postmaster fallback: %v %+v", ok, got)
	}
}

// checkAddedReturn: an added address resolved only to a return is one
// for the copy rules.
func checkAddedReturn(t *testing.T, r *rules, domains map[string]string) {
	t.Helper()

	es := &session{p: &Policy{Rules: r, Domains: domains}, inMail: true, listener: "mx"}
	if o, check, rp := es.addEdited(context.Background(), "fwd@example.test", envView{}.pathOf(0, "fwd@example.test")); rp.Code != 0 || !o.returns {
		t.Errorf("added alias to a return: %s %d %+v", check, rp.Code, o)
	}
}
