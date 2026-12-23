package receive

import (
	"bufio"
	"encoding/base64"
	"go/ast"
	"go/parser"
	"go/token"
	"net"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/smtp"
)

// TestSoften: each policy refusal takes the temporary reply of its phase
// (ARCHITECTURE "SMTP reject footers and soft bounce"); other replies stay.
func TestSoften(t *testing.T) {
	for _, tc := range []struct {
		phase string
		in    smtp.Reply
		want  string // code and enhanced code, "" for unchanged
	}{
		{phaseConnect, replyConnectDenied, "421 4.7.0"},
		{phaseHelo, replyHeloDenied, "421 4.7.0"},
		{phaseMail, replySenderDenied, "451 4.7.0"},
		{phaseRcpt, replyRelayDenied, "450 4.7.1"},
		{phaseRcpt, replyUnknownRecipient, "450 4.1.1"},
		{phaseRcpt, replyRcptDenied, "450 4.7.1"},
		{phaseData, replyDataDenied, "451 4.7.0"},
		{phaseMessage, replyMessageDenied, "451 4.7.0"},
		{phaseMessage, replyHeaderDenied, "451 4.7.0"},
		{phaseMessage, replyOverLimit, "451 4.7.0"},
		// Fixed protocol and size refusals and temporary replies stay.
		{phaseMessage, replyHeaderTooBig, ""},
		{phaseMessage, replyMalformed, ""},
		{phaseRcpt, replyRcptDeferred, ""},
		{phaseRcpt, replyLookup, ""},
		{phaseMail, smtp.Reply{}, ""},
		// A 5xx reply that is not a known refusal is not softened.
		{phaseRcpt, smtp.Reply{Code: 550, Enhanced: smtp.EnhancedCode{Class: 5, Subject: 7, Detail: 1}, Lines: []string{"other"}}, ""},
	} {
		got, changed := soften(tc.phase, tc.in)

		if tc.want == "" {
			if changed || !sameReply(got, tc.in) {
				t.Errorf("%s %d: changed to %+v", tc.phase, tc.in.Code, got)
			}

			continue
		}

		if s := strconv.Itoa(got.Code) + " " + got.Enhanced.String(); !changed || s != tc.want {
			t.Errorf("%s %d: %s, want %s", tc.phase, tc.in.Code, s, tc.want)
		}

		// The text stays, except for the early 421 that closes.
		if tc.phase != phaseConnect && tc.phase != phaseHelo && !slices.Equal(got.Lines, tc.in.Lines) {
			t.Errorf("%s: text %q", tc.phase, got.Lines)
		}
	}

	// A refusal without an enhanced code gets none at RCPT.
	bare := smtp.Reply{Code: 550, Lines: []string{"x"}}
	policyRefusals = append(policyRefusals, bare)

	defer func() { policyRefusals = policyRefusals[:len(policyRefusals)-1] }()

	if got, _ := soften(phaseRcpt, bare); got.Code != 450 || !got.Enhanced.IsZero() {
		t.Errorf("bare: %+v", got)
	}
}

// TestSoftBounceClassified: every package-level 5xx reply of this package
// is either a policy refusal or a fixed one, so a new refusal cannot miss
// soft bounce unnoticed.
func TestSoftBounceClassified(t *testing.T) {
	known := map[string]smtp.Reply{
		"replyConnectDenied": replyConnectDenied, "replyHeloDenied": replyHeloDenied, "replySenderDenied": replySenderDenied,
		"replyRelayDenied": replyRelayDenied, "replyPartnerUnknown": replyPartnerUnknown, "replyUnknownRecipient": replyUnknownRecipient, "replyRcptDenied": replyRcptDenied,
		"replyDataDenied": replyDataDenied, "replyMessageDenied": replyMessageDenied, "replyHeaderDenied": replyHeaderDenied,
		"replyOverLimit": replyOverLimit, "replyHeaderTooBig": replyHeaderTooBig, "replyMalformed": replyMalformed, "replyTooManyHops": replyTooManyHops,
		"replyVerifyTooBig": replyVerifyTooBig, "replyUnknownRcptDomain": replyUnknownRcptDomain, "replyUnknownHelo": replyUnknownHelo,
		"replyUnknownClient": replyUnknownClient, "replyUnknownSenderDomain": replyUnknownSenderDomain,
		"replyLoginRequired": replyLoginRequired, "replyCopyConflict": replyCopyConflict, "replyUnknownUser": replyUnknownUser,
		"replyRelaySyntax": replyRelaySyntax, "replyUnknownAlias": replyUnknownAlias, "replyUnknownVirtual": replyUnknownVirtual,
		"replyUnknownRelayRcpt": replyUnknownRelayRcpt, "replyListed": replyListed, "replyStructure": replyStructure,
	}

	found := permanentReplies(t)

	for name := range found {
		rp, ok := known[name]
		if !ok {
			t.Errorf("%s is not classified for soft bounce", name)

			continue
		}

		in := func(list []smtp.Reply) bool {
			return slices.ContainsFunc(list, func(p smtp.Reply) bool { return sameReply(p, rp) })
		}

		if in(policyRefusals) == in(fixedRefusals) {
			t.Errorf("%s must be in exactly one list", name)
		}
	}

	if len(found) != len(known) || len(policyRefusals)+len(fixedRefusals) != len(known) {
		t.Errorf("found %d 5xx replies, classified %d", len(found), len(known))
	}
}

// permanentReplies names the package-level smtp.Reply variables with a
// 5xx code in this package's sources.
func permanentReplies(t *testing.T) map[string]bool {
	t.Helper()

	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}

	fset := token.NewFileSet()
	found := map[string]bool{}

	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}

		f, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}

		for _, d := range f.Decls {
			if g, ok := d.(*ast.GenDecl); ok && g.Tok == token.VAR {
				for _, sp := range g.Specs {
					vs := sp.(*ast.ValueSpec)
					for i, v := range vs.Values {
						if replyCode(v) >= 500 {
							found[vs.Names[i].Name] = true
						}
					}
				}
			}
		}
	}

	return found
}

// replyCode returns the Code of an smtp.Reply composite literal, or 0.
func replyCode(e ast.Expr) int {
	cl, ok := e.(*ast.CompositeLit)
	if !ok {
		return 0
	}

	if sel, ok := cl.Type.(*ast.SelectorExpr); !ok || sel.Sel.Name != "Reply" {
		return 0
	}

	for _, el := range cl.Elts {
		kv, ok := el.(*ast.KeyValueExpr)
		if !ok {
			continue
		}

		if k, ok := kv.Key.(*ast.Ident); ok && k.Name == "Code" {
			if lit, ok := kv.Value.(*ast.BasicLit); ok {
				n, _ := strconv.Atoi(lit.Value)

				return n
			}
		}
	}

	return 0
}

// TestSoftBounceSessions: with core.soft_bounce, the refusals of every
// phase are temporary in a real session and nothing is queued; the
// fixed limits keep their replies.
func TestSoftBounceSessions(t *testing.T) {
	addrs, st := pipelineWith(t, func(ic *config.Instance) {
		ic.SoftBounce = true
		// Footers keep the original key under soft bounce (WP-6c2).
		ic.RejectFooters = []config.RejectFooter{{ReplyKey: "*", Text: "Ref {session_id}"}}
		ic.HeloRules = []config.StageRule{{ID: "single", When: config.StageCondition{HeloNameKind: "single_label", AcceptedRcptGT: -1}, Action: "reject"}}
		ic.MailFromRules = []config.MailFromRule{{ID: "no-other", Mode: "enforce", When: config.MailCondition{SenderDomains: []string{"other.test"}}, Action: "reject"}}
		ic.InboundDomains = append(ic.InboundDomains, config.InboundDomain{Domain: "other.test", Route: "mailbox"})
		ic.RcptRules = []config.RcptRule{{ID: "block", Mode: "enforce", When: config.RcptCondition{RecipientDomains: []string{"other.test"}}, Action: "reject"}}
		ic.BeforeDataRules = []config.StageRule{{ID: "bounce", When: config.StageCondition{SenderIsNull: true, AcceptedRcptGT: 1}, Action: "reject"}}
		ic.EndOfMessageRules = []config.StageRule{{ID: "late", When: config.StageCondition{SenderIsNull: true, AcceptedRcptGT: -1}, Action: "reject"}}
	}, nil)

	c := dial(t, addrs["mx"])
	expect(t, c.cmd("EHLO client.example.test"), "250 ")
	expect(t, c.cmd("MAIL FROM:<a@other.test>"), "451 4.7.0 Sender address not permitted - Ref ")
	expect(t, c.cmd("MAIL FROM:<>"), "250 ")
	expect(t, c.cmd("RCPT TO:<someone@foreign.example>"), "450 4.7.0 Relaying denied - Ref ")
	expect(t, c.cmd("RCPT TO:<blocked@other.test>"), "450 4.7.1 Recipient address rejected - Ref ")
	expect(t, c.cmd("RCPT TO:<user@example.test>"), "250 ")
	expect(t, c.cmd("RCPT TO:<anna@example.test>"), "250 ")
	expect(t, c.cmd("DATA"), "451 4.7.0 Transaction refused - Ref ")
	expect(t, c.cmd("RSET"), "250 ")
	expect(t, c.cmd("MAIL FROM:<>"), "250 ")
	expect(t, c.cmd("RCPT TO:<user@example.test>"), "250 ")
	expect(t, c.cmd("DATA"), "354")
	expect(t, c.cmd("Subject: t\r\n\r\nbody\r\n."), "451 4.7.0 Message refused - Ref ")

	if n := len(st.Candidates(100)); n != 0 {
		t.Fatalf("%d jobs after softened refusals", n)
	}

	// A refused hello is 421 and closes the session; a greeting or hello
	// reply carries no enhanced code (RFC 2034 §4).
	expect(t, c.cmd("EHLO localhost"), "421 Service not available, closing connection - Ref ")

	if got := c.reply(); got != "" {
		t.Fatalf("session open after 421: %q", got)
	}
}

// TestSoftBounceConnect: a connect refusal is 421 and closes.
func TestSoftBounceConnect(t *testing.T) {
	addrs, _ := pipelineWith(t, func(ic *config.Instance) {
		ic.SoftBounce = true
		ic.RejectFooters = []config.RejectFooter{{ReplyKey: "connect.denied", Text: "Ref {session_id}"}}
		ic.ConnectRules = []config.StageRule{{ID: "all", When: config.StageCondition{PeerIPs: []string{"127.0.0.0/8"}, AcceptedRcptGT: -1}, Action: "reject"}}
	}, nil)

	conn, err := net.Dial("tcp", addrs["mx"])
	if err != nil {
		t.Fatal(err)
	}

	defer func() { _ = conn.Close() }()

	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	r := bufio.NewReader(conn)

	if line, _ := r.ReadString('\n'); !strings.HasPrefix(line, "421 Service not available, closing connection - Ref ") {
		t.Fatalf("greeting %q", line)
	}

	if line, err := r.ReadString('\n'); err == nil {
		t.Fatalf("open after 421: %q", line)
	}
}

// TestSoftBounceAuth: a refused login is 454 4.7.0 under soft bounce,
// and the log keeps the refusal.
func TestSoftBounceAuth(t *testing.T) {
	addrs, ca, _, logs := authPipeline(t, "none", func(ic *config.Instance) { ic.SoftBounce = true })

	c := dialTLS(t, addrs["s465"], ca)
	c.ehlo()
	expect(t, c.cmd("AUTH PLAIN "+plain("nobody@example.test", marker)), "454 4.7.0")
	expect(t, c.cmd("AUTH PLAIN "+plain("anna@example.test", marker)), "235 2.7.0")

	// OAuth keeps its error exchange before the 454 (RFC 7628 §3.2.2).
	d := dial(t, addrs["s587"])
	d.ehlo()
	d.startTLS(ca, nil)
	d.ehlo()
	expect(t, d.cmd("AUTH OAUTHBEARER "+base64.StdEncoding.EncodeToString([]byte("n,,\x01auth=Bearer tok-bad\x01\x01"))), "334 ")
	expect(t, d.cmd("AQ=="), "454 4.7.0")

	if l := logs.String(); !strings.Contains(l, "authentication failed") || !strings.Contains(l, "soft_bounce=true") {
		t.Fatalf("log:\n%s", l)
	}
}
