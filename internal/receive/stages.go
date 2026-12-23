package receive

import (
	"cmp"
	"context"
	"net/netip"
	"slices"
	"strings"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/ipc/cleanupwire"
	"github.com/croessner/switchpost/internal/manage"
	"github.com/croessner/switchpost/smtp"
)

// Replies of the static stage lists. A temporary failure at connect and
// EHLO closes the session (ARCHITECTURE "Rule evaluation per stage").
var (
	replyConnectDenied = smtp.Reply{Code: 554, Enhanced: smtp.EnhancedCode{Class: 5, Subject: 7, Detail: 1}, Lines: []string{"Service refused"}}
	replyConnectDefer  = smtp.Reply{Code: 421, Enhanced: smtp.EnhancedCode{Class: 4, Subject: 7, Detail: 0}, Lines: []string{"Service not available, closing connection"}}
	replyHeloDenied    = smtp.Reply{Code: 550, Enhanced: smtp.EnhancedCode{Class: 5, Subject: 7, Detail: 1}, Lines: []string{"Hello rejected"}}
	replyDataDenied    = smtp.Reply{Code: 554, Enhanced: smtp.EnhancedCode{Class: 5, Subject: 7, Detail: 1}, Lines: []string{"Transaction refused"}}
	replyDataDefer     = smtp.Reply{Code: 451, Enhanced: smtp.EnhancedCode{Class: 4, Subject: 7, Detail: 1}, Lines: []string{"Transaction deferred, try again later"}}
	// replyDisconnect closes the session at any stage (an MTA hook's
	// disconnect, draft-03 §6.4).
	replyDisconnect    = smtp.Reply{Code: 421, Enhanced: smtp.EnhancedCode{Class: 4, Subject: 7, Detail: 0}, Lines: []string{"Service not available, closing connection"}}
	replyMessageDenied = smtp.Reply{Code: 550, Enhanced: smtp.EnhancedCode{Class: 5, Subject: 7, Detail: 1}, Lines: []string{"Message refused"}}
)

// stageRule is a compiled static rule of a stage list.
type stageRule struct {
	id, mode, action string
	listeners        []string
	peers            []netip.Prefix // peer_ip_in: the connecting address
	clients          []netip.Prefix // client_ip_in: the client, after a PROXY header
	notClients       []netip.Prefix // client_ip_not_in
	heloKind         string
	helos            []string // lower case
	authenticated    bool
	null             bool
	rcptGT           int64
	origins, kinds   []string
	findings         []config.FindingCondition
	ext              *extEntry // an external entry instead of an action
}

// stage is one stage list with its default.
type stage struct {
	name   string
	rules  []stageRule
	permit bool // the default
}

// stageFacts are what a stage rule can see: the session, and for later
// stages the hello name and the transaction.
type stageFacts struct {
	sessionFacts
	helo   string
	inMail bool // a MAIL command was accepted
	sender string
	// effSender is the effective envelope sender after canonical
	// rewriting, empty when no rewriting applied (session.sender).
	effSender string
	rcpts     int // accepted RCPTs
	// What external entries may also see: the hello verb's protocol, a
	// message instance ID and the negotiated TLS.
	proto, instance        string
	tlsVersion, tlsCipher  string
	heloVerb               string                   // HELO, EHLO or LHLO
	kind                   string                   // message or dsn, at the end of the message
	size                   int64                    // declared at MAIL, received at end of message
	offers                 func() smtp.Capabilities // what the hello under way would get, at helo
	mailParams, rcptParams []smtp.Param             // of the MAIL and of the RCPT under way
	qid                    string                   // the message's queue ID, from MAIL on
	sid, hostname, mech    string                   // session ID, core.hostname, AUTH mechanism
	recipients             []string                 // the transaction's accepted recipients, effective form
	final                  []cleanupwire.Recipient  // the same with their RCPTs, read only
	rcptOptions            []string                 // the parameter names of the current RCPT
	limits                 map[string]int64
}

// luaMode is a rule's mode: a Lua entry takes its binding's.
func luaMode(mode, ref string, lk *lookups) string {
	if _, m := luaExt(ref, lk); m != "" {
		return m
	}

	return mode
}

func compileStage(name string, def string, in []config.StageRule, ic config.Instance, lk *lookups) stage {
	st := stage{name: name, permit: def != "reject"}

	for _, c := range in {
		w := c.When
		st.rules = append(st.rules, stageRule{
			id: c.ID, mode: luaMode(c.Mode, c.LuaRef, lk), action: c.Action, listeners: w.Listeners,
			peers: prefixes(w.PeerIPs), clients: prefixes(w.ClientIPs), notClients: prefixes(w.ClientIPsNot), heloKind: w.HeloNameKind, helos: lower(w.HeloNames),
			authenticated: w.Authenticated, null: w.SenderIsNull, rcptGT: w.AcceptedRcptGT, origins: w.Origins, kinds: w.MessageKinds, findings: w.Findings,
			ext: ruleExt(c, ic, lk),
		})
	}

	return st
}

func (c *stageRule) matches(f stageFacts) bool {
	switch {
	case len(c.listeners) > 0 && !slices.Contains(c.listeners, f.listener),
		len(c.peers) > 0 && !slices.ContainsFunc(c.peers, func(p netip.Prefix) bool { return p.Contains(f.peerAddr()) }),
		!inPrefixes(c.clients, f.client),
		notIn(c.notClients, f.client),
		c.heloKind != "" && heloKind(f.helo) != c.heloKind,
		len(c.helos) > 0 && !slices.Contains(c.helos, strings.ToLower(f.helo)),
		c.authenticated && f.account == "",
		c.null && (!f.inMail || f.sender != ""),
		c.rcptGT >= 0 && int64(f.rcpts) <= c.rcptGT,
		// Whatever a listener receives came from outside the queue.
		len(c.origins) > 0 && !slices.Contains(c.origins, "external"),
		len(c.kinds) > 0 && !slices.Contains(c.kinds, f.kind),
		slices.ContainsFunc(c.findings, func(w config.FindingCondition) bool { return !slices.Contains(w.Results, f.checked.result(w.Check)) }):
		return false
	}

	return true
}

// peerAddr is the connecting address; facts built without one, as in
// tests, take the client's.
func (f sessionFacts) peerAddr() netip.Addr {
	if f.peer.IsValid() {
		return f.peer
	}

	return f.client
}

// heloKind classifies a hello name for smtpd.helo_name_kind.
func heloKind(name string) string {
	switch {
	case strings.HasPrefix(name, "["):
		return "address_literal"
	case !strings.Contains(name, "."):
		return "single_label"
	default:
		return ""
	}
}

// stageResult is a stage's decision: permit, reject or defer.
type stageResult struct {
	action string
}

// decide runs the list in order: the first terminal result of an
// enforced rule wins; an observed rule logs (an external one on the
// observation queue) and continues; without a decision the default
// applies. defer_if_permit and defer_if_reject continue and turn a later
// permit or reject, explicit or by default, into defer (Postfix
// access(5)). All external calls share one stage budget.
func (st *stage) decide(ctx context.Context, r *rules, f stageFacts, req extRequest) stageResult {
	b := newBudget(r.limit(st.name))

	req.stage, req.facts = st.name, f

	var cond condDefer

	final := func(action, by string, i int) stageResult {
		action = cond.final(action)

		if action != "permit" {
			r.log.Info("stage "+by, "stage", st.name, "index", i, "listener", f.listener, "result", action)
		}

		journalOf(ctx).add(manage.Decision{Stage: st.name, Kind: "decision", Rule: strings.TrimPrefix(by, "rule "), Result: action})

		return stageResult{action: action}
	}

	for i := range st.rules {
		c := &st.rules[i]
		if !c.matches(f) {
			continue
		}

		res := st.apply(ctx, b, r, i, req)
		noteRule(ctx, st.name, c.id, kindOf(c.ext, ""), "", heard(c.ext, c.mode, cmp.Or(c.action, res.action), res.action), c.mode == "observe")

		if r.held(f.sessionFacts, c.id, c.mode, res.action) {
			continue
		}

		if res.action != "continue" && !cond.note(res.action) {
			return final(res.action, "rule "+c.id, i)
		}
	}

	if st.permit {
		return final("permit", "default", -1)
	}

	return final("reject", "default", -1)
}

// apply evaluates one matching rule; observed rules continue. ctx is
// the session's; enforced external calls run within b.
func (st *stage) apply(ctx context.Context, b *budget, r *rules, i int, req extRequest) stageResult {
	c := &st.rules[i]

	switch {
	case c.ext != nil && c.mode == "observe" && c.ext.inline():
		c.ext.observeInline(ctx, b, r.log, c.id, req)

		return stageResult{action: "continue"}
	case c.ext != nil && c.mode == "observe":
		r.obs.observe(r.log, c.id, c.ext, req)

		return stageResult{action: "continue"}
	case c.ext != nil:
		ctx, cancel := b.within(ctx)
		defer cancel()

		return stageResult{action: c.ext.run(ctx, r.log, c.id, req).action}
	case c.mode == "observe":
		r.log.Info("stage rule observed", "stage", st.name, "rule", c.id, "index", i, "listener", req.facts.listener, "intended", c.action)

		return stageResult{action: "continue"}
	default:
		return stageResult{action: c.action}
	}
}

// replyFor maps a stage result to the stage's reply; a zero reply
// continues.
func (res stageResult) replyFor(denied, deferred smtp.Reply) smtp.Reply {
	switch res.action {
	case "reject":
		return denied
	case "defer":
		return deferred
	case "disconnect":
		return replyDisconnect
	default:
		return smtp.Reply{}
	}
}
