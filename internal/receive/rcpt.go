package receive

import (
	"context"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/lookup"
	"github.com/croessner/switchpost/smtp"
)

// Replies of the recipient directory and the RCPT rules (docs/status.md).
var (
	// The reasons of the other recipient classes: the client sees the same
	// codes (docs/status.md).
	replyUnknownRelayRcpt = smtp.Reply{Code: 550, Enhanced: smtp.EnhancedCode{Class: 5, Subject: 1, Detail: 1}, Lines: []string{"No such relay recipient"}}
	replyUnknownAlias     = smtp.Reply{Code: 550, Enhanced: smtp.EnhancedCode{Class: 5, Subject: 1, Detail: 1}, Lines: []string{"No such alias"}}
	replyUnknownVirtual   = smtp.Reply{Code: 550, Enhanced: smtp.EnhancedCode{Class: 5, Subject: 1, Detail: 1}, Lines: []string{"No such virtual mailbox"}}
	replyListed           = smtp.Reply{Code: 550, Enhanced: smtp.EnhancedCode{Class: 5, Subject: 7, Detail: 1}, Lines: []string{"Client address is on a block list"}}
	replyUnknownRecipient = smtp.Reply{Code: 550, Enhanced: smtp.EnhancedCode{Class: 5, Subject: 1, Detail: 1}, Lines: []string{"No such mailbox"}}
	replyRcptDenied       = smtp.Reply{Code: 550, Enhanced: smtp.EnhancedCode{Class: 5, Subject: 7, Detail: 1}, Lines: []string{"Recipient address rejected"}}
	replyRcptDeferred     = smtp.Reply{Code: 450, Enhanced: smtp.EnhancedCode{Class: 4, Subject: 7, Detail: 1}, Lines: []string{"Recipient temporarily refused, try again later"}}
	// The permanent replies of the DNS checks (M5); smtpd.reject_policy
	// chooses them or the temporary 450 4.0.0 of the same text.
	replyUnknownRcptDomain = smtp.Reply{Code: 550, Enhanced: smtp.EnhancedCode{Class: 5, Subject: 1, Detail: 2}, Lines: []string{"Recipient domain not found"}}
	replyUnknownHelo       = smtp.Reply{Code: 550, Enhanced: smtp.EnhancedCode{Class: 5, Subject: 7, Detail: 1}, Lines: []string{"Helo name not found in DNS"}}
	replyUnknownClient     = smtp.Reply{Code: 550, Enhanced: smtp.EnhancedCode{Class: 5, Subject: 7, Detail: 1}, Lines: []string{"Client host name not found in DNS"}}
)

// rcptDir is the recipient directory of a served domain.
type rcptDir struct {
	name string
	m    lookup.Map
	// returns marks srsmail's return addresses (M6.1): only the null
	// sender may reach them, and only the exact address counts, never
	// one without its extension.
	returns bool
	class   string // smtpd.recipient_class
}

// unknownReplies are the refusals of an unknown recipient by class.
var unknownReplies = map[string]smtp.Reply{
	"": replyUnknownRecipient, "local": replyUnknownRecipient, "relay": replyUnknownRelayRcpt,
	"virtual_alias": replyUnknownAlias, "virtual_mailbox": replyUnknownVirtual,
}

// unknownKeys are their catalog keys.
var unknownKeys = []keyed{
	{replyUnknownRecipient, keyUnknown}, {replyUnknownRelayRcpt, keyUnknownRelay},
	{replyUnknownAlias, keyUnknownAlias}, {replyUnknownVirtual, keyUnknownVirtual},
}

// unknownKey is the key of an unknown-recipient refusal, or "".
func unknownKey(rp smtp.Reply) string {
	for _, k := range unknownKeys {
		if sameReply(k.reply, rp) {
			return k.key
		}
	}

	return ""
}

type rcptRule struct {
	id, mode, action, use, mapName string
	access                         lookup.Map
	listeners, ingress, domains    []string
	authenticated                  bool
	null, notNull                  bool // smtpd.sender_is_null, smtpd.sender_is_not_null
	clients, notClients            []netip.Prefix
	certs                          map[string]bool // smtpd.tls_client_fingerprint_in
	ext                            *extEntry       // a policy service instead of an action
	zones                          []string        // smtpd.dnsbl_zones
	codes                          []netip.Prefix  // smtpd.dnsbl_codes
	onError                        string          // of a block list check
}

func compileRcpt(r *rules, ic config.Instance, lk *lookups) {
	r.rcptOK = ic.RcptDefault != "reject"
	r.classes = ic.RestrictionClasses
	r.dirs = map[string]rcptDir{}

	for _, d := range ic.InboundDomains {
		if d.RecipientsMap != "" && d.Domain != "" {
			m := ic.Maps[d.RecipientsMap]
			r.dirs[config.DomainKey(d.Domain)] = rcptDir{name: d.RecipientsMap, m: lk.build(ic, d.RecipientsMap, directoryMap), class: d.Class,
				returns: m.ConnectionRef != "" && ic.Connections[m.ConnectionRef].Type == "srsmail"}
		}
	}

	for _, c := range ic.RcptRules {
		rr := rcptRule{
			id: c.ID, mode: luaMode(c.Mode, c.LuaRef, lk), action: c.Action, use: c.Use, mapName: c.MapRef,
			listeners: c.When.Listeners, ingress: c.When.Ingress, domains: lower(c.When.RecipientDomains),
			authenticated: c.When.Authenticated, null: c.When.SenderIsNull, notNull: c.When.SenderIsNotNull, clients: prefixes(c.When.ClientIPs), notClients: prefixes(c.When.ClientIPsNot), certs: fingerprints(c.When.ClientCerts),
			zones: c.Zones, codes: prefixes(c.Codes), onError: c.OnError,
			ext: ruleExt(config.StageRule{PolicyServiceRef: c.PolicyServiceRef, NauthilusRef: c.NauthilusRef, MilterRef: c.MilterRef, HookRef: c.HookRef, LuaRef: c.LuaRef, OnError: c.OnError, Overrides: c.Overrides}, ic, lk),
		}

		switch c.Use {
		case "access_map":
			rr.access = lk.build(ic, c.MapRef, accessMap)
		case "account_access":
			rr.access = lk.build(ic, c.MapRef, accountMap)
		}

		r.rcptRules = append(r.rcptRules, rr)
	}
}

// addressMap is a map keyed by address or domain: a connection map as it
// is, a static map with the domain of each key lower-cased like the
// queried key (local parts stay exact).
func addressMap(m config.LookupMap, dynamic lookup.Map) lookup.Map {
	switch {
	case m.Dynamic():
		return dynamic
	case m.Regexp():
		return patternMap(m)
	}

	s := lookup.Static{}

	for k, v := range m.Entries {
		if strings.Contains(k, "@") {
			s[foldDomain(k)] = v
		} else {
			s[config.DomainKey(k)] = v
		}
	}

	return s
}

// recipientKey is a recipient directory key: local part and domain
// lower-cased like a sender key (a deviation from exact local parts, and a case variant must not bounce permanently).
// extension splits an address at the first lookup.recipient_delimiter
// character of its local part (Postfix recipient_delimiter): the address
// without the extension, and the extension with its delimiter. A quoted
// local part or one that starts with a delimiter is not split.
func (r *rules) extension(addr string) (base, ext string, ok bool) {
	at := strings.LastIndexByte(addr, '@')
	if r.delimiters == "" || at < 0 || strings.HasPrefix(addr, `"`) {
		return "", "", false
	}

	i := strings.IndexAny(addr[:at], r.delimiters)
	if i <= 0 {
		return "", "", false
	}

	return addr[:i] + addr[at:], addr[i:at], true
}

func recipientKey(addr string) string {
	at := strings.LastIndexByte(addr, '@')

	return config.SenderKey(addr[:at], addr[at+1:])
}

// directoryMap is a recipients map with static keys normalized like
// recipientKey.
func directoryMap(m config.LookupMap, dynamic lookup.Map) lookup.Map {
	switch {
	case m.Dynamic():
		return dynamic
	case m.Regexp():
		return patternMap(m)
	}

	s := lookup.Static{}

	for k, v := range m.Entries {
		if strings.LastIndexByte(k, '@') > 0 {
			s[recipientKey(k)] = v
		}
	}

	return s
}

// patternMap is a regexp map; the load checks compiled its patterns, so
// a failure here answers every lookup as unavailable.
func patternMap(m config.LookupMap) lookup.Map {
	ps := make([]lookup.Pattern, len(m.Patterns))
	for i, p := range m.Patterns {
		ps[i] = lookup.Pattern(p)
	}

	re, err := lookup.NewRegexp(ps)
	if err != nil {
		return unavailableMap{}
	}

	return re
}

// unavailableMap answers every lookup as a temporary failure.
type unavailableMap struct{}

func (unavailableMap) Lookup(context.Context, string) lookup.Result {
	return lookup.Result{Kind: lookup.Unavailable, Detail: "map unavailable"}
}

// accessMap is an access map; its keys follow addressMap.
func accessMap(m config.LookupMap, dynamic lookup.Map) lookup.Map { return addressMap(m, dynamic) }

// accessKeys are the keys of an access map in order: the address with its
// domain lower-cased, then the domain. The null sender has none.
func accessKeys(addr string) []string {
	at := strings.LastIndexByte(addr, '@')
	if at <= 0 {
		return nil
	}

	return []string{foldDomain(addr), domainOf(addr)}
}

// accountKeys is the key of an account_access map (M5, Postfix
// check_sasl_access): the session's account exactly, since distinct IDs
// must never share a decision; none for a session without a login, which
// continues the list.
func accountKeys(account string) []string {
	if account == "" {
		return nil
	}

	return []string{account}
}

// accountMap is an account_access map: static keys are account IDs and
// stay as written.
func accountMap(m config.LookupMap, dynamic lookup.Map) lookup.Map {
	if m.Dynamic() || m.Regexp() {
		return addressMap(m, dynamic)
	}

	s := lookup.Static{}
	for k, v := range m.Entries {
		s[k] = v
	}

	return s
}

// accessCheck searches an access map (ARCHITECTURE "Regular RCPT rule
// chain"): a genuine miss tries the next key, a complete miss or DUNNO
// continues the list, PERMIT, REJECT and DEFER decide,
// REJECT_PLAINTEXT_SESSION defers a session without TLS and continues
// one with it, and any error, empty value or other value is "error"
// without searching further.
func (r *rules) accessCheck(ctx context.Context, f sessionFacts, rule, mapName string, m lookup.Map, keys []string) string {
	ctx, cancel := listBound(ctx)
	defer cancel()

	for _, k := range keys {
		res := m.Lookup(ctx, k)

		switch {
		case res.Kind == lookup.Miss:
			continue
		case res.Failed():
			r.lookupFailed(rule, mapName, res)

			return "error"
		}

		v := string(res.Value)
		if res.List != nil {
			if len(res.List) != 1 {
				r.lookupFailed(rule, mapName, lookup.Result{Kind: lookup.Contract, Detail: "not one access action"})

				return "error"
			}

			v = res.List[0]
		}

		// A value that names a restriction class acts as its action.
		if c, isClass := r.classes[v]; isClass {
			v = c
		}

		action, ok := config.AccessAction(v)

		switch {
		case !ok:
			r.lookupFailed(rule, mapName, lookup.Result{Kind: lookup.Contract, Detail: "not an access action"})

			return "error"
		case action == "plaintext" && f.encrypted:
			return "continue"
		case action == "plaintext":
			return "defer"
		case action == "prepend":
			field, _ := config.AccessPrepend(v)

			return prependAction + field
		case action == holdAction:
			_, text, _ := strings.Cut(v, " ")

			return holdText + strings.TrimSpace(text)
		}

		return action
	}

	return "continue"
}

// directory checks a recipient at a served domain with a recipients
// map: a hit accepts, a genuine miss is rcpt.unknown, an error or an
// empty value rcpt.lookup_unavailable. No rule can skip it.
func (r *rules) directory(ctx context.Context, f sessionFacts, rcpt string) (smtp.Reply, bool) {
	sd, failed := r.resolve(ctx, f, rcpt)
	d, ok := sd.dir, sd.served && sd.hasDir

	switch {
	case failed:
		return replyLookup, false
	case sd.rcpt != nil && (sd.rcpt.Status == lookup.ValidRecipient || r.listsItself(rcpt, sd.rcpt.Targets)):
		return smtp.Reply{}, true
	case sd.rcpt != nil:
		// An alias is no mailbox where nothing expands it.
		return unknownReplies[d.class], false
	case d.class == "virtual_alias":
		// No alias led away from here, and the domain has no mailboxes.
		return replyUnknownAlias, false
	case !ok:
		return smtp.Reply{}, true
	}

	res := d.m.Lookup(ctx, r.directoryKey(rcpt))
	if base, _, ok := r.extension(rcpt); ok && res.Kind == lookup.Miss && !d.returns {
		res = d.m.Lookup(ctx, recipientKey(base))
	}

	switch {
	case res.Kind == lookup.Miss:
		return unknownReplies[d.class], false
	case res.Failed():
		r.lookupFailed("recipients", d.name, res)

		return replyLookup, false
	case res.Empty():
		r.lookupFailed("recipients", d.name, lookup.Result{Kind: lookup.Contract, Detail: "empty value"})

		return replyLookup, false
	}

	return smtp.Reply{}, true
}

// listsItself reports an alias whose targets name its own mailbox
// (lookup.alias_self_target: mailbox): the service knows the mailbox then.
func (r *rules) listsItself(addr string, targets []string) bool {
	return r.aliases != nil && r.aliases.self && slices.ContainsFunc(targets, func(t string) bool { return recipientKey(t) == recipientKey(addr) })
}

// senderDirectory answers unlisted_sender before any lookup of sender:
// "continue" for the null sender and one at a domain without a
// directory here, "defer" when a domain map failed, "" to look it up.
func (r *rules) senderDirectory(ctx context.Context, f sessionFacts, sender string) string {
	if sender == "" {
		return "continue"
	}

	switch sd, failed := r.resolve(ctx, f, sender); {
	case failed:
		return "defer"
	case sd.rcpt != nil && sd.rcpt.Status == lookup.UnknownRecipient:
		return "reject"
	case sd.rcpt != nil:
		return "continue"
	case !sd.served || !sd.hasDir:
		// Another domain, or a served one without a directory.
		return "continue"
	}

	return ""
}

// unlistedSender is unlisted_sender (M5.3), Postfix
// reject_unlisted_sender: a sender at a served domain must be an alias or
// a recipient of that domain's directory. The null sender, a sender at
// another domain and one at a served domain without a directory
// continue; a genuine miss in both maps rejects; a failed lookup or
// alias targets that are no mailboxes defer.
func (r *rules) unlistedSender(ctx context.Context, f sessionFacts, sender string) string {
	// A served domain without a directory accepts every recipient, so
	// every sender there is listed, without a lookup.
	if early := r.senderDirectory(ctx, f, sender); early != "" {
		return early
	}

	if r.aliases != nil && r.aliases.m != nil {
		res := r.aliases.m.Lookup(ctx, recipientKey(sender))
		if base, _, ok := r.extension(sender); ok && res.Kind == lookup.Miss {
			res = r.aliases.m.Lookup(ctx, recipientKey(base))
		}

		switch {
		case res.Failed():
			r.lookupFailed("aliases", r.aliases.name, res)

			return "defer"
		case res.Kind != lookup.Miss && (res.Empty() || !validAliasTargets(aliasItems(res))):
			// The targets an expansion would refuse never list a sender.
			r.lookupFailed("aliases", r.aliases.name, lookup.Result{Kind: lookup.Contract, Detail: "invalid target address"})

			return "defer"
		case res.Kind != lookup.Miss:
			return "continue"
		}
	}

	switch rp, ok := r.directory(ctx, f, sender); {
	case ok:
		return "continue"
	case rp.Code == replyUnknownRecipient.Code && rp.Enhanced == replyUnknownRecipient.Enhanced:
		return "reject"
	default:
		return "defer"
	}
}

// recipient applies the recipient directory to a recipient at a served
// domain and then the RCPT rules, and returns the effective recipient.
// postmaster at a served domain (ARCHITECTURE "Receiving mail for
// Postmaster", RFC 5321 §4.5.1) is looked up like any address; on a
// genuine miss it goes to the instance's postmaster target, whose own
// lookup must hit (no recursive fallback); a directory failure defers.
// The explicit RCPT rules still apply to it, only smtpd.rcpt_default
// reject does not refuse it.
func (r *rules) recipient(ctx context.Context, f sessionFacts, rcpt string, final bool, postmaster string) (string, smtp.Reply) {
	eff, _, rp := r.recipientLeaves(ctx, f, rcpt, rcpt, final, postmaster, nil)

	return eff, rp
}

// recipientLeaves is recipient with Canonical and alias expansion: target
// is the canonical form of the received rcpt, and final says whether its
// domain is served. An address at a served domain with a mapping in the
// alias map returns its leaves and skips the directory, which confirms
// each final mailbox instead. The RCPT rules and postmaster detection see
// the received address (original admission).
func (r *rules) recipientLeaves(ctx context.Context, f sessionFacts, rcpt, target string, final bool, postmaster string, domains map[string]string) (string, []leaf, smtp.Reply) {
	effective := target
	// The role needs a received postmaster at a served domain; a relayed postmaster mapped into a served domain is an
	// ordinary recipient.
	_, receivedServed := r.knownRoute(f, domains, rcpt)
	role := final && (receivedServed || rcpt == target) && strings.EqualFold(rcpt[:strings.LastIndexByte(rcpt, '@')], "postmaster")

	// An address at srsmail's return domain is never an alias: only the
	// issued address itself, or Postmaster, is a recipient there.
	if final && domains != nil && !r.dirs[domainOf(target)].returns {
		leaves, rp := r.expand(ctx, f, target, domains)
		if rp.Code != 0 {
			return "", nil, rp
		}

		if leaves != nil {
			return target, leaves, r.rcpt(ctx, f, rcpt, target, final, role)
		}
	}

	if final {
		var rp smtp.Reply
		if effective, rp = r.confirm(ctx, f, target, role, postmaster); rp.Code != 0 {
			return "", nil, rp
		}
	}

	return effective, nil, r.rcpt(ctx, f, rcpt, effective, final, role)
}

// confirm checks a recipient at a served domain against the directory
// and returns the effective recipient: the target, or for a postmaster
// role address the directory misses the instance's postmaster.
func (r *rules) confirm(ctx context.Context, f sessionFacts, target string, role bool, postmaster string) (string, smtp.Reply) {
	// Only the postmaster role itself passes a return domain from any
	// sender (RFC 5321 §4.5.1); a role address mapped to an issued
	// return address is a return address like any other.
	if (!role || !strings.EqualFold(target[:strings.LastIndexByte(target, '@')], "postmaster")) && r.returnsRefused(f, []leaf{{address: target}}) {
		return "", replyRcptDenied
	}

	rp, ok := r.directory(ctx, f, target)

	switch {
	case ok:
		return target, smtp.Reply{}
	case !role || rp.Code != replyUnknownRecipient.Code:
		return "", rp
	case postmaster == "":
		return "", replyLookup // like the bare <Postmaster>: a configuration gap
	}

	if rp, ok := r.directory(ctx, f, postmaster); !ok {
		if rp.Code == replyUnknownRecipient.Code {
			return "", replyLookup // configuration gap: the target has no mailbox
		}

		return "", rp
	}

	return postmaster, smtp.Reply{}
}

// resolveAdded resolves an address an envelope change added at a served
// domain (final) without the RCPT rules and without postmaster
// fallback: its alias leaves, or the directory's confirmation (M3.4
// WP-9b). Nil leaves mean the address itself.
func (r *rules) resolveAdded(ctx context.Context, f sessionFacts, addr string, final bool, domains map[string]string) ([]leaf, smtp.Reply) {
	if !final {
		return nil, smtp.Reply{}
	}

	if r.dirs[domainOf(addr)].returns {
		if !f.nullSender {
			return nil, replyRcptDenied
		}

		rp, _ := r.directory(ctx, f, addr)

		return nil, rp
	}

	leaves, rp := r.expand(ctx, f, addr, domains)

	if rp.Code != 0 || leaves != nil {
		return leaves, rp
	}

	rp, _ = r.directory(ctx, f, addr)

	return nil, rp
}

// directoryKey is the form an address is looked up and compared in:
// recipientKey, except at srsmail's return domain, whose tokens are
// case-sensitive to their provider, so only the domain folds there
// (RFC 5321 §2.3.11).
func (r *rules) directoryKey(addr string) string {
	if !r.dirs[domainOf(addr)].returns {
		return recipientKey(addr)
	}

	at := strings.LastIndexByte(addr, '@')

	return addr[:at] + "@" + config.DomainKey(addr[at+1:])
}

// returnsRefused reports a non-null sender to one of srsmail's return
// addresses among leaves: srsmail returns bounces only (ARCHITECTURE
// "Reserved return path"). Alias leaves and added recipients count as
// much as the received address.
func (r *rules) returnsRefused(f sessionFacts, leaves []leaf) bool {
	if f.nullSender {
		return false
	}

	for _, l := range leaves {
		if r.dirs[domainOf(l.address)].returns {
			return true
		}
	}

	return false
}

// rcpt runs the RCPT rules for one recipient after the relay check and
// the directory: the first terminal result applies, observe rules only
// log, and smtpd.rcpt_default applies at the normal end of the list.
func (r *rules) rcpt(ctx context.Context, f sessionFacts, rcpt, target string, final, role bool) smtp.Reply {
	var added []string

	rp := r.rcptList(ctx, f, rcpt, target, final, role, &added)
	if rp.Code == 0 {
		f.prepend.stage(added)
	}

	return rp
}

func (r *rules) rcptList(ctx context.Context, f sessionFacts, rcpt, target string, final, role bool, added *[]string) smtp.Reply {
	b := newBudget(r.limit("rcpt")) // one budget per recipient

	// defer_if_permit and defer_if_reject from a policy service turn a
	// later permit or reject of this recipient into defer.
	var cond condDefer

	// A Milter entry the list does not reach never sees this RCPT later
	// (ARCHITECTURE "Milter").
	reached := map[int]bool{}
	defer r.skipMilters(f, reached)

	for i := range r.rcptRules {
		c := &r.rcptRules[i]
		if !c.matches(f, rcpt) {
			continue
		}

		reached[i] = true

		action := r.rcptAction(ctx, b, c, f, rcpt, target, final)
		noteRule(ctx, "rcpt", c.id, kindOf(c.ext, c.use), rcpt, heard(c.ext, c.mode, action, action), c.mode == "observe")

		if r.prepended(c.id, c.mode, action, added) || action == "continue" || cond.note(action) {
			continue
		}

		if c.mode == "observe" {
			r.log.Info("rcpt rule observed", "rule", c.id, "index", i, "listener", f.listener, "intended", action)

			continue
		}

		return rcptReply(cond.final(action))
	}

	// The role default is a permit too, so a conditional defer applies;
	// a temporary answer keeps the role reachable.
	switch {
	case role, r.rcptOK:
		noteRule(ctx, "rcpt", "", "default", rcpt, "permit", false)

		return rcptReply(cond.final("permit"))
	default:
		noteRule(ctx, "rcpt", "", "default", rcpt, "reject", false)

		return rcptReply(cond.final("reject"))
	}
}

// rcptStatic runs the RCPT rules without their external entries for an
// address an envelope change added (M3.4 WP-9b):
// fixed actions and access maps apply in order, observe rules only
// count, and smtpd.rcpt_default applies at the end.
func (r *rules) rcptStatic(ctx context.Context, f sessionFacts, rcpt, target string, final bool) smtp.Reply {
	b := newBudget(r.limit("rcpt"))

	for i := range r.rcptRules {
		c := &r.rcptRules[i]
		if c.ext != nil || !c.matches(f, rcpt) {
			continue
		}

		action := r.rcptAction(ctx, b, c, f, rcpt, target, final)
		noteRule(ctx, "rcpt", c.id, kindOf(c.ext, c.use), rcpt, heard(c.ext, c.mode, action, action), c.mode == "observe")

		if goesOn(action) || action == "continue" || c.mode == "observe" {
			continue
		}

		return rcptReply(action)
	}

	if r.rcptOK {
		return smtp.Reply{}
	}

	return rcptReply("reject")
}

// skipMilters marks the RCPT as offered to every Milter entry the list
// did not reach.
func (r *rules) skipMilters(f sessionFacts, reached map[int]bool) {
	if f.milters == nil || f.stage == nil {
		return
	}

	origin := f.stage().rcpts

	for i, c := range r.rcptRules {
		if m, ok := extOf(c.ext).(*milterEntry); ok && !reached[i] {
			f.milters.skipRcpt(m.f, origin)
		}
	}
}

func extOf(e *extEntry) external {
	if e == nil {
		return nil
	}

	return e.ext
}

// rcptReply is the reply to a terminal RCPT result.
func rcptReply(action string) smtp.Reply {
	switch action {
	case "permit":
		return smtp.Reply{}
	case "error":
		return replyLookup
	case "defer":
		return replyRcptDeferred
	case "disconnect":
		return replyDisconnect
	case actionUnknownDomain:
		return replyUnknownRcptDomain
	case actionUnknownHelo:
		return replyUnknownHelo
	case actionUnknownClient:
		return replyUnknownClient
	case actionListed:
		return replyListed
	default:
		return replyRcptDenied
	}
}

// rcptAction is one rule's result for rcpt. An observed policy service
// runs on the observation queue and continues here.
func (r *rules) rcptAction(ctx context.Context, b *budget, c *rcptRule, f sessionFacts, rcpt, target string, final bool) string {
	switch {
	case c.ext == nil && c.mode == "observe":
		// An observed map or DNS check has its own bound and gives its
		// time back, so it cannot use up an enforced entry's budget.
		start := time.Now()

		var cancel context.CancelFunc

		ctx, cancel = context.WithTimeout(ctx, r.limit("rcpt"))
		defer func() {
			cancel()

			b.deadline = b.deadline.Add(time.Since(start))
		}()
	case c.ext == nil || c.mode != "observe" || !c.ext.inline():
		var cancel context.CancelFunc

		ctx, cancel = b.within(ctx)
		defer cancel()
	}

	switch {
	case c.use == "access_map":
		return r.accessCheck(ctx, f, c.id, c.mapName, c.access, accessKeys(rcpt))
	case c.use == "account_access":
		return r.accessCheck(ctx, f, c.id, c.mapName, c.access, accountKeys(f.account))
	case strings.HasPrefix(c.use, "unknown_"):
		return r.dnsCheck(ctx, c.use, f, rcpt)
	case c.use == "dnsbl":
		return r.dnsblCheck(ctx, c, f)
	case c.ext == nil:
		return c.action
	}

	req := extRequest{stage: "rcpt", rcpt: rcpt, target: target, destination: destinationOf(final)}
	if f.stage != nil {
		req.facts = f.stage()
	} else {
		req.facts = stageFacts{sessionFacts: f}
	}

	switch {
	case c.mode == "observe" && c.ext.inline():
		c.ext.observeInline(ctx, b, r.log, c.id, req)

		return "continue"
	case c.mode == "observe":
		r.obs.observe(r.log, c.id, c.ext, req)

		return "continue"
	}

	return c.ext.run(ctx, r.log, c.id, req).action
}

func (c *rcptRule) matches(f sessionFacts, rcpt string) bool {
	return within(c.listeners, f.listener) && within(c.ingress, f.ingress) && (!c.authenticated || f.account != "") &&
		(!c.null || f.nullSender) && (!c.notNull || !f.nullSender) &&
		inPrefixes(c.clients, f.client) && !notIn(c.notClients, f.client) && certIn(c.certs, f.certFP) && within(c.domains, domainOf(rcpt))
}
