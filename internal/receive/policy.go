package receive

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/ipc/queuewire"
	"github.com/croessner/switchpost/internal/lookup"
	"github.com/croessner/switchpost/smtp"
)

// Replies of the relay and sender rules (docs/status.md).
var (
	replyRelayDeferred = smtp.Reply{Code: 451, Enhanced: smtp.EnhancedCode{Class: 4, Subject: 7, Detail: 1}, Lines: []string{"Relaying temporarily refused"}}
	replyNoRelayHost   = smtp.Reply{Code: 451, Enhanced: smtp.EnhancedCode{Class: 4, Subject: 4, Detail: 0}, Lines: []string{"No route for this recipient"}}
	// replyLoginRequired is the smtp server's 530 for MAIL before AUTH
	// (RFC 6409 §4.3), when a login waiver no longer holds.
	replyLoginRequired  = smtp.Reply{Code: 530, Enhanced: smtp.EnhancedCode{Class: 5, Subject: 7, Detail: 0}, Lines: []string{"Authentication required"}}
	replySenderDenied   = smtp.Reply{Code: 553, Enhanced: smtp.EnhancedCode{Class: 5, Subject: 7, Detail: 1}, Lines: []string{"Sender address not permitted"}}
	replyPartnerUnknown = smtp.Reply{Code: 550, Enhanced: smtp.EnhancedCode{Class: 5, Subject: 7, Detail: 1}, Lines: []string{"Client certificate not authorized"}}
	replySenderDefer    = smtp.Reply{Code: 451, Enhanced: smtp.EnhancedCode{Class: 4, Subject: 7, Detail: 1}, Lines: []string{"Sender check unavailable, try again later"}}
	// replyUnknownSenderDomain is the permanent reply of
	// unknown_sender_domain (M5); the temporary one is 451 4.0.0.
	replyUnknownSenderDomain = smtp.Reply{Code: 550, Enhanced: smtp.EnhancedCode{Class: 5, Subject: 1, Detail: 8}, Lines: []string{"Sender domain not found"}}
)

// rules are an instance's relay and MAIL FROM rules, compiled once.
type rules struct {
	classOf                                 map[string]string      // smtpd.recipient_class of the static domains
	identities                              map[string]identityMap // by listener
	relayOpen                               bool                   // smtpd.relay_default: permit
	stageTime, messageTime                  time.Duration          // smtpd.timeouts
	addressTokens                           int                    // smtpd.max_address_tokens_per_header, 0: no bound
	relayRules                              []relayRule            // empty: served domains on every listener (M1)
	relayHost                               string                 // route of external recipients, empty without
	mailRules                               []mailRule
	mailOK                                  bool // smtpd.mail_from_default permit
	rcptRules                               []rcptRule
	rcptOK                                  bool               // smtpd.rcpt_default permit
	classes                                 map[string]string  // smtpd.restriction_classes
	dirs                                    map[string]rcptDir // served domain → recipient directory
	aliases                                 *aliases           // nil without lookup.alias_map_ref
	delimiters                              string             // lookup.recipient_delimiter
	canonical                               *canonical         // nil without canonical.classes
	bcc                                     []bccRule
	headerRules                             []headerRule         // smtpd.end_of_headers_rules
	headerAll, headerDeny                   bool                 // a rule for every session among them; the default is reject
	calls                                   map[string][]luaCall // lua.calls by stage
	connect, helo, beforeData, endOfMessage stage
	obs                                     *observer // observed external calls
	log                                     *slog.Logger
	dns                                     dnsChecker      // smtpd.dns_profile_ref, nil without
	dnsProfile                              string          // its name, which keys the session's DNS answers
	served                                  map[string]bool // inbound domains, which DNS checks skip
	// routes are the static inbound domains' routes; domainEntries all
	// inbound domain entries in order when one is a domain map (M5.3).
	routes        map[string]string
	domainEntries []domainEntry
}

type relayRule struct {
	listeners     []string
	authenticated bool
	destinations  []string // smtpd.destination_in
	certVerified  bool
	clients       []netip.Prefix
	certs         map[string]bool // smtpd.tls_client_fingerprint_in
	partner       string          // smtpd.partner
	action        string
	id, mode      string    // a Lua rule: its index and the binding's mode
	ext           *extEntry // a Lua rule's binding
}

type mailRule struct {
	id, mode, action, use        string
	logins                       lookup.Map           // sender_login: static by normalized key, or a connection map
	access                       lookup.Map           // access_map
	checker                      lookup.SenderChecker // sender_login through SenderService
	ext                          *extEntry            // a Lua rule's binding or an MTA hook entry
	lua, once                    bool                 // a Lua ext; one asked about the sender as received only
	mapName                      string
	listeners, ingress           []string
	null, notNull, authenticated bool
	addresses, domains           []string // lower case
	notAddresses                 []string // smtpd.sender_address_not_in, domain lower case
	clients, notClients          []netip.Prefix
}

// sessionFacts are what a rule can see of the session.
type sessionFacts struct {
	listener, ingress, account string
	client                     netip.Addr
	peer                       netip.Addr // the connecting address; the proxy on a PROXY listener
	proxied                    bool       // client came from a PROXY header
	delegated                  bool       // client was named by XCLIENT
	clientName                 string     // reported by XCLIENT NAME; empty when unknown
	form                       string     // "canonical" while MAIL rules check the canonical sender
	// stage returns the session as external entries see it; nil in
	// tests that build facts by hand.
	stage func() stageFacts
	// milters are the session's Milter dialogues; nil in tests that
	// build facts by hand.
	milters *dialogues
	// hooks is the session's MTA hook state; nil in tests that build
	// facts by hand.
	hooks *hookSession
	// lua is the Lua budget of the current message; nil in tests that
	// build facts by hand.
	lua *luaUse
	// heloName is the HELO or EHLO argument, empty before one.
	heloName string
	// dns keeps the session's DNS check results; nil asks every time.
	dns *dnsMemo
	// domains keeps the session's answers of the inbound domain
	// entries (M5.3); nil keeps none.
	domains *domainMemo
	// certVerified: a client certificate this server verified in the TLS
	// handshake; never after XCLIENT.
	certVerified bool
	// certPresented: the client sent a certificate, verified or not.
	certPresented bool
	// certFP is the client certificate's SHA-256 fingerprint; empty
	// without one, when it is revoked, or after XCLIENT.
	certFP string
	// partner is the identity smtpd.identity_map_ref gave the client's
	// certificate; empty without one.
	partner string
	// encrypted says the connection to this server runs over TLS.
	encrypted bool
	// checked are the findings of trusted filters in the transaction.
	checked *authChecks
	// nullSender says the transaction's reverse-path is null.
	nullSender bool
	// prepend collects the transaction's PREPEND header fields; nil in
	// tests that build facts by hand.
	prepend *prependSet
}

// prependAction marks an access map's PREPEND result; the header field
// follows it.
const prependAction = "prepend:"

// maxPrepends bounds the header fields PREPEND actions add to one
// message, maxPrependBytes their JSON encoding in the Begin frame;
// further ones are dropped with a warning.
const (
	maxPrepends     = 64
	maxPrependBytes = 32 << 10
)

// prependSet is the header fields PREPEND actions added to the current
// transaction, each once, in the order they came. A command's fields are
// staged and kept only once the command is accepted in full.
type prependSet struct {
	fields  []string
	pending []string
	size    int
	// noBcc drops Bcc and Resent-Bcc fields on a listener that removes
	// them (smtpd.remove_bcc).
	noBcc bool
	log   *slog.Logger
	// held is the message's hold at acceptance, dropped the source that
	// discards it (M13.1).
	held    *queuewire.Hold
	dropped string
	// heldLabel is the label of the MTA hook that holds it, empty for others.
	heldLabel string
	// dropRcpt is the scanner that discards the RCPT just accepted.
	dropRcpt string
	// mapRcpt is the scanner that gives it another address, its label and the
	// address.
	mapRcpt string
}

// list is the kept fields; nil without any.
func (p *prependSet) list() []string {
	if p == nil {
		return nil
	}

	return p.fields
}

// stage notes a rule list's fields for the command under way.
func (p *prependSet) stage(fields []string) {
	if p != nil {
		p.pending = append(p.pending, fields...)
	}
}

// discard forgets the staged fields of a refused command.
func (p *prependSet) discard() {
	if p != nil {
		p.pending = nil
	}
}

// commit keeps the staged fields of an accepted command.
func (p *prependSet) commit() {
	if p == nil {
		return
	}

	for _, f := range p.pending {
		if p.keep(f) {
			continue
		}

		name, _, _ := strings.Cut(f, ":")
		enc, _ := json.Marshal(f)

		switch {
		case slices.Contains(p.fields, f):
		case p.noBcc && (strings.EqualFold(name, "Bcc") || strings.EqualFold(name, "Resent-Bcc")):
			p.log.Warn("PREPEND header field dropped, the listener removes blind copies", "field", name)
		case len(p.fields) >= maxPrepends || p.size+len(enc)+1 > maxPrependBytes:
			p.log.Warn("PREPEND header field dropped, limit reached", "limit", maxPrepends, "bytes", maxPrependBytes)
		default:
			p.fields = append(p.fields, f)
			p.size += len(enc) + 1
		}
	}

	p.pending = nil
}

// prepended takes a PREPEND or HOLD result of an enforced rule for the
// transaction and reports that the list goes on; an observed one is
// only logged, without its field.
func (r *rules) prepended(id, mode, action string, added *[]string) bool {
	field, ok := strings.CutPrefix(action, prependAction)
	intended := "prepend"

	if text, hold := isHold(action); hold {
		field, ok, intended = holdMark+"rule:"+id+"\x00"+text, true, "hold"
	}

	if !ok {
		return false
	}

	if mode == "observe" {
		r.log.Info("rule observed", "rule", id, "intended", intended)
	} else {
		*added = append(*added, field)
	}

	return true
}

// formName names the sender form a MAIL rule saw, for observe lines.
func (f sessionFacts) formName() string {
	if f.form == "" {
		return "original"
	}

	return f.form
}

func compileRules(ic config.Instance, lk *lookups, log *slog.Logger) *rules {
	r := &rules{relayHost: string(ic.RoutingDefaults.RelayHost), mailOK: ic.MailFromDefault != "reject", log: log, obs: newObserver(), dns: lk.dns, dnsProfile: string(ic.DNSCheckProfile), served: map[string]bool{}}

	r.routes, r.classOf = map[string]string{}, map[string]string{}
	r.relayOpen = ic.RelayDefault == "permit"
	r.stageTime, r.messageTime, r.addressTokens = ic.Timeouts.Stage.Std(), ic.Timeouts.EndOfMessage.Std(), int(ic.Limits.MaxAddressTokens)

	for _, d := range ic.InboundDomains {
		if d.Domain != "" {
			r.served[config.DomainKey(d.Domain)] = true
			r.routes[config.DomainKey(d.Domain)] = string(d.Route)
			r.classOf[config.DomainKey(d.Domain)] = d.Class
		}
	}

	r.identities = identityMaps(ic, lk)

	for i, c := range ic.RelayRules {
		rr := relayRule{
			listeners: c.When.Listeners, authenticated: c.When.Authenticated,
			destinations: c.When.Destinations, certVerified: c.When.CertVerified, clients: prefixes(c.When.ClientIPs), certs: fingerprints(c.When.ClientCerts), partner: c.When.Partner, action: c.Action,
			id: "relay-" + strconv.Itoa(i), mode: c.Mode,
		}
		rr.ext, rr.mode = luaExtMode(c.LuaRef, c.Mode, lk)
		r.relayRules = append(r.relayRules, rr)
	}

	for _, c := range ic.MailFromRules {
		m := mailRule{
			id: c.ID, mode: c.Mode, action: c.Action, use: c.Use,
			listeners: c.When.Listeners, ingress: c.When.Ingress, null: c.When.SenderIsNull, notNull: c.When.SenderIsNotNull, authenticated: c.When.Authenticated,
			addresses: foldDomains(c.When.SenderAddresses), domains: lower(c.When.SenderDomains), clients: prefixes(c.When.ClientIPs),
			notClients: prefixes(c.When.ClientIPsNot), notAddresses: foldDomains(c.When.SenderAddressesNot),
		}

		if c.Use == "access_map" {
			m.mapName, m.access = c.MapRef, lk.build(ic, c.MapRef, accessMap)
		}

		if c.Use == "sender_login" {
			m.mapName = c.MapRef
			m.logins = lk.build(ic, c.MapRef, senderMap)
			m.checker = lk.senders[c.MapRef]
		}

		m.ext, m.mode = luaExtMode(c.LuaRef, c.Mode, lk)
		m.lua = c.LuaRef != ""

		if c.HookRef != "" || c.PolicyServiceRef != "" || c.NauthilusRef != "" {
			m.ext, m.once = ruleExt(config.StageRule{HookRef: c.HookRef, PolicyServiceRef: c.PolicyServiceRef, NauthilusRef: c.NauthilusRef, Overrides: c.Overrides, OnError: c.OnError}, ic, lk), true
		}

		r.mailRules = append(r.mailRules, m)
	}

	compileRcpt(r, ic, lk)
	compileDomainEntries(r, ic, lk)
	r.delimiters = ic.RecipientDelimiter
	compileAliases(r, ic, lk)
	compileCanonical(r, ic, lk)
	compileBcc(r, ic, lk)
	compileHeaders(r, ic, lk)
	compileLuaCalls(r, ic, lk)

	r.connect = compileStage("connect", ic.ConnectDefault, ic.ConnectRules, ic, lk)
	r.helo = compileStage("helo", ic.HeloDefault, ic.HeloRules, ic, lk)
	r.beforeData = compileStage("before_data", ic.BeforeDataDefault, ic.BeforeDataRules, ic, lk)
	r.endOfMessage = compileStage("end_of_message", ic.EndOfMessageDefault, ic.EndOfMessageRules, ic, lk)

	return r
}

// senderMap is a sender_login map: a connection map as it is, a static
// map with its keys normalized like the queried key.
func senderMap(m config.LookupMap, dynamic lookup.Map) lookup.Map {
	switch {
	case m.Dynamic():
		return dynamic
	case m.Regexp():
		return patternMap(m)
	}

	s := lookup.Static{}

	for k, v := range m.Entries {
		if at := strings.LastIndexByte(k, '@'); at > 0 {
			s[config.SenderKey(k[:at], k[at+1:])] = v
		}
	}

	return s
}

func prefixes(cidrs []string) []netip.Prefix {
	var out []netip.Prefix

	for _, c := range cidrs {
		p, err := netip.ParsePrefix(c)
		if err != nil {
			continue
		}

		// An IPv4-mapped prefix inside the mapped range is its IPv4
		// prefix: clients are compared unmapped.
		if p.Addr().Is4In6() && p.Bits() >= 96 {
			p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
		}

		out = append(out, p.Masked())
	}

	return out
}

func lower(v []string) []string {
	out := make([]string, len(v))
	for i, s := range v {
		out[i] = config.DomainKey(s)
	}

	return out
}

// foldDomain lower-cases the domain of an address and keeps the local
// part exact (ARCHITECTURE "Address and preview contract"); only sender
// key maps fold the local part.
func foldDomain(a string) string {
	at := strings.LastIndexByte(a, '@')
	if at < 0 {
		return a
	}

	return a[:at] + "@" + config.DomainKey(a[at+1:])
}

func foldDomains(v []string) []string {
	out := make([]string, len(v))
	for i, a := range v {
		out[i] = foldDomain(a)
	}

	return out
}

// within reports whether a constrains nothing or contains v.
func within(set []string, v string) bool { return len(set) == 0 || slices.Contains(set, v) }

// notIn reports a client inside one of the excluding prefixes.
func notIn(set []netip.Prefix, ip netip.Addr) bool {
	return len(set) > 0 && inPrefixes(set, ip)
}

func inPrefixes(set []netip.Prefix, ip netip.Addr) bool {
	if len(set) == 0 {
		return true
	}

	ip = ip.Unmap()

	return slices.ContainsFunc(set, func(p netip.Prefix) bool { return p.Contains(ip) })
}

// relay decides one recipient (ARCHITECTURE "Relay check"): the first
// matching rule applies; without a match smtpd.relay_default rejects.
// A permitted external recipient takes the relay host's route.
// With static set, external entries are skipped: an address an envelope
// change added is decided by the static rules only (M3.4 WP-9b).
func (r *rules) relay(ctx context.Context, f sessionFacts, dest, rcpt string, static bool) (route string, rp smtp.Reply, ok bool) {
	ctx = r.withBudget(ctx, "relay")

	for i := range r.relayRules {
		c := &r.relayRules[i]
		if !c.applies(f, dest, static) {
			continue
		}

		action := c.action
		if c.ext != nil {
			req := extRequest{stage: "relay", rcpt: rcpt, destination: destinationOf(dest == destFinal)}
			action = r.entryAction(ctx, c.ext, c.mode, c.id, f, req)
		}

		noteRule(ctx, "relay", c.id, kindOf(c.ext, ""), rcpt, heard(c.ext, c.mode, action, action), c.mode == "observe")

		if action == "continue" {
			continue
		}

		switch action {
		case "permit":
			return r.relayPermit(dest)
		case "defer":
			return "", replyRelayDeferred, false
		default:
			return "", replyRelayDenied, false
		}
	}

	if r.relayOpen {
		noteRule(ctx, "relay", "", "default", rcpt, "permit", false)

		return r.relayPermit(dest)
	}

	noteRule(ctx, "relay", "", "default", rcpt, "reject", false)

	return "", replyRelayDenied, false
}

// relayPermit is a permitted recipient's route: a served domain has its
// own, an external one takes the relay host's.
func (r *rules) relayPermit(dest string) (string, smtp.Reply, bool) {
	switch {
	case dest != destExternal:
		return "", smtp.Reply{}, true
	case r.relayHost == "":
		return "", replyNoRelayHost, false // refused at load; a guard
	}

	return r.relayHost, smtp.Reply{}, true
}

// certRelay reports whether the relay check, in its rule order, permits
// an external recipient for this client by a permit that names its
// certificate (smtpd.tls_client_fingerprint_in). Such a client needs no
// login on a submission listener, like Postfix permit_tls_clientcerts;
// the relay check still decides each recipient. The first rule that
// applies decides; a Lua rule there, which needs a recipient, decides
// against the waiver.
func (r *rules) certRelay(f sessionFacts) bool {
	if f.certFP == "" {
		return false
	}

	for i := range r.relayRules {
		c := &r.relayRules[i]
		if c.applies(f, destExternal, false) {
			return c.ext == nil && c.action == "permit" && c.certs != nil
		}
	}

	return false
}

// The destination roles of a recipient (smtpd.destination_in): a served
// domain is final or, by its smtpd.recipient_class, relay; any other one
// is external and matches only rules without the condition.
const (
	destExternal = ""
	destFinal    = "final"
	destRelay    = "relay"
)

func (c *relayRule) reaches(dest string) bool {
	return len(c.destinations) == 0 || dest != destExternal && slices.Contains(c.destinations, dest)
}

// applies reports whether a relay rule runs for a recipient; static
// skips external entries.
func (c *relayRule) applies(f sessionFacts, dest string, static bool) bool {
	return within(c.listeners, f.listener) && (!c.authenticated || f.account != "") && (!c.certVerified || f.certVerified) && c.reaches(dest) && inPrefixes(c.clients, f.client) && certIn(c.certs, f.certFP) && (c.partner == "" || c.partner == f.partner) && (!static || c.ext == nil)
}

// mail decides MAIL FROM: rules in order, observe rules only log, the
// default applies at the normal end of the list.
func (r *rules) mail(ctx context.Context, f sessionFacts, sender string, options []string) smtp.Reply {
	var added []string

	rp := r.mailList(r.withBudget(ctx, "mail_from"), f, sender, options, &added)
	if rp.Code == 0 {
		f.prepend.stage(added)
	}

	return rp
}

func (r *rules) mailList(ctx context.Context, f sessionFacts, sender string, options []string, added *[]string) smtp.Reply {
	// A Lua permit ends the list for the later Lua rules only: the
	// static rules behind it still apply, so a script cannot bypass
	// submission checks or empty reverse-path rules (ARCHITECTURE "inbound.mail_from").
	luaPermitted := false

	// defer_if_permit and defer_if_reject of a policy service.
	var cond condDefer

	for i := range r.mailRules {
		c := &r.mailRules[i]
		if !c.applies(f, sender, luaPermitted) {
			continue
		}

		action := r.mailAction(ctx, c, f, sender, options)
		noteRule(ctx, "mail_from", c.id, kindOf(c.ext, c.use), sender, heard(c.ext, c.mode, action, action), c.mode == "observe")

		if r.prepended(c.id, c.mode, action, added) || action == "continue" || cond.note(action) {
			continue
		}

		if c.mode == "observe" {
			r.log.Info("mail rule observed", "rule", c.id, "index", i, "listener", f.listener, "form", f.formName(), "intended", action)

			continue
		}

		switch {
		case action == "permit" && c.lua:
			luaPermitted = true
		case action == "permit":
			return cond.reply(r.requiredAfter(ctx, i+1, f, sender))
		default:
			return mailReply(cond.final(action))
		}
	}

	if r.mailOK || luaPermitted {
		noteRule(ctx, "mail_from", "", "default", sender, "permit", false)

		return cond.reply(smtp.Reply{})
	}

	noteRule(ctx, "mail_from", "", "default", sender, "reject", false)

	return mailReply(cond.final("reject"))
}

// mailStatic decides a sender an envelope change set with the static
// MAIL rules only (M3.4 WP-9b): external entries (Lua, MTA hooks, policy
// services, Nauthilus, Milter) are not called again; sender
// authorization, access maps and fixed actions apply in order.
func (r *rules) mailStatic(ctx context.Context, f sessionFacts, sender string) smtp.Reply {
	for i := range r.mailRules {
		c := &r.mailRules[i]
		if c.ext != nil || !c.matches(f, sender) {
			continue
		}

		action := r.mailAction(ctx, c, f, sender, nil)
		noteRule(ctx, "mail_from", c.id, kindOf(nil, c.use), sender, action, c.mode == "observe")

		if goesOn(action) || action == "continue" || c.mode == "observe" {
			continue
		}

		if action == "permit" {
			return r.requiredAfter(ctx, i+1, f, sender)
		}

		return mailReply(action)
	}

	if r.mailOK {
		return smtp.Reply{}
	}

	return replySenderDenied
}

// mailReply is the reply to a terminal MAIL result other than permit.
func mailReply(action string) smtp.Reply {
	switch action {
	case "defer", "error":
		return replySenderDefer
	case "disconnect":
		return replyDisconnect
	case actionUnknownDomain:
		return replyUnknownSenderDomain
	default:
		return replySenderDenied
	}
}

// applies reports whether a MAIL rule runs: its condition matches, a
// Lua rule after a Lua permit is skipped, and a hook scanner or a policy
// decides the sender the client sent; the canonical form is checked by the rules
// again, not sent to the scanner a second time.
func (c *mailRule) applies(f sessionFacts, sender string, luaPermitted bool) bool {
	return c.matches(f, sender) && (!c.lua || !luaPermitted) && (!c.once || f.form == "")
}

// mailAction is one MAIL rule's result.
func (r *rules) mailAction(ctx context.Context, c *mailRule, f sessionFacts, sender string, options []string) string {
	switch {
	case c.ext != nil:
		return r.entryAction(ctx, c.ext, c.mode, c.id, f, extRequest{stage: "mail_from", sender: sender, options: options})
	case c.use == "sender_login":
		return r.senderLogin(ctx, c, f, sender)
	case c.use == "access_map":
		return r.accessCheck(ctx, f, c.id, c.mapName, c.access, accessKeys(sender))
	case c.use == "unlisted_sender":
		return r.unlistedSender(ctx, f, sender)
	case c.use == "unknown_sender_domain":
		ctx, cancel := r.budgetOf(ctx, "mail_from").within(ctx)
		defer cancel()

		return r.dnsCheck(ctx, c.use, f, sender)
	default:
		return c.action
	}
}

// requiredAfter applies the enforced sender_login checks behind an
// earlier permit and logs the observed ones: they are required validation at MAIL even where the
// permit skips their list position (ARCHITECTURE "Static rule coverage
// and precedence").
func (r *rules) requiredAfter(ctx context.Context, from int, f sessionFacts, sender string) smtp.Reply {
	for i := from; i < len(r.mailRules); i++ {
		c := &r.mailRules[i]
		if c.use != "sender_login" || !c.matches(f, sender) {
			continue
		}

		action := r.senderLogin(ctx, c, f, sender)
		noteRule(ctx, "mail_from", c.id, c.use, sender, action, c.mode == "observe")

		if c.mode == "observe" {
			if action != "continue" {
				r.log.Info("mail rule observed", "rule", c.id, "index", i, "listener", f.listener, "form", f.formName(), "intended", action)
			}

			continue
		}

		switch action {
		case "continue":
		case "defer", "error":
			return replySenderDefer
		default:
			return replySenderDenied
		}
	}

	return smtp.Reply{}
}

func (c *mailRule) matches(f sessionFacts, sender string) bool {
	if !within(c.listeners, f.listener) || !within(c.ingress, f.ingress) || (c.authenticated && f.account == "") || !inPrefixes(c.clients, f.client) || notIn(c.notClients, f.client) {
		return false
	}

	return c.senderMatches(sender)
}

// senderMatches checks the sender conditions; the null reverse-path
// matches no address or domain condition.
func (c *mailRule) senderMatches(sender string) bool {
	switch {
	case c.null && sender != "", c.notNull && sender == "",
		len(c.addresses) > 0 && (sender == "" || !slices.Contains(c.addresses, foldDomain(sender))),
		sender != "" && slices.Contains(c.notAddresses, foldDomain(sender)):
		return false
	}

	return len(c.domains) == 0 || (sender != "" && slices.Contains(c.domains, domainOf(sender)))
}

// senderLogin requires a positive mapping of the envelope sender to the
// session's account (ARCHITECTURE "Optional sender authorization at
// submission"): a listed account continues; an unknown address or an
// unlisted account rejects; a missing account, a failed lookup, an empty
// value or an invalid element defers (docs/lookup.md).
func (r *rules) senderLogin(ctx context.Context, c *mailRule, f sessionFacts, sender string) string {
	if f.account == "" {
		return "defer"
	}

	ctx, cancel := listBound(ctx)
	defer cancel()

	at := strings.LastIndexByte(sender, '@')
	if at <= 0 {
		return "reject"
	}

	key := config.SenderKey(sender[:at], sender[at+1:])

	// Every source sees the same normalized key, so changing the source
	// never changes the decision.
	if c.checker != nil {
		return r.checkSender(ctx, c, f.account, key)
	}

	res := c.logins.Lookup(ctx, key)

	switch {
	case res.Kind == lookup.Miss:
		return "reject"
	case res.Failed():
		r.lookupFailed(c.id, c.mapName, res)

		return "error"
	case res.Empty():
		r.lookupFailed(c.id, c.mapName, lookup.Result{Kind: lookup.Contract, Detail: "empty value"})

		return "error"
	}

	items := res.Items()
	for _, a := range items {
		if !queuewire.ValidAccount(a) {
			r.lookupFailed(c.id, c.mapName, lookup.Result{Kind: lookup.Contract, Detail: "invalid account ID in the value"})

			return "error"
		}
	}

	if slices.Contains(items, f.account) {
		return "continue"
	}

	return "reject"
}

// checkSender asks SenderService: only ALLOWED continues, DENIED and
// UNLISTED reject, an error defers.
func (r *rules) checkSender(ctx context.Context, c *mailRule, account, sender string) string {
	v, res := c.checker.CheckSender(ctx, account, sender)

	switch {
	case res.Failed():
		r.lookupFailed(c.id, c.mapName, res)

		return "error"
	case v == lookup.SenderAllowed:
		return "continue"
	default:
		return "reject"
	}
}

// lookupFailed logs a failed lookup without key or value; configuration
// and permission errors log at error level as an alarm.
func (r *rules) lookupFailed(rule, mapName string, res lookup.Result) {
	level := slog.LevelWarn
	if res.Alarm() {
		level = slog.LevelError
	}

	r.log.Log(context.Background(), level, "lookup failed", "rule", rule, "map", mapName, "kind", res.Kind.String(), "detail", res.Detail)
}

// luaExtMode is a rule's Lua entry and mode: the binding's mode, or the
// rule's without a Lua reference.
func luaExtMode(ref, mode string, lk *lookups) (*extEntry, string) {
	e, m := luaExt(ref, lk)

	switch {
	case e != nil:
		return e, m
	case ref != "":
		// Validation makes this unreachable; a rule without its runtime
		// defers rather than refusing.
		return &extEntry{ext: luaUnavailable{}, onError: "defer"}, mode
	default:
		return nil, mode
	}
}

// luaUnavailable is a Lua entry whose runtime is missing.
type luaUnavailable struct{}

func (luaUnavailable) kind() string       { return "lua" }
func (luaUnavailable) needsContent() bool { return false }

func (luaUnavailable) call(context.Context, extRequest) (extResult, error) {
	return extResult{}, errLuaUnavailable
}

var errLuaUnavailable = errors.New("lua: runtime unavailable")

// destinationOf is the destination class of a recipient, as
// smtpd.destination_in names it.
func destinationOf(final bool) string {
	if final {
		return "final"
	}

	return "relay"
}

// entryAction runs an external entry of a list without its own adapter
// plumbing (MAIL FROM, relay, end of headers): enforced within the stage
// budget, observed on the observation queue, which always continues.
func (r *rules) entryAction(ctx context.Context, e *extEntry, mode, id string, f sessionFacts, req extRequest) string {
	req = r.requestFacts(f, req)
	b := r.budgetOf(ctx, req.stage)

	if mode == "observe" {
		// The header section is content: an observed end-of-headers
		// entry runs on the session with its own budget instead of the
		// queue, which never carries content.
		if e.inline() || req.stage == "end_of_headers" {
			e.observeInline(ctx, b, r.log, id, req)
		} else {
			r.obs.observe(r.log, id, e, req)
		}

		return "continue"
	}

	ctx, cancel := b.within(ctx)
	defer cancel()

	return e.run(ctx, r.log, id, req).action
}

// requestFacts fills the request's view of the session: the stage facts,
// the sender a MAIL rule decides, the login an AUTH call decides.
func (r *rules) requestFacts(f sessionFacts, req extRequest) extRequest {
	if f.stage != nil {
		req.facts = f.stage()
	} else {
		req.facts = stageFacts{sessionFacts: f}
	}

	if req.stage == "mail_from" {
		// MAIL rules see the sender they decide, in the form they check, and
		// nothing of the transaction before.
		req.facts.inMail, req.facts.sender, req.facts.effSender = true, req.sender, ""
		req.facts.rcpts, req.facts.recipients = 0, nil
	}

	if n := req.native; n != nil {
		req.facts.inMail, req.facts.sender, req.facts.effSender, req.facts.recipients = true, n.sender, "", n.rcpts
	}

	if req.authAccount != "" {
		req.facts.account, req.facts.mech = req.authAccount, req.authMech
	}

	if req.uncharged {
		req.facts.lua = nil
	}

	return req
}
