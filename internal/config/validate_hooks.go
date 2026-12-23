package config

import (
	"net/netip"
	"net/url"
	"reflect"
	"regexp"
	"slices"
	"strings"
)

// hookLabel is the label syntax of draft-03 §4.1.
var hookLabel = regexp.MustCompile(`^[A-Za-z0-9_:-]{1,64}$`)

// HookLabel is the label a registration sends: hooks.label, or the
// entry name.
func HookLabel(name string, h HookRegistration) string {
	if h.Label != "" {
		return h.Label
	}

	return name
}

// validateHookEntry checks an smtpd.mta_hook_ref: the list must serve an
// inbound stage that the registration subscribes to.
func validateHookEntry(in Instance, ref, stage string, p Path, fail func(Code, Path, string, ...Source)) {
	if ref == "" {
		return
	}

	h, ok := in.HookRegistrations[ref]
	if !ok {
		return // validateEntry reported it
	}

	if stage == "" {
		fail(CodeConflict, p.Child("smtpd.mta_hook_ref"), "MTA hooks in smtpd.connect_rules (connect), smtpd.helo_rules (ehlo), smtpd.mail_from_rules (mail), smtpd.rcpt_rules (rcpt) or smtpd.end_of_message_rules (data)")

		return
	}

	for _, s := range h.Subscriptions {
		if slices.Contains(s.Stages, stage) {
			return
		}
	}

	fail(CodeConflict, p.Child("smtpd.mta_hook_ref"), "a registration with a subscription for the "+stage+" stage")
}

// hookProperties are the property paths SwitchPost fills at inbound
// stages (draft-03 §5.2); a path below one of them is accepted.
var hookProperties = []string{"/session", "/envelope", "/message", "/rawMessage", "/ext", "/traceId", "/capabilities", "/senderAuth", "/queue"}

// hookGrantable are the grant paths whose changes SwitchPost carries
// out; changes elsewhere are refused at load rather than dropped.
var hookGrantable = []string{"/action", "/response", "/ext", "/traceId"}

// validateHookRegistration checks one registration.
func validateHookRegistration(name string, h HookRegistration, p Path, profiles map[string]TLSProfile, fail func(Code, Path, string, ...Source)) {
	if !hookLabel.MatchString(HookLabel(name, h)) || HookLabel(name, h) == "mta" {
		fail(CodeInvalidValue, p.Child("hooks.label"), "letters, digits, _, : and -, at most 64, and not mta (draft-03 §4.1); the entry name when unset")
	}

	switch {
	case (h.RegistrationURL == "") == (h.DiscoveryURL == ""):
		fail(CodeConflict, p.Child("hooks.registration_url"), "exactly one of hooks.registration_url and hooks.discovery_url")
	case h.RegistrationURL != "":
		checkHookURL(h, h.RegistrationURL, p, "hooks.registration_url", fail)
	default:
		checkHookURL(h, h.DiscoveryURL, p, "hooks.discovery_url", fail)
	}

	if h.Serialization == "auto" && h.DiscoveryURL == "" {
		fail(CodeConflict, p.Child("hooks.serialization"), "json or cbor with hooks.registration_url: only a discovery document names what the scanner supports")
	}

	if h.HTTP3 && h.LoopbackPlaintext {
		fail(CodeConflict, p.Child("hooks.http3"), "https: HTTP/3 has no plaintext form")
	}

	if h.WorkingSetBytes < 6*h.MaxMessageBytes {
		fail(CodeConflict, p.Child("hooks.working_set_bytes"), "at least six times hooks.max_message_bytes, what one such message takes")
	}

	if h.RenewBefore >= h.TTL {
		fail(CodeConflict, p.Child("hooks.renew_before"), "shorter than hooks.registration_ttl")
	}

	if !h.Bearer.IsSet() && len(profiles[string(h.TLSProfile)].Certificates) == 0 {
		fail(CodeRequired, p.Child("hooks.bearer"), "a bearer token or a TLS client certificate: requests are always authenticated (draft-03 §4.3)")
	}

	validateOrigins(h.Origins, p.Child("hooks.origins"), fail)

	for i, s := range h.Subscriptions {
		validateHookSub(s, p.Child("hooks.subscriptions").Index(i), fail)
	}
}

func validateOrigins(origins []string, p Path, fail func(Code, Path, string, ...Source)) {
	for i, o := range origins {
		if u, err := url.Parse(o); err != nil || u.Host == "" || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.User != nil || u.Fragment != "" {
			fail(CodeInvalidValue, p.Index(i), "an origin: scheme, host and optional port, without a path (draft-03 §4.2)")
		}
	}
}

// validateHookUse refuses a subscribed inbound stage that no list of the
// instance calls the registration at: the scanner would never be asked,
// whatever its onFailure says.
func validateHookUse(in Instance, name string, h HookRegistration, p Path, fail func(Code, Path, string, ...Source)) {
	used := map[string]bool{}

	for stage, rules := range map[string][]StageRule{"connect": in.ConnectRules, "ehlo": in.HeloRules, "data": in.EndOfMessageRules} {
		used[stage] = slices.ContainsFunc(rules, func(r StageRule) bool { return r.HookRef == name })
	}

	used["rcpt"] = slices.ContainsFunc(in.RcptRules, func(r RcptRule) bool { return r.HookRef == name })
	used["mail"] = slices.ContainsFunc(in.MailFromRules, func(r MailFromRule) bool { return r.HookRef == name })

	for i, s := range h.Subscriptions {
		for j, st := range s.Stages {
			if u, inbound := used[st]; inbound && !u {
				fail(CodeConflict, p.Child("hooks.subscriptions").Index(i).Child("hooks.stages").Index(j),
					"a stage whose list names this registration with smtpd.mta_hook_ref; otherwise the scanner is never called")
			}
		}
	}
}

func checkHookURL(h HookRegistration, s string, rp Path, key string, fail func(Code, Path, string, ...Source)) {
	p := rp.Child(key)

	u, err := url.Parse(s)
	if err != nil || u.User != nil || u.Fragment != "" || u.Host == "" {
		fail(CodeInvalidValue, p, "an absolute URL without user information or fragment")

		return
	}

	switch u.Scheme {
	case "https":
		if h.TLSProfile == "" {
			fail(CodeRequired, rp.Child("hooks.tls_profile_ref"), "the TLS profile that verifies the scanner")
		}
	case "http":
		a, err := netip.ParseAddr(u.Hostname())
		if !h.LoopbackPlaintext || err != nil || !a.IsLoopback() {
			fail(CodeInvalidValue, p, "https, or http to a loopback address with hooks.loopback_plaintext (draft-03 §7.1)")
		}
	default:
		fail(CodeInvalidValue, p, "an https URL")
	}
}

func validateHookSub(s HookSub, p Path, fail func(Code, Path, string, ...Source)) {
	for i, st := range s.Stages {
		if slices.Contains(s.Stages[:i], st) {
			fail(CodeConflict, p.Child("hooks.stages").Index(i), "each stage once")
		}
	}

	for i, prop := range s.Properties {
		pp := p.Child("hooks.properties").Index(i)

		if !validPointer(prop) {
			fail(CodeInvalidValue, pp, "a JSON pointer such as /envelope (RFC 6901)")

			continue
		}

		if !below(prop, hookProperties) && !slices.ContainsFunc(s.Stages, outboundStage) {
			fail(CodeValueNotImplemented, pp, "one of "+strings.Join(hookProperties, ", ")+" or a path below one; other properties are not provided yet")
		}
	}

	for i, g := range s.Grants {
		validateHookGrant(s, g, p.Child("hooks.grants").Index(i), fail)
	}

	validateHookFilter(s, p, fail)

	if slices.ContainsFunc(s.Stages, outboundStage) {
		validateOutboundSub(s, p, fail)
	}
}

// validateHookFilter checks the filter with every filter below an operator.
func validateHookFilter(s HookSub, p Path, fail func(Code, Path, string, ...Source)) {
	fp := p.Child("hooks.filter")
	f := s.Filter

	hookOperator(f.Operator, len(f.Conditions), f.HookCondition, fp, fail)
	validateHookCondition(s, f.HookCondition, fp, fail)

	empty := func(v any, p Path) {
		if reflect.ValueOf(v).IsZero() {
			fail(CodeRequired, p, "a condition or an operator")
		}
	}

	for i, g := range f.Conditions {
		gp := fp.Child("hooks.conditions").Index(i)

		empty(g, gp)

		hookOperator(g.Operator, len(g.Conditions), g.HookCondition, gp, fail)
		validateHookCondition(s, g.HookCondition, gp, fail)

		for j, n := range g.Conditions {
			np := gp.Child("hooks.conditions").Index(j)

			empty(n, np)

			hookOperator(n.Operator, len(n.Conditions), n.HookCondition, np, fail)
			validateHookCondition(s, n.HookCondition, np, fail)

			for k, c := range n.Conditions {
				empty(c, np.Child("hooks.conditions").Index(k))
				validateHookCondition(s, c, np.Child("hooks.conditions").Index(k), fail)
			}
		}
	}
}

// hookOperator: an operator has conditions below it and none of its own.
func hookOperator(op string, below int, c HookCondition, p Path, fail func(Code, Path, string, ...Source)) {
	switch {
	case (op == "") != (below == 0):
		fail(CodeConflict, p.Child("hooks.operator"), "hooks.operator together with hooks.conditions (RFC 8620 §5.5)")
	case op != "" && !reflect.ValueOf(c).IsZero():
		fail(CodeConflict, p.Child("hooks.operator"), "an operator or conditions at one level, not both: put the conditions below hooks.conditions")
	}
}

func validateHookCondition(s HookSub, f HookCondition, p Path, fail func(Code, Path, string, ...Source)) {
	at := func(stages ...string) bool {
		return slices.ContainsFunc(s.Stages, func(st string) bool { return outboundStage(st) || slices.Contains(stages, st) })
	}

	if f.AuthLogin != "" && f.Authenticated == "absent" {
		fail(CodeConflict, p.Child("hooks.auth_login"), "hooks.auth_login needs an authenticated session")
	}

	if f.TLS != "" && slices.Contains(s.Stages, "connect") {
		fail(CodeConflict, p.Child("hooks.tls"), "no TLS condition at the connect stage: it runs before any TLS handshake, implicit TLS included")
	}

	if f.EnvelopeFrom != "" && !at("mail", "rcpt", "data") {
		fail(CodeConflict, p, "an envelope sender condition at the mail, rcpt, data or an outbound stage: the envelope is unknown before MAIL")
	}

	if f.EnvelopeTo != "" && !at("rcpt", "data") {
		fail(CodeConflict, p, "an envelope recipient condition at the rcpt, data or an outbound stage: no recipient is known before RCPT")
	}

	validateMessageCondition(s, f, p, fail)
}

// validateMessageCondition checks the Email conditions.
func validateMessageCondition(s HookSub, f HookCondition, p Path, fail func(Code, Path, string, ...Source)) {
	if f.message() && !slices.ContainsFunc(s.Stages, messageStage) {
		fail(CodeConflict, p, "a condition on the message at the data, transmit or dsn stage: elsewhere there is no message to look into")
	}

	if f.MaxSize > 0 && f.MaxSize <= f.MinSize {
		fail(CodeConflict, p.Child("hooks.max_size"), "above hooks.min_size: the size is at least the one and below the other (RFC 8621 §4.4.1)")
	}

	if len(f.Header) > 0 && !validFieldName(f.Header[0]) {
		fail(CodeInvalidValue, p.Child("hooks.header").Index(0), "a header field name, then perhaps text its value contains")
	}
}

// session reports a condition on the session anywhere in the filter.
func (f HookFilter) session() bool {
	on := func(c HookCondition) bool {
		return c.ClientIP != "" || c.ServerPort != 0 || c.TLS != "" || c.Authenticated != "" || c.AuthLogin != ""
	}

	return on(f.HookCondition) || slices.ContainsFunc(f.Conditions, func(g HookFilterGroup) bool {
		return on(g.HookCondition) || slices.ContainsFunc(g.Conditions, func(n HookFilterInner) bool { return on(n.HookCondition) || slices.ContainsFunc(n.Conditions, on) })
	})
}

// message reports a condition that looks into the message.
func (c HookCondition) message() bool {
	c.EnvelopeFrom, c.EnvelopeTo, c.ClientIP, c.ServerPort, c.TLS, c.Authenticated, c.AuthLogin = "", "", "", 0, "", "", ""

	return !reflect.ValueOf(c).IsZero()
}

// messageStage reports a stage whose request describes a message.
func messageStage(st string) bool { return st == "data" || st == "transmit" || st == "dsn" }

func validFieldName(n string) bool {
	return n != "" && !strings.ContainsFunc(n, func(r rune) bool { return r < 33 || r > 126 || r == ':' })
}

// outboundStage reports a stage that deliver runs (draft-03 §2.3).
func outboundStage(st string) bool {
	return st == "route" || st == "transmit" || st == "delivery" || st == "dsn"
}

// outboundProperties are the properties deliver fills; the session is
// not kept with a queued message.
var outboundProperties = []string{"/queue", "/envelope", "/ext", "/traceId"}

// outboundGrants are the recipient members whose changes deliver carries
// out, the route by name since M3.4 WP-9a and the delay notice schedule
// since M3.5 WP-7. Direct route fields are not; a grant covering them is
// refused rather than dropped.
var outboundGrants = []string{"/envelope/to/*/status", "/envelope/to/*/response", "/envelope/to/*/nextAttemptAt", "/envelope/to/*/nextDsnAt", routeNameGrant, "/envelope/to/*/route/nextHop", "/envelope/to/*/route/port", "/envelope/to/*/route/mxLookup", "/envelope/to/*/route/sourceIp", routeTLSGrant, "/ext", "/traceId"}

// validateDSNGrant checks a grant of a dsn subscription: the dsn stage
// stands alone, since a report passes no other outbound stage. There a report's
// recipient may only be discarded (draft-03 §6.5 Table 5; M3.5 WP-7b), and its
// message changed as at transmit (§6.7).
func validateDSNGrant(s HookSub, g HookGrant, gp Path, fail func(Code, Path, string, ...Source)) {
	switch {
	case len(s.Stages) != 1:
		fail(CodeConflict, gp.Child("hooks.path"), "a dsn grant in a subscription for the dsn stage only: a generated report passes no other outbound stage")
	case below(g.Path, []string{"/ext", "/traceId"}) || contentGrant(g.Path):
	case g.Path != "/envelope/to/*/status":
		fail(CodeConflict, gp.Child("hooks.path"), "/envelope/to/*/status, the message, /ext or /traceId at the dsn stage")
	case len(g.Values) != 1 || g.Values[0] != "discarded":
		fail(CodeInvalidValue, gp.Child("hooks.values"), "[discarded]: the only status change at the dsn stage (draft-03 §6.5)")
	}
}

// outsideTransaction reports a stage without a sender or recipients.
func outsideTransaction(st string) bool { return st != "mail" && st != "rcpt" && st != "data" }

// contentGrant reports a change of the message.
func contentGrant(path string) bool { return path == "/message" || below(path, contentGrants) }

// validateOutboundSub checks a subscription with an outbound stage. Its
// stages must all be outbound: deliver and receive register separately.
func validateOutboundSub(s HookSub, p Path, fail func(Code, Path, string, ...Source)) {
	if !slices.ContainsFunc(s.Stages, outboundStage) || slices.ContainsFunc(s.Stages, func(st string) bool { return !outboundStage(st) }) {
		fail(CodeConflict, p.Child("hooks.stages"), "inbound and outbound stages in separate registrations: receive and deliver register each on its own")
	}

	if s.Filter.session() {
		fail(CodeConflict, p.Child("hooks.filter"), "no session conditions at outbound stages: the session is not kept with a queued message")
	}

	for i, prop := range s.Properties {
		if below(prop, []string{"/message", "/rawMessage"}) {
			if !slices.ContainsFunc(s.Stages, messageStage) {
				fail(CodeConflict, p.Child("hooks.properties").Index(i), "the message at the transmit or dsn stage only")
			}

			continue
		}

		if validPointer(prop) && !below(prop, outboundProperties) {
			fail(CodeValueNotImplemented, p.Child("hooks.properties").Index(i), "/queue, /envelope, /ext or /traceId or a path below one at outbound stages")
		}
	}

	for i, g := range s.Grants {
		validateOutboundGrant(s, g, p.Child("hooks.grants").Index(i), fail)
	}
}

// validateOutboundGrant checks one grant of an outbound subscription. A
// status grant names its statuses, so discarding (which suppresses the
// report) is never granted by default (ARCHITECTURE "Control
// suppression").
func validateOutboundGrant(s HookSub, g HookGrant, gp Path, fail func(Code, Path, string, ...Source)) {
	if slices.Contains(s.Stages, "dsn") {
		validateDSNGrant(s, g, gp, fail)

		return
	}

	switch {
	case contentGrant(g.Path):
		only(s, "transmit", gp, fail)
	case (g.Path == "/envelope/to/*/nextAttemptAt" || g.Path == "/envelope/to/*/nextDsnAt") && slices.Contains(s.Stages, "transmit"):
		fail(CodeConflict, gp.Child("hooks.path"), "a schedule grant in a subscription for route or delivery only (draft-03 §6.5)")
	case !below(g.Path, outboundGrants):
		fail(CodeValueNotImplemented, gp.Child("hooks.path"), strings.Join(outboundGrants, ", ")+" or a path below one at outbound stages")
	}

	if g.Path != "/envelope/to/*/status" {
		return
	}

	if len(g.Values) == 0 {
		fail(CodeRequired, gp.Child("hooks.values"), "the statuses the scanner may set: deferred, failed and, explicitly, discarded")
	}

	for j, v := range g.Values {
		if v != "deferred" && v != "failed" && v != "discarded" {
			fail(CodeInvalidValue, gp.Child("hooks.values").Index(j), "deferred, failed or discarded (draft-03 §6.5)")
		}
	}
}

// validateOutboundHooks checks smtp.outbound_hooks: each a registration
// of the instance with an outbound stage, listed once; a registration
// with an outbound stage must be listed, or it is never called.
func validateOutboundHooks(in Instance, ip Path, fail func(Code, Path, string, ...Source)) {
	lp := ip.Child("smtp.outbound_hooks")

	for i, name := range in.OutboundHooks {
		h, ok := in.HookRegistrations[name]

		switch {
		case slices.Contains(in.OutboundHooks[:i], name):
			fail(CodeConflict, lp.Index(i), "each registration once")
		case !ok:
			fail(CodeUnknownReference, lp.Index(i), "the name of a hooks.registrations entry of this instance")
		case !subscribesOutbound(h):
			fail(CodeConflict, lp.Index(i), "a registration with a subscription for route, transmit or delivery")
		}
	}

	for name, h := range in.HookRegistrations {
		if !subscribesOutbound(h) {
			continue
		}

		sp := ip.Child("hooks.registrations").Child(name).Child("hooks.subscriptions")

		if !slices.Contains(in.OutboundHooks, name) {
			fail(CodeConflict, sp, "a registration named in smtp.outbound_hooks; otherwise the scanner is never called")
		}

		// Receive and deliver each register the whole registration, so
		// one with both kinds would be registered twice.
		for i, sub := range h.Subscriptions {
			if !slices.ContainsFunc(sub.Stages, outboundStage) {
				fail(CodeConflict, sp.Index(i).Child("hooks.stages"), "inbound and outbound stages in separate registrations")
			}
		}
	}
}

func subscribesOutbound(h HookRegistration) bool {
	return slices.ContainsFunc(h.Subscriptions, func(s HookSub) bool { return slices.ContainsFunc(s.Stages, outboundStage) })
}

func validateHookGrant(s HookSub, g HookGrant, p Path, fail func(Code, Path, string, ...Source)) {
	if !validPointer(g.Path) || strings.Contains(strings.ReplaceAll(g.Path, "/*", ""), "*") {
		fail(CodeInvalidValue, p.Child("hooks.path"), "a JSON pointer; * only as a whole segment (draft-03 §4.1.2)")

		return
	}

	validateGrantPath(s, g, p, fail)

	if g.Path == "/action" {
		validateActionValues(s, g.Values, p.Child("hooks.values"), fail)
	}

	if g.Relax && g.Path != routeTLSGrant && (g.Path != "/action" || slices.ContainsFunc(s.Stages, outsideTransaction)) {
		fail(CodeConflict, p.Child("hooks.relax"), "on /action in a subscription for mail, rcpt or data only, where a quarantine is all there is to relax, or on "+routeTLSGrant)
	}

	validateDelayGrant(s, g, p, fail)
}

// contentGrants are the changes of the message (draft-03 §5.5); the other
// members of /message follow from them.
var contentGrants = []string{"/message/headers", "/message/bodyValues", "/message/bodyStructure", "/rawMessage"}

// discardGrant lets a scanner discard an accepted recipient at data (M13.2):
// no report follows, so the grant names it, as at the outbound stages.
const discardGrant = "/envelope/to/*/status"

// validateGrantPath checks that an inbound grant names what receive carries
// out at the subscription's stages.
func validateGrantPath(s HookSub, g HookGrant, p Path, fail func(Code, Path, string, ...Source)) {
	content := contentGrant(g.Path)
	// Envelope changes at data (M3.4 WP-9c): a new outbound sender and
	// added recipients, resolved again like a Lua change.
	envelope := slices.Contains([]string{"/envelope/from/address", "/envelope/to/*", "/envelope/to/*/address", discardGrant}, g.Path)

	switch {
	case slices.ContainsFunc(s.Stages, outboundStage):
		// validateOutboundSub checks outbound grants.
	case content:
		only(s, "data", p, fail)
	case envelope && slices.ContainsFunc(s.Stages, outsideTransaction):
		fail(CodeConflict, p.Child("hooks.path"), "an envelope grant in a subscription for mail, rcpt or data only")
	case g.Path == discardGrant && (len(g.Values) != 1 || g.Values[0] != "discarded"):
		fail(CodeInvalidValue, p.Child("hooks.values"), "[discarded]: the only status change at data (draft-03 §6.5)")
	case below(g.Path, []string{"/capabilities"}):
		only(s, "ehlo", p, fail)
	case !envelope && !below(g.Path, hookGrantable):
		fail(CodeValueNotImplemented, p.Child("hooks.path"), "/action, /response, /ext, "+strings.Join(contentGrants, ", ")+" or a path below one, /message, /capabilities, /envelope/from/address, /envelope/to/*, /envelope/to/*/address or /envelope/to/*/status; other changes are not carried out yet")
	}
}

// only: a grant for one stage stands in a subscription for it alone.
func only(s HookSub, stage string, p Path, fail func(Code, Path, string, ...Source)) {
	if len(s.Stages) != 1 || s.Stages[0] != stage {
		fail(CodeConflict, p.Child("hooks.path"), "this grant in a subscription for the "+stage+" stage only")
	}
}

// validateDelayGrant keeps the reply delay capped: an exact grant on
// /response/delayMs carries the cap, and a broader grant covering it
// needs that exact grant, which takes precedence (§4.1.2, §5.9).
func validateDelayGrant(s HookSub, g HookGrant, p Path, fail func(Code, Path, string, ...Source)) {
	if g.Path == "/response/delayMs" && (g.Max < 0 || g.Max > 60000) {
		fail(CodeRequired, p.Child("hooks.max"), "a delay cap of at most 60000 milliseconds (draft-03 §5.9)")
	}

	if g.Path != "/response/delayMs" && coversPath(g.Path, "/response/delayMs") &&
		!slices.ContainsFunc(s.Grants, func(h HookGrant) bool { return h.Path == "/response/delayMs" }) {
		fail(CodeRequired, p.Child("hooks.path"), "with a grant covering /response/delayMs also a grant on exactly /response/delayMs with hooks.max (0 forbids delays), so the delay stays capped")
	}
}

// validateActionValues allows the actions SwitchPost carries out: quarantine
// and discard where a message exists (M13.1); at rcpt a discard concerns the one
// recipient.
func validateActionValues(s HookSub, values []string, p Path, fail func(Code, Path, string, ...Source)) {
	only := func(stages ...string) bool {
		return !slices.ContainsFunc(s.Stages, func(st string) bool { return !slices.Contains(stages, st) })
	}

	for i, v := range values {
		switch v {
		case "accept", "reject", "disconnect":
		case "quarantine":
			if !only("mail", "rcpt", "data") {
				fail(CodeConflict, p.Index(i), "a subscription for mail, rcpt or data only: elsewhere there is no message to hold")
			}
		case "discard":
			if !only("mail", "rcpt", "data") {
				fail(CodeConflict, p.Index(i), "a subscription for mail, rcpt or data only: elsewhere there is nothing to discard")
			}
		default:
			fail(CodeInvalidValue, p.Index(i), "accept, quarantine, reject, discard or disconnect")
		}
	}
}

// validPointer accepts an RFC 6901 pointer other than the whole document.
func validPointer(s string) bool {
	if !strings.HasPrefix(s, "/") || len(s) < 2 {
		return false
	}

	for i := 0; i < len(s); i++ {
		if s[i] == '~' && (i+1 == len(s) || (s[i+1] != '0' && s[i+1] != '1')) {
			return false
		}
	}

	return true
}

// coversPath reports whether grant path g, with "*" segments, covers the
// literal pointer loc.
func coversPath(g, loc string) bool {
	gs, ls := strings.Split(g, "/"), strings.Split(loc, "/")
	if len(gs) > len(ls) {
		return false
	}

	for i, t := range gs {
		if t != "*" && t != ls[i] {
			return false
		}
	}

	return true
}

// below reports whether path is one of roots or below one.
func below(path string, roots []string) bool {
	return slices.ContainsFunc(roots, func(r string) bool { return path == r || strings.HasPrefix(path, r+"/") })
}
