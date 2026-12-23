package config

import (
	"maps"
	"net"
	"net/netip"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/net/idna"
)

// validatePolicy checks the relay and MAIL FROM rules, the lookup maps
// and the relay host of an instance.
func validatePolicy(in Instance, ip Path, c *Config, fail func(Code, Path, string, ...Source)) {
	checkRoute(c, in.RoutingDefaults.RelayHost, ip.Child("routing.defaults").Child("routing.relayhost_ref"), fail)
	checkRoute(c, c.RoutingDefaults.RelayHost, Path{"routing.defaults", "routing.relayhost_ref"}, fail)

	for _, d := range []struct {
		def RoutingDefaults
		at  Path
	}{{in.RoutingDefaults, ip.Child("routing.defaults")}, {c.RoutingDefaults, Path{"routing.defaults"}}} {
		checkRoute(c, d.def.RelayTransport, d.at.Child("routing.relay_transport_ref"), fail)
		checkRoute(c, d.def.MailboxTransport, d.at.Child("routing.mailbox_transport_ref"), fail)
	}

	// A return route takes only bounces to the addresses srsmail issued,
	// which RCPT validates at their own domain; relayed recipients would
	// reach it unvalidated (M6.1).
	for _, rh := range []struct {
		route Ref
		path  Path
	}{
		{in.RoutingDefaults.RelayHost, ip.Child("routing.defaults").Child("routing.relayhost_ref")},
		{c.RoutingDefaults.RelayHost, Path{"routing.defaults", "routing.relayhost_ref"}},
	} {
		if r := c.Routes[string(rh.route)]; r.Transport == "srsmail" && r.SRSMail.Mode == "return" {
			fail(CodeConflict, rh.path, "a relay host that is no srsmail route in forwarding.mode: return")
		}
	}

	validateRedirectProvider(in, ip, c, fail)

	validateRelayRules(in, ip, c, fail)
	validateCleanupRules(in, ip, fail)

	mp := ip.Child("smtpd.mail_from_rules")

	for i, r := range in.MailFromRules {
		validateMailRule(in, r, mp.Index(i), ip, fail)
	}

	validateRcptRules(in, ip, fail)
	validatePrepared(in, ip, fail)

	for i, d := range in.InboundDomains {
		if d.RecipientsMap != "" {
			validateRecipientsRef(in, d, ip.Child("smtpd.inbound_domains").Index(i).Child("smtpd.recipients_map_ref"), ip, fail)
		}

		validateReturnDomain(in, d, c, ip.Child("smtpd.inbound_domains").Index(i), fail)
	}

	if in.AliasMap != "" {
		validateAliasRef(in, ip, fail)
	}

	validateForwardAny(in, ip, fail)

	// Characters of a dot-atom other than letters, digits and the dot,
	// so that a delimiter never splits a domain or a quoted local part.
	if strings.Trim(in.RecipientDelimiter, "!#$%&'*+-/=?^_`{|}~") != "" {
		fail(CodeInvalidValue, ip.Child("lookup.recipient_delimiter"), "characters of !#$%&'*+-/=?^_`{|}~")
	}

	validateCanonical(in, ip, fail)
	validateBcc(in, ip, fail)
	validateArchive(in, ip, c, fail)

	validateStage(in, in.ConnectRules, ip.Child("smtpd.connect_rules"), "connect", "connect", "connect", fail)
	validateStage(in, in.HeloRules, ip.Child("smtpd.helo_rules"), "helo", "ehlo", "helo", fail)
	validateStage(in, in.BeforeDataRules, ip.Child("smtpd.before_data_rules"), "transaction", "", "before_data", fail)
	validateStage(in, in.EndOfMessageRules, ip.Child("smtpd.end_of_message_rules"), "transaction", "data", "end_of_message", fail)
	validateLua(c, in, ip, fail)

	for name, h := range in.HookRegistrations {
		validateHookRegistration(name, h, ip.Child("hooks.registrations").Child(name), c.TLS, fail)
		validateHookUse(in, name, h, ip.Child("hooks.registrations").Child(name), fail)
	}

	validateOutboundHooks(in, ip, fail)

	for i, r := range in.EndOfHeadersRules {
		validateHeaderRule(in, r, ip.Child("smtpd.end_of_headers_rules").Index(i), ip, fail)
	}

	for i, r := range in.BccRules {
		checkRoute(c, r.Route, ip.Child("bcc.rules").Index(i).Child("bcc.route_ref"), fail)
	}

	validateLookups(in, ip, fail)
}

// validateBcc checks the automatic copy rules: unique IDs, a fixed target
// exactly for source always and a map otherwise, every static target
// inside the rule's allowlist, and no static target on two routes.
func validateBcc(in Instance, ip Path, fail func(Code, Path, string, ...Source)) {
	ids := map[string]bool{}
	routes := map[string]string{} // static target -> route

	for i, r := range in.BccRules {
		rp := ip.Child("bcc.rules").Index(i)

		if ids[r.ID] {
			fail(CodeConflict, rp.Child("bcc.id"), "an ID unique among bcc.rules")
		}

		ids[r.ID] = true

		allowed := func(p Path, target string) { checkBccTarget(r, routes, p, target, fail) }

		switch {
		case r.Source == "always" && (r.Target == "" || r.MapRef != ""):
			fail(CodeRequired, rp.Child("bcc.target"), "bcc.target, and no bcc.map_ref, for source always")
		case r.Source != "always" && (r.MapRef == "" || r.Target != ""):
			fail(CodeRequired, rp.Child("bcc.map_ref"), "bcc.map_ref, and no bcc.target, for source sender or recipient")
		case r.Source == "always":
			allowed(rp.Child("bcc.target"), r.Target)
		default:
			validateBccMap(in, ip, rp, r, allowed, fail)
		}
	}
}

// validateArchive checks the archive profile of bcc rules (ARCHITECTURE
// "Archive copies and role-specific controls", M4.3 WP-2): a recipient
// rule looks up the original recipient and a sender rule the effective
// sender, and the route of an archive rule is dedicated to archive
// copies: no served domain, relay host, route selection or ordinary copy
// rule of any instance uses it, so no visible recipient reaches the
// archive and an archive copy never takes another path.
func validateArchive(in Instance, ip Path, c *Config, fail func(Code, Path, string, ...Source)) {
	for i, r := range in.BccRules {
		rp := ip.Child("bcc.rules").Index(i)

		// An automatic copy carries no redirect marker and is no bounce
		// to an SRS address: srsmail would refuse or move it (M6.1).
		if c.Routes[string(r.Route)].Transport == "srsmail" {
			fail(CodeConflict, rp.Child("bcc.route_ref"), "a route without routing.transport: srsmail for automatic copies")
		}

		if !r.Archive {
			continue
		}

		switch {
		case r.Source == "recipient" && r.Key != "original":
			fail(CodeConflict, rp.Child("bcc.key"), "original for an archive rule on recipients")
		case r.Source == "sender" && r.Key != "canonical":
			fail(CodeConflict, rp.Child("bcc.key"), "canonical for an archive rule on the sender")
		}

		if use := archiveRouteUse(c, string(r.Route)); use != "" {
			fail(CodeConflict, rp.Child("bcc.route_ref"), "a route only archive copies use, not also "+use)
		}

		// A map target's destinations are known only by domain: a served
		// domain among them would stop archiving mail to its users.
		if r.Target == "" {
			if d := servedAmong(c, r.AllowedDomains); d != "" {
				fail(CodeConflict, rp.Child("bcc.allowed_domains"), "archive domains that no instance serves, not "+d)
			}
		}

		// The archive keeps the sealed version: per-hop fields would name
		// the archive target in it.
		if h := c.Routes[string(r.Route)].DeliveryHeaders; h.DeliveredTo || h.XOriginalTo || h.ReturnPath || len(h.Remove) > 0 {
			fail(CodeConflict, rp.Child("bcc.route_ref"), "a route without smtp.delivery_headers for archive copies")
		}
	}
}

// servedAmong returns the first of domains some instance serves.
func servedAmong(c *Config, domains []string) string {
	for _, d := range domains {
		for _, in := range c.Instances {
			for _, id := range in.InboundDomains {
				if DomainKey(id.Domain) == DomainKey(d) {
					return d
				}
			}
		}
	}

	return ""
}

// ArchiveRoutes lists the routes of archive copy rules of every
// instance; validation keeps them dedicated to archive copies.
func ArchiveRoutes(c Config) map[string]bool {
	out := map[string]bool{}

	for _, in := range c.Instances {
		for _, b := range in.BccRules {
			if b.Archive {
				out[string(b.Route)] = true
			}
		}
	}

	return out
}

// archiveRouteUse names a use of route other than by an archive rule.
func archiveRouteUse(c *Config, route string) string {
	if string(c.RoutingDefaults.RelayHost) == route {
		return "routing.defaults"
	}

	for _, name := range sortedKeys(c.Instances) {
		in := c.Instances[name]

		if string(in.RoutingDefaults.RelayHost) == route {
			return "the relay host of " + name
		}

		for _, d := range in.InboundDomains {
			if string(d.Route) == route {
				return "a served domain of " + name
			}
		}

		for _, ch := range in.RouteSelection {
			if string(ch.RouteRef) == route {
				return "the route selection of " + name
			}
		}

		for _, b := range in.BccRules {
			if !b.Archive && string(b.Route) == route {
				return "an ordinary copy rule of " + name
			}
		}
	}

	for _, name := range sortedKeys(c.Routes) {
		if string(c.Routes[name].SRSMail.UnmarkedRoute) == route {
			return "the unmarked route of " + name
		}
	}

	return ""
}

// checkBccTarget checks one static copy target: a mailbox inside the
// rule's allowlist, on one route only.
func checkBccTarget(r BccRule, routes map[string]string, p Path, target string, fail func(Code, Path, string, ...Source)) {
	if !strings.Contains(target, "@") || hasNonASCII(target) || !validAddress(target) {
		fail(CodeInvalidValue, p, "an ASCII mailbox")

		return
	}

	if !slices.Contains(lowerAll(r.AllowedDomains), strings.ToLower(target[strings.LastIndexByte(target, '@')+1:])) {
		fail(CodeConflict, p, "a target inside bcc.allowed_domains")
	}

	key := strings.ToLower(target)
	if prev, ok := routes[key]; ok && prev != string(r.Route) {
		fail(CodeConflict, p, "one route for every copy to "+target)
	}

	routes[key] = string(r.Route)
}

func validateBccMap(in Instance, ip, rp Path, r BccRule, allowed func(Path, string), fail func(Code, Path, string, ...Source)) {
	m, ok := in.Maps[r.MapRef]
	mp := ip.Child("lookup.maps").Child(r.MapRef)

	switch {
	case !ok:
		fail(CodeUnknownReference, rp.Child("bcc.map_ref"), "the name of a lookup.maps entry of this instance")
	case m.ConnectionRef != "" && m.Service != "map":
		fail(CodeConflict, mp.Child("lookup.service"), "map for a bcc map")
	case m.List():
		for _, ref := range knownMembers(in, m) {
			sub := r
			sub.MapRef = ref
			validateBccMap(in, ip, rp, sub, allowed, fail)
		}
	case m.Regexp():
		for i, p := range m.Patterns {
			vp := mp.Child("lookup.patterns").Index(i).Child("lookup.values")
			if len(p.Values) != 1 {
				fail(CodeInvalidValue, vp, "one target mailbox")
			} else if !strings.Contains(p.Values[0], "$") {
				allowed(vp.Index(0), p.Values[0])
			}
		}
	case !m.Dynamic():
		seen := map[string]string{}

		for _, k := range sortedKeys(m.Entries) {
			ep := mp.Child("lookup.entries").Child(k)

			if prev, dup := seen[CanonicalKey(k)]; dup {
				fail(CodeConflict, ep, "a key that differs from "+prev+" after folding the domain")
			}

			seen[CanonicalKey(k)] = k

			if !validMapKey(k) {
				fail(CodeInvalidValue, ep, "a mailbox or @domain")
			}

			if v := m.Entries[k]; len(v) != 1 {
				fail(CodeInvalidValue, ep, "one target mailbox")
			} else {
				allowed(ep.Index(0), v[0])
			}
		}
	}
}

func lowerAll(v []string) []string {
	out := make([]string, len(v))
	for i, s := range v {
		out[i] = strings.ToLower(strings.TrimSuffix(s, "."))
	}

	return out
}

// validateCanonical checks the canonical maps: a class needs a map that
// serves it; static keys are a mailbox or @domain, unique after folding
// the domain; a value is one mailbox or one @domain.
func validateCanonical(in Instance, ip Path, fail func(Code, Path, string, ...Source)) {
	refs := []struct{ key, name string }{
		{"canonical.sender_map_ref", in.CanonicalSenderMap}, {"canonical.recipient_map_ref", in.CanonicalRcptMap}, {"canonical.map_ref", in.CanonicalMap},
	}

	for _, ref := range refs {
		if ref.name != "" {
			validateCanonicalMap(in, ip, ref.key, ref.name, fail)
		}
	}

	for i, c := range in.CanonicalClasses {
		specific := in.CanonicalSenderMap
		if strings.HasSuffix(c, "_recipient") {
			specific = in.CanonicalRcptMap
		}

		if strings.HasPrefix(c, "header_") && !hasSubmission(in) {
			fail(CodeConflict, ip.Child("canonical.classes").Index(i), "a listener with smtpd.protocol submission; header addresses of other mail are not rewritten")
		}

		if specific == "" && in.CanonicalMap == "" {
			fail(CodeRequired, ip.Child("canonical.classes").Index(i), "canonical.map_ref or the class's own map")
		}
	}
}

func hasSubmission(in Instance) bool {
	for _, l := range in.Listeners {
		if l.Protocol == "submission" {
			return true
		}
	}

	return false
}

func validateCanonicalMap(in Instance, ip Path, key, name string, fail func(Code, Path, string, ...Source)) {
	m, ok := in.Maps[name]
	mp := ip.Child("lookup.maps").Child(name)

	switch {
	case !ok:
		fail(CodeUnknownReference, ip.Child(key), "the name of a lookup.maps entry of this instance")
	case m.List():
		for _, ref := range knownMembers(in, m) {
			validateCanonicalMap(in, ip, key, ref, fail)
		}
	case m.ConnectionRef != "" && m.Service != "map":
		fail(CodeConflict, mp.Child("lookup.service"), "map for a canonical map")
	case m.Regexp():
		validatePatternValues(m, mp, true, CanonicalTarget, "one ASCII mailbox or one @domain", fail)
	case !m.Dynamic():
		seen := map[string]string{}

		for _, k := range sortedKeys(m.Entries) {
			ep := mp.Child("lookup.entries").Child(k)
			folded := CanonicalKey(k)

			if prev, dup := seen[folded]; dup {
				fail(CodeConflict, ep, "a key that differs from "+prev+" after folding the domain")
			}

			seen[folded] = k

			if !validMapKey(k) {
				fail(CodeInvalidValue, ep, "a mailbox or @domain")
			}

			if v := m.Entries[k]; len(v) != 1 || !CanonicalTarget(v[0]) {
				fail(CodeInvalidValue, ep, "one ASCII mailbox or one @domain")
			}
		}
	}
}

// CanonicalKey folds the domain of a mailbox or @domain; the local part
// stays exact.
func CanonicalKey(k string) string {
	at := strings.LastIndexByte(k, '@')
	if at < 0 {
		return k
	}

	return k[:at+1] + DomainKey(k[at+1:])
}

// validMapAddress is an address as a static key: ASCII, or an
// internationalized one (RFC 6531) whose domain has an A-label form. Keys
// and queried addresses meet in that form (M10.5).
func validMapAddress(k string) bool {
	at := strings.LastIndexByte(k, '@')
	if at <= 0 {
		return false
	}

	domain := DomainKey(k[at+1:])
	if hasNonASCII(domain) {
		return false
	}

	if !hasNonASCII(k[:at]) {
		return validAddress(k[:at+1] + domain)
	}

	return utf8.ValidString(k) && at <= 64 && len(k) <= 254 && validHostname(domain) &&
		!strings.ContainsFunc(k[:at], func(r rune) bool {
			return unicode.IsControl(r) || unicode.IsSpace(r) || strings.ContainsRune(`"(),:;<>@[\]`, r)
		})
}

// validMapKey is an address or, with its leading @, a domain.
func validMapKey(k string) bool {
	if d, ok := strings.CutPrefix(k, "@"); ok {
		return validMapDomain(d)
	}

	return validMapAddress(k)
}

func validMapDomain(d string) bool { return validHostname(DomainKey(d)) && !hasNonASCII(DomainKey(d)) }

// CanonicalTarget reports whether v is an ASCII mailbox or an @domain.
func CanonicalTarget(v string) bool {
	if hasNonASCII(v) || strings.ContainsFunc(v, func(c rune) bool { return c <= ' ' || c == 0x7f }) {
		return false
	}

	if strings.HasPrefix(v, "@") {
		return validHostname(v[1:])
	}

	return strings.Contains(v, "@") && validAddress(v)
}

// validateAliasRef checks the alias map: address keys unique after
// lower-casing (they are queried like directory keys), each with a
// non-empty list of target addresses, or a map service.
func validateAliasRef(in Instance, ip Path, fail func(Code, Path, string, ...Source)) {
	m, ok := in.Maps[in.AliasMap]
	mp := ip.Child("lookup.maps").Child(in.AliasMap)

	switch {
	case !ok:
		fail(CodeUnknownReference, ip.Child("lookup.alias_map_ref"), "the name of a lookup.maps entry of this instance")
	case m.List():
		for _, ref := range knownMembers(in, m) {
			sub := in
			sub.AliasMap = ref
			validateAliasRef(sub, ip, fail)
		}
	case m.ConnectionRef != "" && m.Service != "map":
		fail(CodeConflict, mp.Child("lookup.service"), "map for an alias map")
	case m.Regexp():
		validatePatternValues(m, mp, false, func(a string) bool { return !hasNonASCII(a) && strings.Contains(a, "@") && validAddress(a) }, "an ASCII target address", fail)
	case !m.Dynamic():
		validateAliasEntries(m, mp, fail)
	}
}

// validateAliasEntries checks static alias entries: ASCII address keys
// unique after lower-casing, each with ASCII target addresses.
func validateAliasEntries(m LookupMap, mp Path, fail func(Code, Path, string, ...Source)) {
	seen := map[string]string{}

	for _, k := range sortedKeys(m.Entries) {
		ep := mp.Child("lookup.entries").Child(k)

		if prev, dup := seen[mailKey(k)]; dup {
			fail(CodeConflict, ep, "a key that differs from "+prev+" after lower-casing")
		}

		seen[mailKey(k)] = k

		if !validMapAddress(k) {
			fail(CodeInvalidValue, ep, "an address such as team@example.org")
		}

		if len(m.Entries[k]) == 0 {
			fail(CodeRequired, ep, "at least one target address")
		}

		for i, a := range m.Entries[k] {
			if hasNonASCII(a) || !strings.Contains(a, "@") || !validAddress(a) {
				fail(CodeInvalidValue, ep.Index(i), "an ASCII target address")
			}
		}
	}
}

// validateLookups checks connections and maps: a map has static entries
// or names a data set of a connection, never both.
func validateLookups(in Instance, ip Path, fail func(Code, Path, string, ...Source)) {
	for _, name := range sortedKeys(in.Connections) {
		cp := ip.Child("lookup.connections").Child(name)
		if c := in.Connections[name]; c.Token.IsSet() && c.Type != "srsmail" {
			fail(CodeConflict, cp.Child("lookup.token"), "lookup.token exactly with lookup.type srsmail")
		}

		validateConnection(in.Connections[name], cp, fail)
	}

	for _, name := range sortedKeys(in.Maps) {
		validateLookupMap(in, in.Maps[name], ip.Child("lookup.maps").Child(name), fail)
	}
}

// validateLookupMap checks one map: static with entries, or a named data
// set of a connection with a service that connection offers.
func validateLookupMap(in Instance, m LookupMap, mp Path, fail func(Code, Path, string, ...Source)) {
	if m.ConnectionRef == "" && m.Service != "map" {
		fail(CodeConflict, mp.Child("lookup.service"), "lookup.service only with a gRPC connection")
	}

	if !m.List() && len(m.MapsRef) > 0 {
		fail(CodeConflict, mp.Child("lookup.maps_ref"), "lookup.maps_ref only with lookup.type list")
	}

	if !m.File() && m.Path != "" {
		fail(CodeConflict, mp.Child("lookup.path"), "lookup.path only with lookup.type lmdb or cdb")
	}

	if m.Regexp() || len(m.Patterns) > 0 {
		validateRegexpMap(m, mp, fail)

		return
	}

	if m.List() {
		validateListMap(in, m, mp, fail)

		return
	}

	if m.File() {
		validateFileMap(m, mp, fail)

		return
	}

	validateKeyedMap(in, m, mp, fail)
}

// validateFileMap checks a map file: a local file and nothing else.
func validateFileMap(m LookupMap, mp Path, fail func(Code, Path, string, ...Source)) {
	switch {
	case m.ConnectionRef != "" || m.Name != "" || len(m.Entries) > 0:
		fail(CodeConflict, mp.Child("lookup.type"), "a map file has only lookup.path")
	case m.Path == "":
		fail(CodeRequired, mp.Child("lookup.path"), "the map file, built with switchpost-map")
	}
}

// validateKeyedMap checks a static map or a data set of a connection.
func validateKeyedMap(in Instance, m LookupMap, mp Path, fail func(Code, Path, string, ...Source)) {
	switch {
	case m.ConnectionRef == "" && m.Name != "":
		fail(CodeConflict, mp.Child("lookup.name"), "lookup.name only with lookup.connection_ref")
	case m.ConnectionRef == "" && len(m.Entries) == 0:
		fail(CodeRequired, mp.Child("lookup.entries"), "the entries of this static map, or lookup.connection_ref")
	case !m.Dynamic():
	case len(m.Entries) > 0:
		fail(CodeConflict, mp.Child("lookup.entries"), "no entries in a map of a connection")
	case m.Name == "":
		fail(CodeRequired, mp.Child("lookup.name"), "the external map name of the connection")
	case strings.ContainsFunc(m.Name, func(r rune) bool { return r <= ' ' || r == 0x7f }):
		fail(CodeInvalidValue, mp.Child("lookup.name"), "a map name without spaces or control characters; the server splits the request at the first space")
	default:
		validateMapConnection(in, m, mp, fail)
	}
}

// validateMapConnection checks that a map's connection exists and
// offers its service.
func validateMapConnection(in Instance, m LookupMap, mp Path, fail func(Code, Path, string, ...Source)) {
	c, ok := in.Connections[m.ConnectionRef]

	switch {
	case !ok:
		fail(CodeUnknownReference, mp.Child("lookup.connection_ref"), "the name of a lookup.connections entry of this instance")
	case c.Type == "socketmap" && m.Service != "map":
		fail(CodeConflict, mp.Child("lookup.service"), "map; a Socketmap connection serves only maps")
	case c.Type == "srsmail" && (m.Service != "map" || m.Name != "srs_return"):
		fail(CodeConflict, mp.Child("lookup.name"), "srs_return with lookup.service map; an srsmail connection serves only that map")
	}
}

// validateRegexpMap checks a regexp map: local, with patterns that
// compile and values, never entries.
func validateRegexpMap(m LookupMap, mp Path, fail func(Code, Path, string, ...Source)) {
	switch {
	case !m.Regexp():
		fail(CodeConflict, mp.Child("lookup.patterns"), "lookup.patterns only with lookup.type regexp")
	case m.ConnectionRef != "" || m.Name != "" || m.Service != "map":
		fail(CodeConflict, mp.Child("lookup.type"), "a local map; regexp maps have no connection")
	case len(m.Entries) > 0:
		fail(CodeConflict, mp.Child("lookup.entries"), "lookup.patterns instead of entries in a regexp map")
	case len(m.Patterns) == 0:
		fail(CodeRequired, mp.Child("lookup.patterns"), "the patterns of this regexp map")
	}

	for i, p := range m.Patterns {
		pp := mp.Child("lookup.patterns").Index(i)
		if _, err := regexp.Compile(p.Expr); err != nil {
			fail(CodeInvalidValue, pp.Child("lookup.pattern"), "an RE2 regular expression")
		}

		switch {
		case len(p.Values) == 0:
			fail(CodeRequired, pp.Child("lookup.values"), "at least one value")
		case slices.Contains(p.Values, ""):
			fail(CodeInvalidValue, pp.Child("lookup.values"), "non-empty values")
		}
	}
}

// validatePatternValues applies a consumer's value check to the values
// of a regexp map that name no submatch; a substituted value is checked
// when it is looked up.
func validatePatternValues(m LookupMap, mp Path, one bool, valid func(string) bool, want string, fail func(Code, Path, string, ...Source)) {
	for i, p := range m.Patterns {
		pp := mp.Child("lookup.patterns").Index(i).Child("lookup.values")
		if one && len(p.Values) != 1 {
			fail(CodeInvalidValue, pp, "exactly one value")

			continue
		}

		for j, v := range p.Values {
			if !strings.Contains(v, "$") && !valid(v) {
				fail(CodeInvalidValue, pp.Index(j), want)
			}
		}
	}
}

// validateListMap checks a list map: local, with 1 to 8 members that
// exist and are no list maps themselves.
func validateListMap(in Instance, m LookupMap, mp Path, fail func(Code, Path, string, ...Source)) {
	switch {
	case m.ConnectionRef != "" || m.Name != "" || m.Service != "map" || len(m.Entries) > 0:
		fail(CodeConflict, mp.Child("lookup.type"), "a list map has only lookup.maps_ref")
	case len(m.MapsRef) == 0:
		fail(CodeRequired, mp.Child("lookup.maps_ref"), "the member maps of this list map")
	}

	for i, ref := range m.MapsRef {
		member, ok := in.Maps[ref]

		switch {
		case !ok:
			fail(CodeUnknownReference, mp.Child("lookup.maps_ref").Index(i), "the name of a lookup.maps entry of this instance")
		case member.List():
			fail(CodeConflict, mp.Child("lookup.maps_ref").Index(i), "a map that is not a list map")
		case member.ConnectionRef != "" && in.Connections[member.ConnectionRef].Type == "srsmail":
			fail(CodeConflict, mp.Child("lookup.maps_ref").Index(i), "a map that is not srsmail's return map, which stands alone")
		case slices.Index(m.MapsRef, ref) != i:
			fail(CodeConflict, mp.Child("lookup.maps_ref").Index(i), "each member once")
		}
	}
}

// refuseList refuses a list map for a consumer that takes one map only.
func refuseList(m LookupMap, mp Path, use string, fail func(Code, Path, string, ...Source)) bool {
	if m.List() {
		fail(CodeValueNotImplemented, mp.Child("lookup.type"), "a single map, not a list map, for "+use)
	}

	return m.List()
}

// knownMembers returns the members of a list map that exist and are no
// list maps; validateListMap reports the others once.
func knownMembers(in Instance, m LookupMap) []string {
	var out []string

	for _, ref := range m.MapsRef {
		if member, ok := in.Maps[ref]; ok && !member.List() {
			out = append(out, ref)
		}
	}

	return out
}

// refuseRegexp refuses a regexp map where a consumer needs exact keys.
func refuseRegexp(m LookupMap, mp Path, use string, fail func(Code, Path, string, ...Source)) bool {
	if m.Regexp() {
		fail(CodeValueNotImplemented, mp.Child("lookup.type"), "a static map or a lookup service; regexp maps are not implemented for "+use)
	}

	return m.Regexp()
}

// validateConnection checks one lookup connection: Socketmap on a Unix
// socket or loopback TCP without TLS, gRPC with complete mutual TLS.
func validateConnection(c LookupConnection, p Path, fail func(Code, Path, string, ...Source)) {
	mp := p.Child("lookup.mtls")
	tlsSet := c.MTLS.ServerName != "" || c.MTLS.CAFile != "" || c.MTLS.Chain.IsSet() || c.MTLS.PrivateKey.IsSet()

	switch c.Type {
	case "srsmail":
		validateSRSMailConnection(c, p, tlsSet, fail)
	case "socketmap":
		if !validLookupEndpoint(c.Endpoint, c.Network) {
			fail(CodeInvalidValue, p.Child("lookup.endpoint"), endpointExpected("lookup.network", "Socketmap"))
		}

		if tlsSet {
			fail(CodeConflict, mp, "no TLS on a Socketmap connection")
		}
	case "grpc":
		if host, port, err := net.SplitHostPort(c.Endpoint); err != nil || host == "" || port == "" {
			fail(CodeInvalidValue, p.Child("lookup.endpoint"), "host:port")
		}

		if c.Network == NetworkPrivate {
			fail(CodeConflict, p.Child("lookup.network"), "no network setting on a gRPC connection: mutual TLS authenticates the peer")
		}

		for _, f := range []struct {
			set  bool
			name string
		}{{c.MTLS.ServerName != "", "lookup.server_name"}, {c.MTLS.CAFile != "", "lookup.ca_file"}, {c.MTLS.Chain.IsSet(), "lookup.chain"}, {c.MTLS.PrivateKey.IsSet(), "lookup.private_key"}} {
			if !f.set {
				fail(CodeRequired, mp.Child(f.name), "mutual TLS for a gRPC lookup connection")
			}
		}
	}
}

// validateSRSMailConnection checks an srsmail connection: the private
// API's Unix socket, without TLS or a network setting.
func validateSRSMailConnection(c LookupConnection, p Path, tlsSet bool, fail func(Code, Path, string, ...Source)) {
	if !c.Token.IsSet() {
		fail(CodeConflict, p.Child("lookup.token"), "lookup.token exactly with lookup.type srsmail")
	}

	// A clean path: the same-provider check compares it with the return
	// route's next hop as written, which is what both dial.
	if e, ok := strings.CutPrefix(c.Endpoint, "unix:"); !ok || !strings.HasPrefix(e, "/") || path.Clean(e) != e {
		fail(CodeInvalidValue, p.Child("lookup.endpoint"), "unix:/absolute/clean/path of the srsmail API socket")
	}

	if tlsSet || c.Network == NetworkPrivate {
		fail(CodeConflict, p, "no TLS and no network setting on an srsmail connection: its API is a Unix socket")
	}
}

// NetworkPrivate allows an unauthenticated protocol's TCP endpoint on a
// private network (lookup.network, policy.network, milter.network).
const NetworkPrivate = "private"

// endpointExpected is the expected form of an endpoint whose protocol
// does not authenticate the peer.
func endpointExpected(key, protocol string) string {
	return "unix:/absolute/path, or host:port on a loopback address (with " + key + ": private also a private address or a host name); " + protocol + " does not authenticate the peer"
}

// validLookupEndpoint accepts an absolute Unix socket path or a TCP
// endpoint on a loopback IP address; on a private network also a private
// IP address or a host name, whose addresses are checked when dialled.
func validLookupEndpoint(e, network string) bool {
	if p, ok := strings.CutPrefix(e, "unix:"); ok {
		return strings.HasPrefix(p, "/") && !strings.ContainsRune(p, 0)
	}

	host, port, err := net.SplitHostPort(e)
	if err != nil || port == "" {
		return false
	}

	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return false
	}

	a, err := netip.ParseAddr(host)
	if err != nil {
		return network == NetworkPrivate && validHostName(host)
	}

	a = a.Unmap()

	return a.IsLoopback() || network == NetworkPrivate && a.IsPrivate()
}

// validHostName reports whether h is a DNS host name of letters, digits,
// hyphens and dots.
func validHostName(h string) bool {
	h = strings.TrimSuffix(h, ".")
	if h == "" || len(h) > 253 {
		return false
	}

	for label := range strings.SplitSeq(h, ".") {
		if !validHostLabel(label) {
			return false
		}
	}

	return true
}

// validHostLabel reports whether l is one label of a host name.
func validHostLabel(l string) bool {
	if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
		return false
	}

	return strings.IndexFunc(l, func(r rune) bool {
		return (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && r != '-'
	}) < 0
}

// validateMailPolicy checks a MAIL rule that asks a policy, and reports
// whether it is one.
func validateMailPolicy(in Instance, r MailFromRule, p Path, fail func(Code, Path, string, ...Source)) bool {
	if r.PolicyServiceRef == "" && r.NauthilusRef == "" {
		if r.OnError != "" || r.Overrides.IsSet() {
			fail(CodeConflict, p.Child("smtpd.policy_service_ref"), "smtpd.policy_service_ref or smtpd.nauthilus_ref with smtpd.on_error and smtpd.overrides")
		}

		return false
	}

	if r.Use != "" || r.MapRef != "" {
		fail(CodeConflict, p.Child("smtpd.use"), "no smtpd.use or smtpd.map_ref beside an external entry")
	}

	validateEntry(in, entryRefs{r.Action, r.PolicyServiceRef, r.NauthilusRef, "", r.HookRef, r.OnError, r.Overrides, r.LuaRef, r.Mode}, p, "smtpd.action", fail)

	return true
}

func validateMailLua(in Instance, r MailFromRule, p Path, fail func(Code, Path, string, ...Source)) {
	if r.Action != "" || r.Use != "" || r.MapRef != "" {
		fail(CodeConflict, p.Child("smtpd.lua_ref"), "no action, smtpd.use or smtpd.map_ref with smtpd.lua_ref")
	}

	if b, ok := in.LuaBindings[r.LuaRef]; ok && r.Mode == "observe" && b.Mode != "observe" {
		fail(CodeConflict, p.Child("smtpd.mode"), "an observed rule needs an observed binding")
	}

	validateLuaEntry(in, r.LuaRef, "mail_from", p, fail)
}

func validateMailRule(in Instance, r MailFromRule, p, ip Path, fail func(Code, Path, string, ...Source)) {
	checkListenerRefs(in, r.When.Listeners, p.Child("smtpd.when").Child("smtpd.listener_in_ref"), fail)

	if r.When.SenderIsNull && r.When.SenderIsNotNull {
		fail(CodeConflict, p.Child("smtpd.when").Child("smtpd.sender_is_not_null"), "at most one of smtpd.sender_is_null and smtpd.sender_is_not_null")
	}

	if validateMailPolicy(in, r, p, fail) {
		return
	}

	if r.LuaRef != "" {
		validateMailLua(in, r, p, fail)

		return
	}

	if r.HookRef != "" {
		validateMailHook(in, r, p, fail)

		return
	}

	if r.Use != "sender_login" {
		validateRuleUse(in, r.Use, r.Action, r.MapRef, p, ip, fail)

		return
	}

	if r.Action != "" {
		fail(CodeConflict, p.Child("smtpd.action"), "no action with smtpd.use; the check decides")

		return
	}

	validateSenderLoginRef(in, r.MapRef, p, ip, fail)
}

// validateSenderLoginRef checks the map of a sender_login check: static
// logins or a map or sender service.
func validateSenderLoginRef(in Instance, ref string, p, ip Path, fail func(Code, Path, string, ...Source)) {
	m, ok := in.Maps[ref]
	mp := ip.Child("lookup.maps").Child(ref)

	switch {
	case ref == "":
		fail(CodeRequired, p.Child("smtpd.map_ref"), "the lookup.maps entry with the sender logins")
	case !ok:
		fail(CodeUnknownReference, p.Child("smtpd.map_ref"), "the name of a lookup.maps entry of this instance")
	case m.List():
		for _, member := range knownMembers(in, m) {
			if in.Maps[member].Service == "sender" {
				fail(CodeConflict, ip.Child("lookup.maps").Child(member).Child("lookup.service"), "map in a list map; a sender service decides by itself")
			}

			validateSenderLoginRef(in, member, p, ip, fail)
		}
	case m.Regexp():
		validatePatternValues(m, mp, false, validAccountID, "an account ID of 1 to 256 octets without control characters", fail)
	case !m.Dynamic():
		validateSenderLogins(m, mp, fail)
	case m.Service == "access":
		fail(CodeConflict, mp.Child("lookup.service"), "map or sender for a sender_login map")
	}
}

// validateMailHook checks a MAIL rule that names an MTA Hooks
// registration for the mail stage.
func validateMailHook(in Instance, r MailFromRule, p Path, fail func(Code, Path, string, ...Source)) {
	if r.Action != "" || r.Use != "" || r.MapRef != "" || r.LuaRef != "" {
		fail(CodeConflict, p.Child("smtpd.mta_hook_ref"), "no action, smtpd.use, smtpd.map_ref or smtpd.lua_ref with smtpd.mta_hook_ref")
	}

	if _, ok := in.HookRegistrations[r.HookRef]; !ok {
		fail(CodeUnknownReference, p.Child("smtpd.mta_hook_ref"), "the name of a hooks.registrations entry of this instance")

		return
	}

	validateHookEntry(in, r.HookRef, "mail", p, fail)
}

// validateStage checks a stage list: listener references, and only the
// conditions the stage can know (kind connect, helo or transaction).
// hookStage is the MTA Hooks stage the list serves, "" for none.
func validateStage(in Instance, rules []StageRule, p Path, kind, hookStage, luaList string, fail func(Code, Path, string, ...Source)) {
	ids := map[string]bool{}

	for i, r := range rules {
		rp := p.Index(i)

		// Logs name a rule by its ID, so an ID is unique within its list.
		if r.ID != "" && ids[r.ID] {
			fail(CodeConflict, rp.Child("smtpd.id"), "a rule ID unique within the list")
		}

		ids[r.ID] = true

		validateEntry(in, entryRefs{r.Action, r.PolicyServiceRef, r.NauthilusRef, r.MilterRef, r.HookRef, r.OnError, r.Overrides, r.LuaRef, r.Mode}, rp, "smtpd.action", fail)
		validateHookEntry(in, r.HookRef, hookStage, rp, fail)

		if r.Action == "hold" && (hookStage == "connect" || hookStage == "ehlo") {
			fail(CodeConflict, rp.Child("smtpd.action"), "permit, reject or defer: there is no message to hold yet")
		}

		validateLuaEntry(in, r.LuaRef, luaList, rp, fail)

		wp := rp.Child("smtpd.when")
		w := r.When

		checkListenerRefs(in, w.Listeners, wp.Child("smtpd.listener_in_ref"), fail)

		unknown := func(set bool, key, why string) {
			if set {
				fail(CodeConflict, wp.Child(key), why)
			}
		}

		// smtpd.peer_ip_in checks the socket peer, smtpd.client_ip_in the
		// client, which a PROXY header or XCLIENT may name; both apply at
		// every stage.

		if kind != "helo" {
			unknown(w.HeloNameKind != "", "smtpd.helo_name_kind", "a condition of smtpd.helo_rules")
			unknown(len(w.HeloNames) > 0, "smtpd.helo_name_in", "a condition of smtpd.helo_rules")
		}

		if kind != "transaction" {
			unknown(w.Authenticated, "smtpd.authenticated", "a condition of transaction stages")
			unknown(w.SenderIsNull, "smtpd.sender_is_null", "a condition of transaction stages")
			unknown(w.AcceptedRcptGT >= 0, "smtpd.accepted_rcpt_count_gt", "a condition of transaction stages")
		}

		if luaList != "end_of_message" {
			unknown(len(w.Origins) > 0, "smtpd.origin_in", "a condition of smtpd.end_of_message_rules")
			unknown(len(w.MessageKinds) > 0, "smtpd.message_kind_in", "a condition of smtpd.end_of_message_rules")
		}
	}
}

// validateEntry checks the decision of a list entry: exactly one static
// action or external entry, a known policy service, and overrides only
// for an external entry.
func validateEntry(in Instance, e entryRefs, p Path, actionKey string, fail func(Code, Path, string, ...Source)) {
	n := 0

	for _, s := range []string{e.action, e.policy, e.nauthilus, e.milter, e.hook, e.lua} {
		if s != "" {
			n++
		}
	}

	switch {
	case n == 0:
		fail(CodeRequired, p.Child(actionKey), "an action, or an external entry such as smtpd.policy_service_ref")
	case n > 1:
		fail(CodeConflict, p.Child(actionKey), "exactly one of an action, smtpd.policy_service_ref, smtpd.nauthilus_ref, smtpd.milter_ref, smtpd.mta_hook_ref and smtpd.lua_ref")
	default:
		validateEntryRef(in, e, p, fail)
	}

	validateEntryExtras(e, n, p, fail)
}

// validateEntryRef checks that the one external entry names an existing
// adapter of the instance.
func validateEntryRef(in Instance, e entryRefs, p Path, fail func(Code, Path, string, ...Source)) {
	policyRef, nauthilusRef := e.policy, e.nauthilus

	switch {
	case e.lua != "":
		if b, ok := in.LuaBindings[e.lua]; ok && e.mode == "observe" && b.Mode != "observe" {
			fail(CodeConflict, p.Child("smtpd.mode"), "the binding's lua.mode: a Lua entry takes its mode from the binding")
		}
	case policyRef != "":
		if _, ok := in.PolicyServices[policyRef]; !ok {
			fail(CodeUnknownReference, p.Child("smtpd.policy_service_ref"), "the name of a policy.services entry of this instance")
		}
	case nauthilusRef != "":
		if _, ok := in.NauthilusPolicies[nauthilusRef]; !ok {
			fail(CodeUnknownReference, p.Child("smtpd.nauthilus_ref"), "the name of a nauthilus.policies entry of this instance")
		}
	case e.milter != "":
		if _, ok := in.MilterFilters[e.milter]; !ok {
			fail(CodeUnknownReference, p.Child("smtpd.milter_ref"), "the name of a milter.filters entry of this instance")
		}
	case e.hook != "":
		if _, ok := in.HookRegistrations[e.hook]; !ok {
			fail(CodeUnknownReference, p.Child("smtpd.mta_hook_ref"), "the name of a hooks.registrations entry of this instance")
		}
	}
}

// validateEntryExtras checks on_error and the overrides of an entry.
func validateEntryExtras(e entryRefs, n int, p Path, fail func(Code, Path, string, ...Source)) {
	if e.onError != "" && n == 1 && e.action != "" {
		fail(CodeConflict, p.Child("smtpd.on_error"), "on_error only for an external entry")
	}

	if e.lua != "" {
		if e.overrides.IsSet() {
			fail(CodeConflict, p.Child("smtpd.overrides"), "no overrides for a Lua entry: the binding's actions decide")
		}

		if e.onError != "" {
			fail(CodeConflict, p.Child("smtpd.on_error"), "no on_error for a Lua entry: the binding's lua.on_error decides")
		}
	}

	if e.hook != "" {
		if e.overrides.IsSet() {
			fail(CodeConflict, p.Child("smtpd.overrides"), "no overrides for an MTA hook entry: the scanner's action decides")
		}

		if e.onError != "" {
			fail(CodeConflict, p.Child("smtpd.on_error"), "no on_error for an MTA hook entry: the subscription's hooks.on_failure decides (draft-03 §7.3)")
		}

		return
	}

	if e.milter != "" {
		if e.overrides.IsSet() {
			fail(CodeConflict, p.Child("smtpd.overrides"), "no overrides for a Milter entry: CONTINUE continues, REJECT rejects, TEMPFAIL defers")
		}

		return
	}

	validateOverrides(e.policy, e.nauthilus, e.overrides, p, fail)
}

// entryRefs is the decision part of a list entry.
type entryRefs struct {
	action, policy, nauthilus, milter, hook, onError string
	overrides                                        PolicyOverrides
	lua, mode                                        string
}

// validateOverrides allows only the keys of the entry's adapter.
func validateOverrides(policyRef, nauthilusRef string, o PolicyOverrides, p Path, fail func(Code, Path, string, ...Source)) {
	switch {
	case policyRef == "" && nauthilusRef == "" && o.IsSet():
		fail(CodeConflict, p.Child("smtpd.overrides"), "overrides only for an external entry")
	case policyRef != "" && o.nauthilusSet():
		fail(CodeConflict, p.Child("smtpd.overrides"), "smtpd.permit, smtpd.deny and smtpd.not_applicable belong to a Nauthilus entry")
	case nauthilusRef != "" && o.policyServiceSet():
		fail(CodeConflict, p.Child("smtpd.overrides"), "Postfix policy results belong to a policy service entry")
	}
}

// validateHeaderRule checks an end_of_headers rule: an action with a
// condition, header_sender_login with a sender-login map and each field
// once, an access map with its key, or a Lua binding.
func validateHeaderRule(in Instance, r HeaderRule, p, ip Path, fail func(Code, Path, string, ...Source)) {
	kinds := 0

	for _, v := range []string{r.Action, r.Use, r.LuaRef} {
		if v != "" {
			kinds++
		}
	}

	if kinds != 1 {
		fail(CodeConflict, p.Child("smtpd.use"), "exactly one of smtpd.action, smtpd.use and smtpd.lua_ref")

		return
	}

	validateHeaderExtras(r, p, fail)
	validateHeaderCondition(in, r, p, fail)

	switch {
	case r.LuaRef != "":
		if b, ok := in.LuaBindings[r.LuaRef]; ok && r.Mode == "observe" && b.Mode != "observe" {
			fail(CodeConflict, p.Child("smtpd.mode"), "an observed rule needs an observed binding")
		}

		validateLuaEntry(in, r.LuaRef, "end_of_headers", p, fail)
	case r.Use == "access_map":
		validateAccessRef(in, r.MapRef, p, ip, fail)
		refusePrepends(in, r.MapRef, ip, fail)
	case r.Use != "":
		validateSenderLoginRef(in, r.MapRef, p, ip, fail)
	}
}

// validateHeaderExtras refuses settings of another kind of rule.
func validateHeaderExtras(r HeaderRule, p Path, fail func(Code, Path, string, ...Source)) {
	if r.MapRef != "" && r.Use == "" {
		fail(CodeConflict, p.Child("smtpd.map_ref"), "a map with smtpd.use only")
	}

	if (r.Key != "") != (r.Use == "access_map") {
		fail(CodeConflict, p.Child("smtpd.key"), "header.from.address or header.sender.address exactly with smtpd.use: access_map")
	}

	if len(r.Fields) > 0 && r.Use != "header_sender_login" {
		fail(CodeConflict, p.Child("smtpd.fields"), "smtpd.fields with smtpd.use: header_sender_login only")
	}

	for i, f := range r.Fields {
		if slices.Contains(r.Fields[:i], f) {
			fail(CodeConflict, p.Child("smtpd.fields").Index(i), "each field once")
		}
	}
}

// refusePrepends refuses a static map that adds a header field: the header
// section has ended when the rule runs.
func refusePrepends(in Instance, ref string, ip Path, fail func(Code, Path, string, ...Source)) {
	refs := []string{ref}
	if m := in.Maps[ref]; m.List() {
		refs = m.MapsRef
	}

	for _, name := range refs {
		m := in.Maps[name]
		for _, k := range sortedKeys(m.Entries) {
			for i, v := range m.Entries[k] {
				if a, _ := AccessAction(v); a == "prepend" {
					fail(CodeConflict, ip.Child("lookup.maps").Child(name).Child("lookup.entries").Child(k).Index(i), "no PREPEND in an access map of smtpd.end_of_headers_rules")
				}
			}
		}
	}
}

var headerName = regexp.MustCompile(`^[!-9;-~]+$`)

// validateHeaderCondition checks smtpd.when of a static rule: the visible
// sender checks and scripts take no condition, so none can leave them out.
func validateHeaderCondition(in Instance, r HeaderRule, p Path, fail func(Code, Path, string, ...Source)) {
	w, wp := r.When, p.Child("smtpd.when")
	m, n := w.Matches, w.Count
	set := len(w.Listeners)+len(w.ClientIPs)+len(w.ClientIPsNot) > 0 || w.Authenticated || w.SenderIsNull || m.Name != "" || m.Pattern != "" || n.Name != ""

	if r.Action == "" {
		if set {
			fail(CodeConflict, wp, "a condition with smtpd.action only")
		}

		return
	}

	checkListenerRefs(in, w.Listeners, wp.Child("smtpd.listener_in_ref"), fail)

	for key, name := range map[string]string{"smtpd.header_matches": m.Name, "smtpd.header_count": n.Name} {
		if name != "" && !headerName.MatchString(name) {
			fail(CodeInvalidValue, wp.Child(key).Child("smtpd.name"), "a header field name: printable ASCII without a colon")
		}
	}

	validateHeaderMatch(m, wp.Child("smtpd.header_matches"), fail)

	bounds := 0

	for _, v := range []int64{n.Equal, n.NotEqual, n.GreaterThan} {
		if v >= 0 {
			bounds++
		}
	}

	if want := min(len(n.Name), 1); bounds != want {
		fail(CodeRequired, wp.Child("smtpd.header_count"), "smtpd.name and exactly one of smtpd.equal, smtpd.not_equal and smtpd.greater_than")
	}
}

func validateHeaderMatch(m HeaderMatch, mp Path, fail func(Code, Path, string, ...Source)) {
	if (m.Name == "") != (m.Pattern == "") || m.Name == "" && m.Unless != "" {
		fail(CodeRequired, mp, "smtpd.name and smtpd.pattern together")
	}

	for key, expr := range map[string]string{"smtpd.pattern": m.Pattern, "smtpd.unless_pattern": m.Unless} {
		if _, err := regexp.Compile(expr); err != nil {
			fail(CodeInvalidValue, mp.Child(key), "an RE2 regular expression")
		}
	}
}

// validateRuleUse checks a rule that has an action or uses an access
// map.
func validateRuleUse(in Instance, use, action, mapRef string, p, ip Path, fail func(Code, Path, string, ...Source)) {
	switch {
	case use == "" && action == "":
		fail(CodeRequired, p.Child("smtpd.action"), "an action, or smtpd.use for a built-in check")
	case use != "" && action != "":
		fail(CodeConflict, p.Child("smtpd.action"), "no action with smtpd.use; the check decides")
	case use == "" && mapRef != "":
		fail(CodeConflict, p.Child("smtpd.map_ref"), "no map without smtpd.use")
	case strings.HasPrefix(use, "unknown_") || use == "dnsbl":
		validateDNSUse(in, mapRef, p, ip, fail)
	case use == "unlisted_sender":
		validateUnlistedSender(in, mapRef, p, fail)
	case use == "access_map":
		validateAccessRef(in, mapRef, p, ip, fail)
	case use == "account_access":
		validateAccountAccessRef(in, mapRef, p, ip, fail)
	}
}

// validateDNSUse checks a rule that asks the DNS: the resolver profile, and
// no map.
func validateDNSUse(in Instance, mapRef string, p, ip Path, fail func(Code, Path, string, ...Source)) {
	if mapRef != "" {
		fail(CodeConflict, p.Child("smtpd.map_ref"), "no map with a DNS check")
	}

	if in.DNSCheckProfile == "" {
		fail(CodeRequired, ip.Child("smtpd.dns_profile_ref"), "the resolver profile of the DNS checks")
	}
}

// validateForwardAny checks lookup.alias_forward_any: it excludes a
// domain list and needs an alias map and the relay host that carries
// the forwarded mail.
func validateForwardAny(in Instance, ip Path, fail func(Code, Path, string, ...Source)) {
	switch {
	case !in.AliasForwardAny:
	case len(in.AliasForwardDomains) > 0:
		fail(CodeConflict, ip.Child("lookup.alias_forward_domains"), "either lookup.alias_forward_any or lookup.alias_forward_domains")
	case in.AliasMap == "" || in.RoutingDefaults.RelayHost == "":
		fail(CodeConflict, ip.Child("lookup.alias_forward_any"), "lookup.alias_map_ref and routing.defaults routing.relayhost_ref, which carries the forwarded mail")
	}

	switch ret := in.AliasForwardReturn; {
	case ret == "":
	case !dotAtom.MatchString(ret):
		fail(CodeInvalidValue, ip.Child("lookup.alias_forward_return"), "the local part of the return address, a dot-atom such as forward-bounces")
	case in.AliasMap == "":
		fail(CodeConflict, ip.Child("lookup.alias_forward_return"), "lookup.alias_map_ref")
	case in.DKIM2.Enabled && in.DKIM2.Forward && in.DKIM2.ForwardReturn != ret:
		fail(CodeConflict, ip.Child("lookup.alias_forward_return"), "the same local part as dkim2.forward_return")
	}
}

// accessWant describes a valid access value.
const accessWant = "OK, PERMIT, DUNNO, REJECT, DEFER, REJECT_PLAINTEXT_SESSION or a 4NN or 5NN reply code, optionally followed by a space and text, PREPEND followed by a header field, or a name of smtpd.restriction_classes"

// validAccessValue reports an access value: an action, or exactly the name
// of one of the instance's restriction classes, as receive reads it.
func validAccessValue(in Instance, v string) bool {
	if _, class := in.RestrictionClasses[v]; class {
		return true
	}

	_, ok := AccessAction(v)

	return ok
}

// validateUnlistedSender checks an unlisted_sender rule: no map of its
// own, and an alias or recipients map to ask.
func validateUnlistedSender(in Instance, mapRef string, p Path, fail func(Code, Path, string, ...Source)) {
	switch {
	case mapRef != "":
		fail(CodeConflict, p.Child("smtpd.map_ref"), "no map with unlisted_sender; it asks the alias map and the recipients maps")
	case in.AliasMap == "" && !slices.ContainsFunc(in.InboundDomains, func(d InboundDomain) bool { return d.RecipientsMap != "" }):
		fail(CodeRequired, p.Child("smtpd.use"), "lookup.alias_map_ref or a smtpd.recipients_map_ref, which unlisted_sender asks")
	}
}

// validateAccessRef checks the map of an access_map check: static,
// regexp, or a map or access service.
func validateAccessRef(in Instance, mapRef string, p, ip Path, fail func(Code, Path, string, ...Source)) {
	m, ok := in.Maps[mapRef]
	mp := ip.Child("lookup.maps").Child(mapRef)

	switch {
	case mapRef == "":
		fail(CodeRequired, p.Child("smtpd.map_ref"), "the lookup.maps entry of the access map")
	case !ok:
		fail(CodeUnknownReference, p.Child("smtpd.map_ref"), "the name of a lookup.maps entry of this instance")
	case m.List():
		for _, ref := range knownMembers(in, m) {
			validateAccessRef(in, ref, p, ip, fail)
		}
	case m.Regexp():
		validatePatternValues(m, mp, true, func(v string) bool { return validAccessValue(in, v) }, accessWant, fail)
	case !m.Dynamic():
		validateAccessMap(in, m, mp, fail)
	case m.Service == "sender":
		fail(CodeConflict, mp.Child("lookup.service"), "map or access for an access map")
	}
}

// validateAccountAccessRef checks the map of an account_access check:
// as an access map, but static keys are account IDs, matched exactly.
func validateAccountAccessRef(in Instance, mapRef string, p, ip Path, fail func(Code, Path, string, ...Source)) {
	m, ok := in.Maps[mapRef]
	mp := ip.Child("lookup.maps").Child(mapRef)

	if m.List() {
		for _, ref := range knownMembers(in, m) {
			validateAccountAccessRef(in, ref, p, ip, fail)
		}

		return
	}

	if !ok || m.Dynamic() || m.Regexp() {
		validateAccessRef(in, mapRef, p, ip, fail)

		return
	}

	for _, k := range sortedKeys(m.Entries) {
		ep := mp.Child("lookup.entries").Child(k)

		switch v := m.Entries[k]; {
		case !validAccountID(k):
			fail(CodeInvalidValue, ep, "an account ID: 1 to 256 octets of UTF-8, no control characters, no surrounding space")
		case len(v) != 1:
			fail(CodeInvalidValue, ep, "exactly one access action")
		default:
			if !validAccessValue(in, v[0]) {
				fail(CodeInvalidValue, ep.Index(0), accessWant)
			}
		}
	}
}

// validateRecipientsRef checks the recipient directory of a served
// domain: static address keys, unique after lower-casing (several
// domains may share one map), or a map service.
func validateRecipientsRef(in Instance, d InboundDomain, p, ip Path, fail func(Code, Path, string, ...Source)) {
	m, ok := in.Maps[d.RecipientsMap]
	mp := ip.Child("lookup.maps").Child(d.RecipientsMap)

	switch {
	case !ok:
		fail(CodeUnknownReference, p, "the name of a lookup.maps entry of this instance")
	case m.List():
		for _, ref := range knownMembers(in, m) {
			sub := d
			sub.RecipientsMap = ref
			validateRecipientsRef(in, sub, p, ip, fail)
		}
	case m.ConnectionRef != "" && m.Service != "map":
		fail(CodeConflict, mp.Child("lookup.service"), "map for a recipients map")
	case !m.Dynamic():
		seen := map[string]string{}

		for _, k := range sortedKeys(m.Entries) {
			ep := mp.Child("lookup.entries").Child(k)

			if prev, dup := seen[mailKey(k)]; dup {
				fail(CodeConflict, ep, "a key that differs from "+prev+" after lower-casing")
			}

			seen[mailKey(k)] = k

			switch {
			case !validMapAddress(k):
				fail(CodeInvalidValue, ep, "a recipient address such as anna@example.org")
			case len(m.Entries[k]) == 0 || slices.Contains(m.Entries[k], ""):
				fail(CodeRequired, ep, "a non-empty value")
			}
		}
	}
}

// validateAccessMap checks static access entries: an address or a domain
// with one access action.
func validateAccessMap(in Instance, m LookupMap, p Path, fail func(Code, Path, string, ...Source)) {
	seen := map[string]string{}

	for _, k := range sortedKeys(m.Entries) {
		ep := p.Child("lookup.entries").Child(k)

		// Keys fold the domain only; two keys that fold alike collide.
		folded := CanonicalKey(k)
		if !strings.Contains(k, "@") {
			folded = DomainKey(k)
		}

		if prev, dup := seen[folded]; dup {
			fail(CodeConflict, ep, "a key that differs from "+prev+" only in the case of its domain")
		}

		seen[folded] = k

		if at := strings.Contains(k, "@"); at && !validMapAddress(k) || !at && !validMapDomain(k) {
			fail(CodeInvalidValue, ep, "an address or a domain")
		}

		if v := m.Entries[k]; len(v) != 1 {
			fail(CodeInvalidValue, ep, "exactly one access action")
		} else if !validAccessValue(in, v[0]) {
			fail(CodeInvalidValue, ep.Index(0), accessWant)
		}
	}
}

// visibleSenders are the fields PREPEND may not add (RFC 5322 §3.6.2,
// §3.6.6).
var visibleSenders = []string{"From", "Sender", "Resent-From", "Resent-Sender"}

// AccessPrepend returns the header field of a PREPEND access value (M5,
// Postfix access(5) PREPEND): "PREPEND Name: value" with a field name of
// printable ASCII without a colon, a value of printable ASCII or tabs,
// and at most 998 octets in all (RFC 5322 §2.1.1, §2.2); a From, Sender,
// Resent-From or Resent-Sender field is refused.
func AccessPrepend(v string) (string, bool) {
	word, field, _ := strings.Cut(v, " ")
	if !strings.EqualFold(word, "PREPEND") {
		return "", false
	}

	name, value, ok := strings.Cut(field, ":")

	switch {
	case !ok, name == "", len(field) > 998:
		return "", false
	case strings.ContainsFunc(name, func(c rune) bool { return c <= ' ' || c > '~' }):
		return "", false
	case slices.ContainsFunc(visibleSenders, func(n string) bool { return strings.EqualFold(n, name) }):
		// A visible sender would bypass header_sender_login, which saw
		// the message without it.
		return "", false
	case strings.ContainsFunc(value, func(c rune) bool { return c != '\t' && (c < ' ' || c > '~') }):
		return "", false
	}

	return field, true
}

// AccessAction parses an access map value: OK or PERMIT (permit), DUNNO
// (continue), REJECT, DEFER or REJECT_PLAINTEXT_SESSION (M5, Postfix
// reject_plaintext_session: defer without TLS, continue with it), in any
// case, optionally followed by a space and text that never reaches the
// SMTP reply. A Postfix reply code (M5.3) acts by its class: 4NN defers,
// 5NN rejects; its text and enhanced code are not sent either.
func AccessAction(v string) (string, bool) {
	word, _, _ := strings.Cut(v, " ")

	if len(word) == 3 && (word[0] == '4' || word[0] == '5') && isDigit(word[1]) && isDigit(word[2]) {
		if word[0] == '4' {
			return "defer", true
		}

		return "reject", true
	}

	switch strings.ToUpper(word) {
	case "PREPEND":
		_, ok := AccessPrepend(v)

		return "prepend", ok
	case "REJECT_PLAINTEXT_SESSION":
		return "plaintext", true
	case "OK", "PERMIT":
		return "permit", true
	case "DUNNO":
		return "continue", true
	case "REJECT":
		return "reject", true
	case "DEFER":
		return "defer", true
	case "HOLD":
		return "hold", true
	default:
		return "", false
	}
}

// isDigit reports an ASCII digit.
func isDigit(c byte) bool { return c >= '0' && c <= '9' }

// validClassName reports a restriction class name: 1 to 64 letters,
// digits, '_' or '-', and no word an access value reads as an action.
func validClassName(cl string) bool {
	if _, isAction := AccessAction(cl); isAction || cl == "" || len(cl) > 64 {
		return false
	}

	return !strings.ContainsFunc(cl, func(r rune) bool {
		return (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && r != '_' && r != '-'
	})
}

// validateRestrictionClasses refuses a class name that is not a plain
// word or that an access value would read as an action, and a class whose
// action is not one access action without text or PREPEND.
func validateRestrictionClasses(c *Config, fail func(Code, Path, string, ...Source)) {
	for _, name := range sortedKeys(c.Instances) {
		classes := c.Instances[name].RestrictionClasses
		for _, cl := range sortedKeys(classes) {
			p := Path{"core.instances", name, "smtpd.restriction_classes", cl}
			if !validClassName(cl) {
				fail(CodeInvalidValue, p, "a class name of 1 to 64 letters, digits, '_' or '-' that is not an access action")

				continue
			}

			if action, ok := AccessAction(classes[cl]); !ok || action == "prepend" || strings.Contains(classes[cl], " ") {
				fail(CodeInvalidValue, p, "one access action without text: OK, PERMIT, DUNNO, REJECT, DEFER, REJECT_PLAINTEXT_SESSION or a 4NN or 5NN reply code")
			}
		}
	}
}

func checkRoute(c *Config, r Ref, p Path, fail func(Code, Path, string, ...Source)) {
	if _, ok := c.Routes[string(r)]; r != "" && !ok {
		fail(CodeUnknownReference, p, "the name of a routing.routes entry")
	}
}

func checkListenerRefs(in Instance, refs []string, p Path, fail func(Code, Path, string, ...Source)) {
	for j, ln := range refs {
		if !in.hasListener(ln) {
			fail(CodeUnknownReference, p.Index(j), "the name of a listener of this instance")
		}
	}
}

// SenderKey normalizes an envelope address for a sender map: lower-case
// local part and domain (ARCHITECTURE "Address and preview contract").
// An internationalized domain is its A-label.
func SenderKey(local, domain string) string {
	return strings.ToLower(local) + "@" + DomainKey(domain)
}

// SplitExtension separates the address extension one of the delimiters starts
// (lookup.recipient_delimiter). A quoted local part has none.
func SplitExtension(addr, delims string) (base, ext string, ok bool) {
	at := strings.LastIndexByte(addr, '@')
	if delims == "" || at < 0 || strings.HasPrefix(addr, `"`) {
		return "", "", false
	}

	i := strings.IndexAny(addr[:at], delims)
	if i <= 0 {
		return "", "", false
	}

	return addr[:i] + addr[at:], addr[i:at], true
}

// mailKey is SenderKey of a whole address; other text stays as it is.
func mailKey(k string) string {
	at := strings.LastIndexByte(k, '@')
	if at < 0 {
		return k
	}

	return SenderKey(k[:at], k[at+1:])
}

// DomainKey is the spelling in which domains compare: lower case, no
// trailing dot, and an internationalized domain as its A-label, so a
// U-label in an SMTPUTF8 path meets the configured A-label (RFC 6531
// §3.2, RFC 5890; M3.6 WP-3b). A domain IDNA refuses stays lower case.
func DomainKey(d string) string {
	if hasNonASCII(d) {
		if a, err := idna.Lookup.ToASCII(strings.TrimSuffix(d, ".")); err == nil {
			d = a
		}
	}

	// The dot is trimmed after mapping, which turns an ideographic full
	// stop into one.
	return strings.ToLower(strings.TrimSuffix(d, "."))
}

// validateSenderLogins checks a sender_login map: address keys, unique
// after normalization, each with a non-empty list of account IDs.
func validateSenderLogins(m LookupMap, p Path, fail func(Code, Path, string, ...Source)) {
	seen := map[string]string{}

	for _, k := range sortedKeys(m.Entries) {
		ep := p.Child("lookup.entries").Child(k)

		if !validMapAddress(k) {
			fail(CodeInvalidValue, ep, "an envelope address such as anna@example.org")

			continue
		}

		key := mailKey(k)
		if prev, dup := seen[key]; dup {
			fail(CodeConflict, ep, "a key that differs from "+prev+" after lower-casing")
		}

		seen[key] = k

		if len(m.Entries[k]) == 0 {
			fail(CodeRequired, ep, "at least one account ID")
		}

		for i, a := range m.Entries[k] {
			if !validAccountID(a) {
				fail(CodeInvalidValue, ep.Index(i), "an account ID of 1 to 256 octets without control characters")
			}
		}
	}
}

func validAccountID(a string) bool {
	return a != "" && len(a) <= 256 && strings.TrimSpace(a) == a && !hasControl(a)
}

// warnPolicy warns about rule sets that load but are easy to get wrong
// (X4): a listener no permit can reach once relay rules
// exist, and a sender_login rule that can see sessions without AUTH,
// where every MAIL defers.
func warnPolicy(d *decoder, in Instance, ip Path, at func(Path) Source) {
	warn := func(p Path, expected string) {
		d.diags = append(d.diags, Diagnostic{Level: LevelWarning, Code: CodePolicyGap, Path: p, Expected: expected, Source: at(p)})
	}

	for _, lname := range sortedKeys(in.Listeners) {
		if len(in.RelayRules) > 0 && !slices.ContainsFunc(in.RelayRules, func(r RelayRule) bool {
			// A permit that needs a login cannot reach a listener without
			// AUTH.
			return r.Action == "permit" && (len(r.When.Listeners) == 0 || slices.Contains(r.When.Listeners, lname)) &&
				(!r.When.Authenticated || len(in.Listeners[lname].AuthMechanisms) > 0)
		}) {
			warn(ip.Child("smtpd.listeners").Child(lname), "a relay rule that permits recipients on this listener; otherwise smtpd.relay_default refuses all of them")
		}
	}

	for i, r := range in.MailFromRules {
		if r.Use != "sender_login" || r.When.Authenticated {
			continue
		}

		if lname, ok := listenerWithoutAuth(in, r.When); ok {
			warn(ip.Child("smtpd.mail_from_rules").Index(i), "a sender_login rule scoped to listeners with AUTH (smtpd.ingress_in: [submission]); on listener "+lname+" every MAIL defers")
		}
	}
}

// listenerWithoutAuth returns the first listener without AUTH that a
// MAIL FROM condition can match.
func listenerWithoutAuth(in Instance, w MailCondition) (string, bool) {
	for _, lname := range sortedKeys(in.Listeners) {
		l := in.Listeners[lname]
		if len(l.AuthMechanisms) == 0 && (len(w.Listeners) == 0 || slices.Contains(w.Listeners, lname)) &&
			(len(w.Ingress) == 0 || slices.Contains(w.Ingress, l.Protocol)) {
			return lname, true
		}
	}

	return "", false
}

// validateRcptCondition checks the condition of one RCPT rule.
func validateRcptCondition(in Instance, w RcptCondition, wp Path, fail func(Code, Path, string, ...Source)) {
	checkListenerRefs(in, w.Listeners, wp.Child("smtpd.listener_in_ref"), fail)

	if w.SenderIsNull && w.SenderIsNotNull {
		fail(CodeConflict, wp.Child("smtpd.sender_is_not_null"), "at most one of smtpd.sender_is_null and smtpd.sender_is_not_null")
	}
}

// validateRcptRules checks the RCPT rules and the policy services they
// may name.
func validateRcptRules(in Instance, ip Path, fail func(Code, Path, string, ...Source)) {
	rcp := ip.Child("smtpd.rcpt_rules")

	for i, r := range in.RcptRules {
		validateRcptRule(in, r, rcp.Index(i), ip, fail)
	}

	for name, s := range in.PolicyServices {
		if !validLookupEndpoint(s.Endpoint, s.Network) {
			fail(CodeInvalidValue, ip.Child("policy.services").Child(name).Child("policy.endpoint"), endpointExpected("policy.network", "the policy protocol"))
		}
	}

	for name, np := range in.NauthilusPolicies {
		validateNauthilusPolicy(np, ip.Child("nauthilus.policies").Child(name), fail)
	}

	for name, m := range in.MilterFilters {
		validateMilter(m, ip.Child("milter.filters").Child(name), fail)
	}

	validateFilterSources(in, ip, fail)
	validateFindings(in, ip, fail)
	validateSigning(in, ip, fail)
	validateHoldArea(in, ip, fail)
}

// validateRcptRule checks one RCPT rule: a block list check with its
// zones, an external entry, or an action or built-in check.
func validateRcptRule(in Instance, r RcptRule, p, ip Path, fail func(Code, Path, string, ...Source)) {
	validateRcptCondition(in, r.When, p.Child("smtpd.when"), fail)

	if (len(r.Zones) > 0) != (r.Use == "dnsbl") || len(r.Codes) > 0 && r.Use != "dnsbl" {
		fail(CodeConflict, p.Child("smtpd.dnsbl_zones"), "the zones exactly with smtpd.use: dnsbl")
	}

	if r.Use == "dnsbl" && r.PolicyServiceRef+r.NauthilusRef+r.MilterRef+r.HookRef+r.LuaRef == "" && !r.Overrides.IsSet() {
		validateRuleUse(in, r.Use, r.Action, r.MapRef, p, ip, fail)

		return
	}

	if r.PolicyServiceRef != "" || r.NauthilusRef != "" || r.MilterRef != "" || r.HookRef != "" || r.LuaRef != "" || r.Overrides.IsSet() || r.OnError != "" {
		if r.Use != "" {
			fail(CodeConflict, p.Child("smtpd.use"), "either smtpd.use or an external entry")
		}

		validateEntry(in, entryRefs{r.Action, r.PolicyServiceRef, r.NauthilusRef, r.MilterRef, r.HookRef, r.OnError, r.Overrides, r.LuaRef, r.Mode}, p, "smtpd.action", fail)
		validateHookEntry(in, r.HookRef, "rcpt", p, fail)
		validateLuaEntry(in, r.LuaRef, "rcpt", p, fail)

		return
	}

	validateRuleUse(in, r.Use, r.Action, r.MapRef, p, ip, fail)
}

// milterReserved are the standard macros SwitchPost sets; an addition
// may not overwrite one in either notation. {auth_authen}, {auth_type}
// and i are released only through an addition from auth.account,
// auth.mechanism and message.id.
var milterReserved = map[string]bool{
	"j": true, "_": true, "{daemon_name}": true, "{client_addr}": true, "{client_name}": true,
	"{client_ptr}": true, "{tls_version}": true, "{cipher}": true, "{mail_addr}": true, "{rcpt_addr}": true,
}

// milterReleased are standard macros sent only as an addition from
// their one field.
var milterReleased = map[string]string{"{auth_authen}": "auth.account", "{auth_type}": "auth.mechanism", "i": "message.id"}

// MilterMacroName writes a macro name in its canonical notation: one
// character without braces, longer names with.
func MilterMacroName(n string) string {
	n = strings.TrimSuffix(strings.TrimPrefix(n, "{"), "}")
	if len(n) == 1 {
		return n
	}

	return "{" + n + "}"
}

// validateMilter checks the endpoint, the macro additions and the
// change rights.
func validateMilter(m MilterFilter, p Path, fail func(Code, Path, string, ...Source)) {
	if !validLookupEndpoint(m.Endpoint, m.Network) {
		fail(CodeInvalidValue, p.Child("milter.endpoint"), endpointExpected("milter.network", "the Milter protocol"))
	}

	mp := p.Child("milter.macros")
	mm := m.Macros

	for key, set := range map[string]map[string]MilterMacro{
		"milter.connect": mm.Connect, "milter.helo": mm.Helo, "milter.mail": mm.Mail, "milter.rcpt": mm.Rcpt,
		"milter.data": mm.Data, "milter.end_of_headers": mm.EndOfHeaders, "milter.end_of_message": mm.EndOfMessage,
	} {
		seen := map[string]bool{}

		for name, v := range set {
			np := mp.Child(key).Child(name)
			c := MilterMacroName(name)

			switch {
			case !validMacroName(name):
				fail(CodeInvalidValue, np, "a macro name of letters, digits and _, optionally in braces")
			case milterReserved[c]:
				fail(CodeConflict, np, "a name that is not a standard macro")
			case milterReleased[c] != "" && v.From != milterReleased[c]:
				fail(CodeConflict, np, c+" only from "+milterReleased[c])
			case seen[c]:
				fail(CodeConflict, np, "each macro once, in either notation")
			case (v.From == "") == (v.Value == ""):
				fail(CodeConflict, np, "exactly one of milter.from and milter.value")
			}

			seen[c] = true
		}
	}
}

func validMacroName(n string) bool {
	n = strings.TrimSuffix(strings.TrimPrefix(n, "{"), "}")
	if n == "" || len(n) > 64 {
		return false
	}

	for _, r := range n {
		if r != '_' && (r < '0' || r > '9') && (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') {
			return false
		}
	}

	return true
}

// validateNauthilusPolicy checks the endpoint form of the protocol, the
// service credential and each attribute once.
func validateNauthilusPolicy(np NauthilusPolicy, p Path, fail func(Code, Path, string, ...Source)) {
	switch np.Protocol {
	case "https":
		if u, err := url.Parse(np.Endpoint); err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
			fail(CodeInvalidValue, p.Child("nauthilus.endpoint"), "an https URL without credentials, query or fragment, such as https://auth.example.org/api/v1/policy/decisions")
		}
	default:
		if host, port, err := net.SplitHostPort(np.Endpoint); err != nil || host == "" || strings.ContainsAny(host, "/@") || !validPort(port) {
			fail(CodeInvalidValue, p.Child("nauthilus.endpoint"), "host:port of the Nauthilus gRPC listener")
		}
	}

	checkServiceAuth(np.ServiceAuth, p.Child("nauthilus.service_auth"), fail)

	for i, a := range np.Attributes {
		if slices.Contains(np.Attributes[:i], a) {
			fail(CodeConflict, p.Child("nauthilus.attributes").Index(i), "each attribute once")
		}
	}
}

// validateRelayRules checks the relay rules: listeners, one of action and
// Lua binding, and a scope and relay host for any permit that external
// recipients can match.
func validateRelayRules(in Instance, ip Path, c *Config, fail func(Code, Path, string, ...Source)) {
	validateRelayDefault(in, ip, c, fail)

	rp := ip.Child("smtpd.relay_rules")

	for i, r := range in.RelayRules {
		checkListenerRefs(in, r.When.Listeners, rp.Index(i).Child("smtpd.when").Child("smtpd.listener_in_ref"), fail)

		if (r.Action == "") == (r.LuaRef == "") {
			fail(CodeConflict, rp.Index(i).Child("smtpd.action"), "exactly one of smtpd.action and smtpd.lua_ref")
		}

		validateLuaEntry(in, r.LuaRef, "relay", rp.Index(i), fail)
		validatePartnerRule(in, r.When, rp.Index(i).Child("smtpd.when").Child("smtpd.partner"), fail)

		// A Lua permit is a permit: the same scope and relay host rules
		// hold (POLICY: relay authorization stays effective).
		luaPermit := r.LuaRef != "" && slices.Contains(in.LuaBindings[r.LuaRef].Actions, "permit")
		if (r.Action != "permit" && !luaPermit) || len(r.When.Destinations) > 0 {
			continue
		}

		// A permit external recipients can match must name who may relay
		// (POLICY: relay authorization stays effective).
		// Every handoff to the relay listener comes from an authenticated
		// service.
		handoff := in.GRPCRelay.Listen != "" && slices.Equal(r.When.Listeners, []string{GRPCListener})
		if !r.When.Authenticated && !handoff && len(r.When.ClientIPs) == 0 && len(r.When.ClientCerts) == 0 && r.When.Partner == "" {
			fail(CodeConflict, rp.Index(i).Child("smtpd.when"), "smtpd.authenticated: true, smtpd.client_ip_in, smtpd.tls_client_fingerprint_in, smtpd.partner or smtpd.listener_in_ref: [grpc] for a permit that external recipients can match; smtpd.destination_in: [final] for served domains only")
		}

		// It also needs a relay host; an explicit null delivers by MX.
		if in.RoutingDefaults.RelayHost == "" && c.RoutingDefaults.RelayHost == "" {
			fail(CodeValueNotImplemented, rp.Index(i), "routing.defaults with routing.relayhost_ref for external recipients, or an explicit null there for delivery by MX")
		}
	}
}

// validatePartnerRule: a partner exists only on a listener that asks for
// one, so a rule that cannot match any is a mistake.
func validatePartnerRule(in Instance, w RelayCondition, p Path, fail func(Code, Path, string, ...Source)) {
	if w.Partner == "" {
		return
	}

	if !ValidPartner(w.Partner) {
		fail(CodeInvalidValue, p, partnerForm)
	}

	for name, l := range in.Listeners {
		if l.IdentityMap != "" && (len(w.Listeners) == 0 || slices.Contains(w.Listeners, name)) {
			return
		}
	}

	fail(CodeConflict, p, "smtpd.identity_map_ref on a listener the rule applies to")
}

const partnerForm = "a partner name of 1 to 64 characters a-z, A-Z, 0-9, '_', '.' or '-'"

// ValidPartner checks a partner name, also one a lookup service returned.
func ValidPartner(s string) bool {
	return s != "" && len(s) <= 64 && !strings.ContainsFunc(s, func(r rune) bool {
		return (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && r != '_' && r != '.' && r != '-'
	})
}

// validateIdentityMap checks a listener's identity map: a client CA that
// verifies the certificates, and static entries from the hex SHA-256 of a
// public key to one partner.
func validateIdentityMap(in Instance, l Listener, lp, ip Path, tls map[string]TLSProfile, fail func(Code, Path, string, ...Source)) {
	ref, p := l.IdentityMap, lp.Child("smtpd.identity_map_ref")
	if ref == "" {
		return
	}

	if auth := tls[string(l.TLSProfile)].ClientAuth; auth != "verify_if_given" && auth != "require_and_verify" {
		fail(CodeConflict, p, "a tls.profiles entry with tls.client_auth verify_if_given or require_and_verify")
	}

	m, ok := in.Maps[ref]
	mp := ip.Child("lookup.maps").Child(ref)

	switch {
	case !ok:
		fail(CodeUnknownReference, p, "the name of a lookup.maps entry of this instance")

		return
	case refuseRegexp(m, mp, "partner identities", fail):
		return
	case m.List():
		for _, member := range knownMembers(in, m) {
			sub := l
			sub.IdentityMap = member
			validateIdentityMap(in, sub, lp, ip, tls, fail)
		}

		return
	case m.Dynamic():
		if m.Service != "" && m.Service != "map" {
			fail(CodeConflict, mp.Child("lookup.service"), "map for partner identities")
		}

		return
	}

	validateIdentityEntries(m, mp, fail)
}

func validateIdentityEntries(m LookupMap, mp Path, fail func(Code, Path, string, ...Source)) {
	seen := map[string]string{}

	for _, k := range sortedKeys(m.Entries) {
		ep := mp.Child("lookup.entries").Child(k)
		key := FingerprintKey(k)

		switch v := m.Entries[k]; {
		case !validSHA256(k):
			fail(CodeInvalidValue, ep, "the SHA-256 of a client's public key: 64 hex digits, optionally in colon-separated pairs")
		case seen[key] != "":
			fail(CodeConflict, ep, "a key that differs from "+seen[key]+" in more than its form")
		case len(v) != 1 || !ValidPartner(v[0]):
			fail(CodeInvalidValue, ep, partnerForm)
		}

		seen[key] = k
	}
}

// FingerprintKey is the compared form of a SHA-256 fingerprint.
func FingerprintKey(s string) string { return strings.ToLower(strings.ReplaceAll(s, ":", "")) }

// fingerprint reports a SHA-256 digest as FingerprintKey reads it.
func fingerprint(s string) bool {
	k := FingerprintKey(s)

	return len(k) == 64 && strings.Trim(k, "0123456789abcdef") == ""
}

// PolicyKey is a key of a TLS policy map as delivery asks it: a next hop
// with its port in lower case, or a domain (DomainKey).
func PolicyKey(k string) string {
	if strings.Contains(k, ":") {
		return strings.ToLower(k)
	}

	return DomainKey(k)
}

// validateRelayDefault: relaying without a matching rule is possible only
// where nobody anonymous can connect, on submission listeners and loopback
// addresses; anywhere else the instance would be an open relay (POLICY:
// relay authorization stays effective).
func validateRelayDefault(in Instance, ip Path, c *Config, fail func(Code, Path, string, ...Source)) {
	if in.RelayDefault != "permit" {
		return
	}

	for _, name := range sortedKeys(in.Listeners) {
		l := in.Listeners[name]
		if l.Protocol == "submission" {
			continue
		}

		for _, a := range l.Addresses {
			if !netip.MustParseAddr(a).Unmap().IsLoopback() {
				fail(CodeConflict, ip.Child("smtpd.relay_default"), "reject, or only submission listeners and loopback addresses")
			}
		}
	}

	if in.RoutingDefaults.RelayHost == "" && c.RoutingDefaults.RelayHost == "" {
		fail(CodeRequired, ip.Child("smtpd.relay_default"), "routing.defaults with routing.relayhost_ref for the external recipients it permits")
	}
}

// validateReturnDomain binds the two halves of srsmail's reserved
// return path (M6.1): a served domain whose route returns bounces
// through srsmail needs srsmail's return validation as its recipients
// map, so RCPT checks the null sender and the live issuance before
// acceptance, and a domain validated that way needs such a route, so
// an accepted return never leaves another way (ARCHITECTURE "Reserved
// return path").
func validateReturnDomain(in Instance, d InboundDomain, c *Config, p Path, fail func(Code, Path, string, ...Source)) {
	if d.Class == "virtual_alias" && (in.AliasMap == "" || d.RecipientsMap != "") {
		fail(CodeConflict, p.Child("smtpd.recipient_class"), "lookup.alias_map_ref and no smtpd.recipients_map_ref: a virtual_alias domain has aliases only")
	}

	r, ok := c.Routes[string(d.Route)]
	returnRoute := ok && r.Transport == "srsmail" && r.SRSMail.Mode == "return"

	m, mapped := in.Maps[d.RecipientsMap]
	validated := mapped && m.ConnectionRef != "" && in.Connections[m.ConnectionRef].Type == "srsmail"

	switch {
	case returnRoute && !validated:
		fail(CodeConflict, p.Child("smtpd.recipients_map_ref"), "a map on an srsmail lookup connection: the route returns bounces through srsmail")
	case validated && !returnRoute:
		fail(CodeConflict, p.Child("smtpd.route_ref"), "a route with routing.transport: srsmail and forwarding.mode: return")
	case validated && path.Clean(strings.TrimPrefix(in.Connections[m.ConnectionRef].Endpoint, "unix:")) != path.Clean(strings.TrimPrefix(r.NextHop, "unix:")):
		// RCPT accepts what this srsmail issued: the bounce must go to
		// the same service, or it fails there as expired.
		fail(CodeConflict, p.Child("smtpd.route_ref"), "a return route at the srsmail socket of the recipients map's connection")
	}
}

// validateRedirectProvider requires srsmail behind a redirect input
// (M6.1): a marked redirect relayed through an ordinary relay host would
// leave with its original sender and no SRS, so the instance's effective
// relay host must be an srsmail route in forwarding.mode: redirect. The
// redirect accounts log in, so their listener is a submission listener.
func validateRedirectProvider(in Instance, ip Path, c *Config, fail func(Code, Path, string, ...Source)) {
	found := ""

	for _, name := range slices.Sorted(maps.Keys(in.Listeners)) {
		l := in.Listeners[name]
		if len(l.RedirectAccounts) == 0 {
			continue
		}

		// A submission listener needs its mechanisms (validateAuth).
		if l.Protocol != "submission" {
			fail(CodeConflict, ip.Child("smtpd.listeners").Child(name).Child("smtpd.protocol"), "submission: the redirect accounts log in")
		}

		if found == "" {
			found = name
		}
	}

	if found != "" {
		validateRedirectRelayHost(in, ip, c, found, fail)
	}
}

// validateRedirectRelayHost checks the effective relay host of an
// instance with the redirect input name.
func validateRedirectRelayHost(in Instance, ip Path, c *Config, name string, fail func(Code, Path, string, ...Source)) {
	rh, p := in.RoutingDefaults.RelayHost, ip.Child("routing.defaults").Child("routing.relayhost_ref")
	if rh == "" {
		rh, p = c.RoutingDefaults.RelayHost, Path{"routing.defaults", "routing.relayhost_ref"}
	}

	// A return-mode relay host is refused for every instance above.
	if r, ok := c.Routes[string(rh)]; !ok || r.Transport != "srsmail" {
		fail(CodeConflict, p, "an srsmail route in forwarding.mode: redirect: smtpd.listeners/"+name+" is a redirect input")
	}
}

// validateFilterSources checks the filters that may hold or discard a
// message (M13.1): each is one of the instance, once.
func validateFilterSources(in Instance, ip Path, fail func(Code, Path, string, ...Source)) {
	for key, list := range map[string][]FilterSource{"smtpd.hold_sources": in.HoldSources, "smtpd.discard_sources": in.DiscardSources} {
		seen := map[string]bool{}

		for i, s := range list {
			p := ip.Child(key).Index(i).Child("smtpd.milter_ref")

			if _, ok := in.MilterFilters[s.MilterRef]; !ok {
				fail(CodeUnknownReference, p, "the name of a milter.filters entry of this instance")
			}

			if seen[s.MilterRef] {
				fail(CodeConflict, p, "each filter once")
			}

			seen[s.MilterRef] = true
		}
	}
}

// validateFindings checks the trusted filters and the rules that use their
// results (M17.4): a rule needs a source for its check and stands behind that
// filter's own enforced entry on the same listeners, or its finding would always
// be unknown.
func validateFindings(in Instance, ip Path, fail func(Code, Path, string, ...Source)) {
	seen := map[string]bool{}

	for i, s := range in.FindingSources {
		p := ip.Child("smtpd.finding_sources").Index(i).Child("smtpd.milter_ref")

		switch m, ok := in.MilterFilters[s.MilterRef]; {
		case !ok:
			fail(CodeUnknownReference, p, "the name of a milter.filters entry of this instance")
		case seen[s.MilterRef]:
			fail(CodeConflict, p, "each filter once")
		case !m.Permissions.AddHeaders && !m.Permissions.ChangeHeaders:
			fail(CodeConflict, p, "a filter with milter.add_headers, which reports in a header field")
		}

		seen[s.MilterRef] = true
	}

	if id := in.AuthservID; id != "" && strings.ContainsAny(id, " \t\r\n;()\"") {
		fail(CodeInvalidValue, ip.Child("smtpd.authserv_id"), "a host name or another single word")
	}

	for _, l := range []struct {
		key   string
		rules []StageRule
	}{{"smtpd.connect_rules", in.ConnectRules}, {"smtpd.helo_rules", in.HeloRules}, {"smtpd.before_data_rules", in.BeforeDataRules}} {
		for i, r := range l.rules {
			if len(r.When.Findings) > 0 {
				fail(CodeConflict, ip.Child(l.key).Index(i).Child("smtpd.when").Child("smtpd.findings"), "smtpd.end_of_message_rules, since a filter reports at the end of the message")
			}
		}
	}

	for i, r := range in.EndOfMessageRules {
		for j, f := range r.When.Findings {
			if !in.reported(in.EndOfMessageRules[:i], r.When.Listeners, f.Check) {
				fail(CodeRequired, ip.Child("smtpd.end_of_message_rules").Index(i).Child("smtpd.when").Child("smtpd.findings").Index(j),
					"an enforced entry before this one, for the same listeners, of a filter in smtpd.finding_sources that reports "+f.Check)
			}
		}
	}
}

// reported: one of the rules asks a source of check for every message of the
// listeners.
func (in Instance) reported(rules []StageRule, listeners []string, check string) bool {
	return slices.ContainsFunc(rules, func(r StageRule) bool {
		return r.MilterRef != "" && r.Mode != "observe" && scopesOverlap(r.When.Listeners, listeners) && slices.ContainsFunc(in.FindingSources, func(s FindingSource) bool {
			return s.MilterRef == r.MilterRef && (len(s.Checks) == 0 || slices.Contains(s.Checks, check))
		})
	})
}

// validateSigning checks the signing keys (M17.4).
func validateSigning(in Instance, ip Path, fail func(Code, Path, string, ...Source)) {
	s, p := in.Signing, ip.Child("cleanup.signing")

	if len(s.Domains) == 0 && (len(s.ClientIPs) > 0 || s.ARCDomain != "") {
		fail(CodeRequired, p.Child("cleanup.domains"), "the domains to sign for, with their keys")
	}

	for _, name := range sortedKeys(s.Domains) {
		dp := p.Child("cleanup.domains").Child(name)

		if DomainKey(name) != name || !strings.Contains(name, ".") {
			fail(CodeInvalidValue, dp, "a domain in lower case, an internationalized one as its A-label")
		}

		selectors := map[string]bool{}

		for i, k := range s.Domains[name].Keys {
			if selectors[k.Selector] {
				fail(CodeConflict, dp.Child("cleanup.keys").Index(i).Child("cleanup.dkim_selector"), "each selector once")
			}

			selectors[k.Selector] = true
		}
	}

	if s.ARCDomain == "" {
		return
	}

	if _, ok := s.Domains[s.ARCDomain]; !ok && len(s.Domains) > 0 {
		fail(CodeUnknownReference, p.Child("cleanup.arc_domain"), "a domain of cleanup.domains, whose first key seals")
	}

	if len(in.FindingSources) == 0 {
		fail(CodeRequired, ip.Child("smtpd.finding_sources"), "the filter whose results an ARC set reports")
	}
}

// validateHoldArea checks the thresholds of the hold area (M13.1).
func validateHoldArea(in Instance, ip Path, fail func(Code, Path, string, ...Source)) {
	if in.Hold.CriticalPercent < in.Hold.WarningPercent {
		fail(CodeConflict, ip.Child("queue.hold").Child("queue.critical_percent"), "at least queue.warning_percent")
	}

	if in.HoldNotifyByMail && in.Postmaster == "" {
		fail(CodeRequired, ip.Child("core.postmaster"), "an address, here or globally, for queue.hold_notify_by_mail_enabled")
	}
}
