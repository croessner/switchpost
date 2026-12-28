package config

import (
	"cmp"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/croessner/switchpost/internal/ipc/queuewire"
)

// validate applies the checks that span fields: inherited values,
// references, uniqueness and overlapping resources. It runs only on a
// structurally valid model, so every path below exists in the source.
func validate(d *decoder, c *Config) {
	// at locates a path: the value itself, or else the earliest value from
	// the file below its nearest ancestor. Defaults have no position.
	at := func(p Path) Source {
		for q := p; len(q) > 0; q = q[:len(q)-1] {
			best := Source{}

			for _, l := range d.leaves {
				if l.Origin != "file" || !l.Path.HasPrefix(q) {
					continue
				}

				if l.Path.Equal(q) {
					return l.Source
				}

				if best.Line == 0 || l.Source.Line < best.Line || (l.Source.Line == best.Line && l.Source.Column < best.Column) {
					best = l.Source
				}
			}

			if best.Line != 0 {
				return best
			}
		}

		return Source{File: d.file}
	}

	fail := func(code Code, p Path, expected string, related ...Source) {
		d.diags = append(d.diags, Diagnostic{Level: LevelError, Code: code, Path: p, Expected: expected, Source: at(p), Related: related})
	}

	validateHasInstance(c, fail)

	// Route names become metric label values and log keys, so they use
	// the same bounded charset (telemetry contract).
	validateRouteNames(c, fail)
	validateOTel(c, fail)
	validateProfiles(c, fail)
	validateLookupHelper(c, fail)
	validateNauthilus(c, fail)
	validateDNS(c, fail)
	validateTLSRPT(c, fail)
	validateMCP(c, fail)
	validateJMAPService(c, fail)
	validateBudgets(c, fail)
	validateQuotas(c, fail, at)
	validateRouteSelection(c, fail)
	validateSelectionLoops(c, fail, at)
	validateSenderRoutes(c, fail)
	validatePolicyMaps(c, fail)
	validateBind(c, fail)
	validateDSN(c, fail)
	validateAdmission(c, fail)
	validateRejectPolicy(c, fail)
	validateRejectFooters(c, fail)
	validateRestrictionClasses(c, fail)
	validateDKIM2(c, fail)
	validateAdmin(c, fail)
	validateAdminRemote(c, fail)
	validateOutput(c, fail)
	validatePrometheus(c, fail)

	ports := map[int64][]binding{}
	dirs := map[string]Path{}

	for _, name := range sortedKeys(c.Instances) {
		in := c.Instances[name]
		ip := Path{"core.instances", name}

		if in.Postmaster == "" && c.Postmaster == "" {
			fail(CodeRequired, ip.Child("core.postmaster"), "an instance or global postmaster address")
		}

		validateDomains(in, ip, c, fail, at)
		validatePostmaster(in, ip, c, fail)
		validateExtensions(in, ip, fail)
		validateRedirectDomains(in, ip, c, fail)
		validateListeners(in, ip, ports, c.TLS, fail, at)
		validateAuth(in, ip, c, fail)
		validatePolicy(in, ip, c, fail)
		validateLoops(in, ip, c, fail, at)
		warnUnrestricted(d, in, ip, at)
		warnPolicy(d, in, ip, at)
		warnSigningLimit(d, in, ip, at)
		warnShadowedRoutes(d, in, ip, at)
		validateStore(in, ip, c, dirs, fail, at)

		if in.Retry.InitialInterval > in.Retry.MaxInterval {
			fail(CodeConflict, ip.Child("queue.retry").Child("queue.initial_interval"), "at most queue.max_interval")
		}

		validateRetryProfiles(in, ip, fail)
		validateGRPCRelay(c, in, ip, fail)
		validateJMAPSubmit(c, in, ip, fail)
	}

	validateTCPListens(c, ports, fail, at)
}

// validateHasInstance refuses a configuration that describes no program: only
// the services outside an instance do without one.
func validateHasInstance(c *Config, fail func(Code, Path, string, ...Source)) {
	if len(c.Instances) == 0 && c.TLSRPTService.Listen == "" && c.MCPService.Listen == "" && c.JMAPService.Listen == "" {
		fail(CodeRequired, Path{"core.instances"}, "an instance, or a service that needs none: tlsrpt.service, mcp.service or jmap.service")
	}
}

// validateRetryProfiles refuses a profile that would retry sooner than
// queue.retry: advice never shortens a required delay (M7.1).
func validateRetryProfiles(in Instance, ip Path, fail func(Code, Path, string, ...Source)) {
	for name, r := range in.RetryProfiles {
		p := ip.Child("queue.retry_profiles").Child(name)

		switch {
		case r.InitialInterval > r.MaxInterval:
			fail(CodeConflict, p.Child("queue.initial_interval"), "at most queue.max_interval")
		case r.InitialInterval < in.Retry.InitialInterval:
			fail(CodeConflict, p.Child("queue.initial_interval"), "at least queue.initial_interval of queue.retry; a profile never shortens the delay")
		case r.MaxInterval < in.Retry.MaxInterval:
			fail(CodeConflict, p.Child("queue.max_interval"), "at least queue.max_interval of queue.retry; a profile never shortens the delay")
		}
	}
}

// validateExtensions checks the ceiling smtpd.extensions: it may leave out
// what a client can do without, never what the listeners' own settings ask
// for or what every reply of this server relies on.
func validateExtensions(in Instance, ip Path, fail func(Code, Path, string, ...Source)) {
	if len(in.Extensions) == 0 {
		return
	}

	p := ip.Child("smtpd.extensions")
	need := map[string]string{"SIZE": "every listener announces its size limit", "ENHANCEDSTATUSCODES": "every reply carries its enhanced code"}

	for _, name := range sortedKeys(in.Listeners) {
		l := in.Listeners[name]
		if l.TLSMode == "starttls" || l.TLSMode == "starttls_required" {
			need["STARTTLS"] = "a listener has smtpd.tls_mode " + l.TLSMode
		}

		if len(l.AuthMechanisms) > 0 {
			need["AUTH"] = "a listener has smtpd.auth_mechanisms"
		}
	}

	for _, name := range sortedKeys(need) {
		if !slices.Contains(in.Extensions, name) {
			fail(CodeConflict, p, name+" too: "+need[name])
		}
	}
}

// validatePostmaster requires that the effective postmaster of an
// instance that serves domains is an address at one of them, so that the
// bare <Postmaster> has a concrete delivery path (design r2 D8). The
// notices of the instance keep going to core.postmaster, so it needs one
// beside smtpd.postmaster_target too.
func validatePostmaster(in Instance, ip Path, c *Config, fail func(Code, Path, string, ...Source)) {
	pm, p := in.Postmaster, ip.Child("core.postmaster")
	if pm == "" {
		pm, p = c.Postmaster, Path{"core.postmaster"}
	}

	validateServedMailbox(pm, p, in, c, fail)
	validateServedMailbox(in.PostmasterTarget, ip.Child("smtpd.postmaster_target"), in, c, fail)
}

func validateServedMailbox(pm string, p Path, in Instance, c *Config, fail func(Code, Path, string, ...Source)) {
	if pm == "" || len(in.InboundDomains) == 0 {
		return
	}

	domain := strings.ToLower(pm[strings.LastIndexByte(pm, '@')+1:])

	for _, d := range in.InboundDomains {
		if strings.ToLower(d.Domain) != domain {
			continue
		}

		// srsmail's return domain delivers only bounces to its issued
		// addresses (M6.1): Postmaster mail from anyone would fail there.
		if r := c.Routes[string(d.Route)]; r.Transport == "srsmail" && r.SRSMail.Mode == "return" {
			fail(CodeConflict, p, "an address at a served domain whose route is no srsmail route in forwarding.mode: return")
		}

		return
	}

	fail(CodeConflict, p, "an address at a domain the instance serves (smtpd.inbound_domains)")
}

// validateRedirectDomains refuses a served domain on an srsmail
// redirect route: its mailboxes are local, so neither a redirect to
// them nor an alias target there may leave as an external branch, and
// mail from anyone, its Postmaster included, is no redirect (RFC 5321
// §4.5.1). srsmail's return domain takes a route in return mode.
func validateRedirectDomains(in Instance, ip Path, c *Config, fail func(Code, Path, string, ...Source)) {
	for i, d := range in.InboundDomains {
		if r := c.Routes[string(d.Route)]; r.Transport == "srsmail" && r.SRSMail.Mode != "return" {
			fail(CodeConflict, ip.Child("smtpd.inbound_domains").Index(i).Child("smtpd.route_ref"), "a route that delivers locally: a served domain never takes an srsmail redirect route")
		}
	}
}

// validateLoops refuses a route of a served domain whose next hop is a
// listening endpoint of the same instance (design r2 §12). A route to
// another instance is allowed. Host names other than localhost are not
// resolved at load. A loop across hosts ends at
// smtpd.max_received_headers, which cleanup enforces.
func validateLoops(in Instance, ip Path, c *Config, fail func(Code, Path, string, ...Source), at func(Path) Source) {
	for i, dom := range in.InboundDomains {
		r, ok := c.Routes[string(dom.Route)]
		if !ok {
			continue
		}

		if lp, loop := loopsBack(in, ip, c, r); loop {
			fail(CodeConflict, ip.Child("smtpd.inbound_domains").Index(i).Child("smtpd.route_ref"), "a route whose next hop is not a listener of this instance", at(lp))
		}
	}

	relay, rp := in.RoutingDefaults.RelayHost, ip.Child("routing.defaults").Child("routing.relayhost_ref")
	if relay == "" {
		relay, rp = c.RoutingDefaults.RelayHost, Path{"routing.defaults", "routing.relayhost_ref"}
	}

	if r, ok := c.Routes[string(relay)]; ok {
		if lp, loop := loopsBack(in, ip, c, r); loop {
			fail(CodeConflict, rp, "a relay host whose next hop is not a listener of this instance", at(lp))
		}
	}
}

// loopsBack reports a listener of in that route r reaches: its own next
// hop, or for an srsmail route the next hop of its unmarked route, which
// takes vacation replies and notifications (RFC 5321 §6.3).
func loopsBack(in Instance, ip Path, c *Config, r Route) (Path, bool) {
	hops := []string{r.NextHop}
	if u, ok := c.Routes[string(r.SRSMail.UnmarkedRoute)]; ok && r.Transport == "srsmail" {
		hops = append(hops, u.NextHop)
	}

	for _, h := range hops {
		if hosts, port, ok := hopAddress(h); ok {
			if lp, loop := listensOn(in, ip, hosts, port); loop {
				return lp, true
			}
		}
	}

	return nil, false
}

// listensOn reports the first listener address of in that one of hosts
// on port reaches.
func listensOn(in Instance, ip Path, hosts []netip.Addr, port int64) (Path, bool) {
	for _, lname := range sortedKeys(in.Listeners) {
		l := in.Listeners[lname]
		if l.Port != port {
			continue
		}

		for k, a := range l.Addresses {
			addr := netip.MustParseAddr(a).Unmap()

			for _, h := range hosts {
				if overlaps(h, addr) {
					return ip.Child("smtpd.listeners").Child(lname).Child("smtpd.addresses").Index(k), true
				}
			}
		}
	}

	return nil, false
}

// hopAddress returns the addresses and port of a host:port next hop with
// an IP literal or localhost.
func hopAddress(hop string) ([]netip.Addr, int64, bool) {
	host, ps, err := net.SplitHostPort(hop)
	if err != nil {
		return nil, 0, false
	}

	port, err := strconv.ParseInt(ps, 10, 64)
	if err != nil {
		return nil, 0, false
	}

	if strings.EqualFold(host, "localhost") {
		return []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.IPv6Loopback()}, port, true
	}

	a, err := netip.ParseAddr(host)
	if err != nil {
		return nil, 0, false
	}

	return []netip.Addr{a.Unmap()}, port, true
}

// validateSpools refuses staging and queue directories that are shared
// with or nested in another spool of any instance.
// validateStore checks the fields of the selected store type.
func validateStore(in Instance, ip Path, c *Config, dirs map[string]Path, fail func(Code, Path, string, ...Source), at func(Path) Source) {
	sp := ip.Child("queue.store")

	switch in.Store.Type {
	case "file":
		if in.Store.Directory == "" {
			fail(CodeRequired, sp.Child("queue.directory"), "the file store's directory")
		}

		for _, f := range []struct {
			set bool
			key string
		}{
			{in.Store.ProfileRef != "", "queue.profile_ref"}, {in.Store.Namespace != "", "queue.namespace"}, {in.Store.ChunkBytes != 0, "queue.chunk_bytes"},
			{in.Store.ReclaimBatchBytes != 0, "queue.reclaim_batch_bytes"}, {in.Store.ReclaimInterval != 0, "queue.reclaim_interval"}, {in.Store.Shared, "queue.shared"}, {in.Store.AcceptTimeline != 0, "queue.accept_timeline"},
		} {
			if f.set {
				fail(CodeConflict, sp.Child(f.key), "no PostgreSQL field with queue.type file")
			}
		}
	case "postgresql":
		if in.Store.Directory != "" {
			fail(CodeConflict, sp.Child("queue.directory"), "no directory with queue.type postgresql")
		}

		if s := in.Store; s.ReclaimBatchBytes > 0 && s.ReclaimBatchBytes < cmp.Or(s.ChunkBytes, 1<<20) {
			fail(CodeConflict, sp.Child("queue.reclaim_batch_bytes"), "at least queue.chunk_bytes")
		}

		if in.ReserveBytes != 0 {
			fail(CodeConflict, ip.Child("queue.reserve_bytes"), "none with queue.type postgresql, whose server keeps the files")
		}

		if _, ok := c.PostgreSQL[string(in.Store.ProfileRef)]; !ok {
			fail(CodeUnknownReference, sp.Child("queue.profile_ref"), "the name of a postgresql.profiles entry")
		}

		if !routeName(in.Store.Namespace) || strings.Contains(in.Store.Namespace, ".") {
			fail(CodeInvalidValue, sp.Child("queue.namespace"), "a namespace of 1 to 63 characters a-z, 0-9, '_' or '-'")
		}
	}

	validateLoad(in, ip, fail)
	validateSpools(in, ip, dirs, fail, at)
}

var defaultConcurrency = defaultsOf[Concurrency]()

// ResultReserve is the end of a lease that a delivery keeps to record its result.
const ResultReserve = Duration(10 * time.Second)

// validateLoad checks the lease terms and the overload thresholds (M15.1).
func validateLoad(in Instance, ip Path, fail func(Code, Path, string, ...Source)) {
	if len(in.Listeners) == 0 && in.GRPCRelay.Listen == "" && !in.JMAPSubmit.Enabled {
		fail(CodeRequired, ip.Child("smtpd.listeners"), "a listener, or grpc.relay or jmap.submit as the instance's only input")
	}

	l, lp := in.Lease, ip.Child("queue.lease")

	// Two renewals may fail before a lease ends.
	if l.RenewInterval*3 > l.Duration {
		fail(CodeConflict, lp.Child("queue.renew_interval"), "at most a third of queue.duration")
	}

	if l.Duration > l.MaxDuration {
		fail(CodeConflict, lp.Child("queue.duration"), "at most queue.max_duration")
	}

	if a := in.SMTPTimeouts.Attempt; a > 0 && a+ResultReserve >= l.MaxDuration {
		fail(CodeConflict, ip.Child("smtp.timeouts").Child("smtp.attempt"), "less than queue.max_duration of queue.lease with ten seconds left to record the result")
	}

	validateConcurrency(in, ip, fail)

	o, op := in.Overload, ip.Child("queue.overload")
	if o.ThrottlePercent > 0 && o.RefusePercent > 0 && o.ThrottlePercent >= o.RefusePercent {
		fail(CodeConflict, op.Child("queue.throttle_percent"), "below queue.refuse_percent")
	}

	lowest := o.RefusePercent
	if o.ThrottlePercent > 0 {
		lowest = o.ThrottlePercent
	}

	if lowest > 0 && o.ReleasePercent >= lowest {
		fail(CodeConflict, op.Child("queue.release_percent"), "below the lowest threshold in use")
	}
}

// validateConcurrency checks the bounds of parallel deliveries against their total.
func validateConcurrency(in Instance, ip Path, fail func(Code, Path, string, ...Source)) {
	// A default above a lowered total has no effect and is no mistake.
	if q, d := in.Concurrency, defaultConcurrency(); q.PerNextHop > max(q.MaxActive, d.PerNextHop) || q.PerRecipientDom > max(q.MaxActive, d.PerRecipientDom) {
		fail(CodeConflict, ip.Child("queue.concurrency"), "queue.max_per_next_hop and queue.max_per_recipient_domain at most queue.max_active_deliveries")
	}

	if in.TargetOutage.MaxProbes > in.Concurrency.MaxActive {
		fail(CodeConflict, ip.Child("smtp.target_outage").Child("smtp.max_probes"), "at most queue.max_active_deliveries")
	}
}

// validateProfiles checks the PostgreSQL endpoints this build can use.
func validateProfiles(c *Config, fail func(Code, Path, string, ...Source)) {
	for _, name := range sortedKeys(c.TLS) {
		p := c.TLS[name]
		if !p.VerifyServer {
			fail(CodeValueNotImplemented, Path{"tls.profiles", name, "tls.verify_server"}, "true; a client always verifies the server")
		}

		validateSNI(p, Path{"tls.profiles", name}, fail)

		verifies := p.ClientAuth == "verify_if_given" || p.ClientAuth == "require_and_verify"

		switch {
		case verifies && p.ClientCAFile == "":
			fail(CodeConflict, Path{"tls.profiles", name, "tls.client_ca_file"}, "a CA file when tls.client_auth verifies")
		case !verifies && p.ClientCAFile != "":
			fail(CodeConflict, Path{"tls.profiles", name, "tls.client_ca_file"}, "no CA file when tls.client_auth is none or request")
		case p.ClientCRLFile != "" && p.ClientCAFile == "":
			fail(CodeConflict, Path{"tls.profiles", name, "tls.client_crl_file"}, "a CRL file only with tls.client_ca_file")
		}
	}

	for _, name := range sortedKeys(c.PostgreSQL) {
		if p := c.PostgreSQL[name]; p.ReservedDispatch >= p.PoolSize {
			fail(CodeConflict, Path{"postgresql.profiles", name, "postgresql.reserved_dispatch_connections"}, "less than postgresql.pool_size")
		}

		validatePostgreSQL(c, c.PostgreSQL[name], Path{"postgresql.profiles", name}, fail)
	}
}

// validatePostgreSQL checks an endpoint: a socket needs no TLS, a host
// verified TLS.
func validatePostgreSQL(c *Config, pg PostgreSQLProfile, p Path, fail func(Code, Path, string, ...Source)) {
	host, _, err := PostgreSQLEndpoint(pg.Endpoint)
	if err != nil {
		fail(CodeInvalidValue, p.Child("postgresql.endpoint"), "a Unix socket file such as /run/postgresql/.s.PGSQL.5432, or host:port")

		return
	}

	_, known := c.TLS[string(pg.TLSProfile)]

	switch socket := strings.HasPrefix(host, "/"); {
	case socket && pg.TLSProfile != "":
		fail(CodeConflict, p.Child("postgresql.tls_profile_ref"), "a host:port endpoint: a Unix socket has no TLS")
	case !socket && pg.TLSProfile == "":
		fail(CodeRequired, p.Child("postgresql.tls_profile_ref"), "a TLS profile whose CA verifies the server: a network connection is always protected")
	case pg.TLSProfile != "" && !known:
		fail(CodeUnknownReference, p.Child("postgresql.tls_profile_ref"), "the name of a tls.profiles entry")
	case !socket && !pg.Password.IsSet() && len(c.TLS[string(pg.TLSProfile)].Certificates) == 0:
		fail(CodeRequired, p.Child("postgresql.password"), "a password, or a client certificate in the TLS profile")
	}
}

// validateSNI checks the names of tls.sni: a client sends a host name in
// A-label form, compared without case.
func validateSNI(p TLSProfile, at Path, fail func(Code, Path, string, ...Source)) {
	seen := map[string]bool{}

	for _, name := range sortedKeys(p.SNI) {
		np := at.Child("tls.sni").Child(name)

		switch key := strings.ToLower(name); {
		case !validHostname(name):
			fail(CodeInvalidValue, np, "a DNS host name, internationalized ones as A-labels")
		case seen[key]:
			fail(CodeConflict, np, "one entry per name, compared without case")
		default:
			seen[key] = true
		}
	}

	if len(p.SNI) > 0 && len(p.Certificates) == 0 {
		fail(CodeConflict, at.Child("tls.certificates"), "a certificate for clients that name no server or another one")
	}
}

// PostgreSQLEndpoint splits an endpoint: a socket file into its directory
// and the port that names it (.s.PGSQL.<port>), a host:port into both.
func PostgreSQLEndpoint(endpoint string) (host string, port uint16, err error) {
	var num string

	if strings.HasPrefix(endpoint, "/") {
		dir, file := path.Split(endpoint)

		n, ok := strings.CutPrefix(file, ".s.PGSQL.")
		if !ok || path.Clean(endpoint) != endpoint || len(endpoint) > 100 {
			return "", 0, errors.New("config: not a PostgreSQL socket file")
		}

		host, num = path.Clean(dir), n
	} else {
		h, p, err := net.SplitHostPort(endpoint)
		if _, aerr := netip.ParseAddr(h); err != nil || aerr != nil && !validHostname(h) {
			return "", 0, errors.New("config: not a host:port endpoint")
		}

		host, num = h, p
	}

	n, err := strconv.ParseUint(num, 10, 16)
	if err != nil || n == 0 || strconv.FormatUint(n, 10) != num {
		return "", 0, errors.New("config: not a PostgreSQL port")
	}

	return host, uint16(n), nil
}

func validateSpools(in Instance, ip Path, dirs map[string]Path, fail func(Code, Path, string, ...Source), at func(Path) Source) {
	for _, dir := range []struct {
		path  string
		field Path
	}{
		{in.Staging.Directory, ip.Child("cleanup.staging").Child("cleanup.directory")},
		{in.Store.Directory, ip.Child("queue.store").Child("queue.directory")},
	} {
		if dir.path == "" {
			continue
		}

		for other, op := range dirs {
			if nested(dir.path, other) {
				fail(CodeConflict, dir.field, "a directory not shared with or nested in another spool", at(op))
			}
		}

		dirs[dir.path] = dir.field
	}
}

func validateDomains(in Instance, ip Path, c *Config, fail func(Code, Path, string, ...Source), at func(Path) Source) {
	seen := map[string]Path{}

	for i, dom := range in.InboundDomains {
		dp := ip.Child("smtpd.inbound_domains").Index(i)
		key, field := strings.ToLower(dom.Domain), "smtpd.domain"

		switch {
		case oneSource(dom) != 1:
			fail(CodeConflict, dp.Child("smtpd.domain"), "one of smtpd.domain, smtpd.domain_map_ref and smtpd.recipient_service_ref")
		case dom.RecipientService != "":
			key, field = "service "+dom.RecipientService, "smtpd.recipient_service_ref"
			validateRecipientService(in, dom, dp, ip, c, fail)
		case dom.DomainMap != "":
			key, field = "map "+dom.DomainMap, "smtpd.domain_map_ref"
			validateDomainMap(in, dom, dp, ip, c, fail)
		}

		if prev, dup := seen[key]; dup {
			fail(CodeConflict, dp.Child(field), "each served domain and domain map once per instance", at(prev))
		}

		seen[key] = dp.Child(field)

		if dom.Domain != "" && slices.ContainsFunc(in.InboundDomains[:i], func(d InboundDomain) bool { return d.Domain == "" }) {
			fail(CodeConflict, dp.Child("smtpd.domain"), "static domains come before every smtpd.domain_map_ref and smtpd.recipient_service_ref, so reports and route previews, which know static domains only, agree with receive")
		}

		if dom.RecipientService == "" && len(dom.Routes) > 0 {
			fail(CodeConflict, dp.Child("smtpd.route_allowlist_ref"), "smtpd.route_allowlist_ref only with smtpd.recipient_service_ref")
		}

		if dom.Route == "" {
			fail(CodeRequired, dp.Child("smtpd.route_ref"), "a route, here or for the domain's class in routing.defaults: routing.relay_transport_ref for relay, else routing.mailbox_transport_ref")
		} else if _, ok := c.Routes[string(dom.Route)]; !ok {
			fail(CodeUnknownReference, dp.Child("smtpd.route_ref"), "the name of a routing.routes entry")
		}
	}
}

// oneSource counts what says which domains an entry serves.
func oneSource(d InboundDomain) int {
	n := 0

	for _, s := range []string{d.Domain, d.DomainMap, d.RecipientService} {
		if s != "" {
			n++
		}
	}

	return n
}

// validateRecipientService checks an entry whose service answers for whole addresses
// (M17.2): it replaces the domain, the recipients map and the alias map there.
func validateRecipientService(in Instance, dom InboundDomain, dp, ip Path, c *Config, fail func(Code, Path, string, ...Source)) {
	p := dp.Child("smtpd.recipient_service_ref")

	switch m, ok := in.Maps[dom.RecipientService]; {
	case !ok:
		fail(CodeUnknownReference, p, "the name of a lookup.maps entry of this instance")
	case m.Service != "recipient":
		fail(CodeConflict, ip.Child("lookup.maps").Child(dom.RecipientService).Child("lookup.service"), "recipient for a recipient service")
	}

	if dom.RecipientsMap != "" {
		fail(CodeConflict, dp.Child("smtpd.recipients_map_ref"), "no recipients map: the service knows the recipients")
	}

	if dom.Class == "virtual_alias" {
		fail(CodeConflict, dp.Child("smtpd.recipient_class"), "a class with mailboxes: the service says which address is an alias")
	}

	for i, name := range append([]string{string(dom.Route)}, dom.Routes...) {
		at := dp.Child("smtpd.route_ref")
		if i > 0 {
			at = dp.Child("smtpd.route_allowlist_ref").Index(i - 1)
		}

		switch r, ok := c.Routes[name]; {
		case !ok && i > 0:
			fail(CodeUnknownReference, at, "the name of a routing.routes entry")
		case r.Transport == "srsmail":
			fail(CodeConflict, at, "a route that delivers locally, not an srsmail route")
		}
	}
}

// validateDomainMap checks an inbound domain given by a map (M5.3): a
// keyed map the domain is looked up in, never srsmail's, whose domains
// deliver locally and are no return domain.
func validateDomainMap(in Instance, dom InboundDomain, dp, ip Path, c *Config, fail func(Code, Path, string, ...Source)) {
	p := dp.Child("smtpd.domain_map_ref")

	m, ok := in.Maps[dom.DomainMap]
	if !ok {
		fail(CodeUnknownReference, p, "the name of a lookup.maps entry of this instance")

		return
	}

	members := []LookupMap{m}
	if m.List() {
		members = members[:0]
		for _, ref := range m.MapsRef {
			members = append(members, in.Maps[ref])
		}
	}

	for _, mm := range members {
		switch {
		case mm.ConnectionRef != "" && in.Connections[mm.ConnectionRef].Type == "srsmail":
			fail(CodeConflict, p, "a map that is no srsmail lookup: srsmail's return domain is a static entry")
		case mm.ConnectionRef != "" && mm.Service != "map":
			fail(CodeConflict, ip.Child("lookup.maps").Child(dom.DomainMap).Child("lookup.service"), "map for a domain map")
		}
	}

	if r := c.Routes[string(dom.Route)]; r.Transport == "srsmail" {
		fail(CodeConflict, dp.Child("smtpd.route_ref"), "a route that delivers locally, not an srsmail route")
	}
}

// binding is one configured listening address.
type binding struct {
	addr netip.Addr
	path Path
	// dual marks a socket whose "::" takes IPv4 too; an SMTP listener's never does.
	dual bool
}

// overlaps reports whether two addresses on the same port cannot both be bound:
// equal ones, or an unspecified address beside another of its family.
func overlaps(a, b netip.Addr) bool {
	return a == b || a.Is4() == b.Is4() && (a.IsUnspecified() || b.IsUnspecified())
}

func (b binding) overlaps(o binding) bool {
	return overlaps(b.addr, o.addr) || b.covers(o.addr) || o.covers(b.addr)
}

func (b binding) covers(a netip.Addr) bool {
	return b.dual && a.Is4() && b.addr == netip.IPv6Unspecified()
}

func validateListeners(in Instance, ip Path, ports map[int64][]binding, tls map[string]TLSProfile, fail func(Code, Path, string, ...Source), at func(Path) Source) {
	for _, lname := range sortedKeys(in.Listeners) {
		l := in.Listeners[lname]
		lp := ip.Child("smtpd.listeners").Child(lname)

		for i, a := range l.Addresses {
			addr := netip.MustParseAddr(a).Unmap()
			ap := lp.Child("smtpd.addresses").Index(i)
			own := binding{addr: addr, path: ap}

			for _, b := range ports[l.Port] {
				if own.overlaps(b) {
					fail(CodeConflict, ap, "an address and port not overlapping another listener, including wildcard and dual-stack bindings", at(b.path))
				}
			}

			ports[l.Port] = append(ports[l.Port], own)
		}

		if l.MaxConnections > in.MaxConnections {
			fail(CodeConflict, lp.Child("smtpd.max_connections"), "at most the instance smtpd.max_connections")
		}

		validateListenerTLS(l, lp, tls, fail)
		validateIdentityMap(in, l, lp, ip, tls, fail)
		validateProxyProtocol(l.ProxyProtocol, lp.Child("smtpd.proxy_protocol"), fail)
		validateXClient(l, lp.Child("smtpd.xclient"), fail)
		validateXForward(l, lp.Child("smtpd.xforward"), fail)
	}
}

// validateXClient requires peers and attributes together, refuses LMTP
// and refuses a PROXY listener: the intermediary must be identified by
// its own socket address, and one listener has one source of the client
// address (docs/addresses-and-provenance.md "Trust and errors").
func validateXClient(l Listener, xp Path, fail func(Code, Path, string, ...Source)) {
	x := l.XClient

	switch {
	case len(x.TrustedPeers) == 0 && len(x.Attributes) == 0:
		return
	case len(x.TrustedPeers) == 0:
		fail(CodeRequired, xp.Child("smtpd.trusted_peers"), "the intermediaries allowed to send XCLIENT")
	case len(x.Attributes) == 0:
		fail(CodeRequired, xp.Child("smtpd.attributes"), "the XCLIENT attributes to offer")
	case l.Protocol == "lmtp":
		fail(CodeConflict, xp, "an SMTP or submission listener: LMTP has no XCLIENT")
	case l.ProxyProtocol.Version == "v1" || l.ProxyProtocol.Version == "v2":
		fail(CodeConflict, xp, "a listener without smtpd.proxy_protocol: a PROXY header is the listener's source of the client address")
	}

	uniqueAttributes(x.Attributes, xp, "smtpd.attributes", fail)
}

// validateProxyProtocol requires trusted peers for a PROXY listener and
// refuses them without one: the header itself authenticates nobody.
func validateProxyProtocol(p ProxyProtocol, pp Path, fail func(Code, Path, string, ...Source)) {
	switch {
	case p.Version != "none" && len(p.TrustedPeers) == 0:
		fail(CodeRequired, pp.Child("smtpd.trusted_peers"), "the proxies allowed to send a PROXY header")
	case p.Version == "none" && len(p.TrustedPeers) > 0:
		fail(CodeConflict, pp.Child("smtpd.version"), "v1 or v2 when smtpd.trusted_peers is set")
	}
}

// submissionTLS says which TLS mode a submission listener needs instead of its own.
func submissionTLS(l Listener) string {
	switch {
	case l.TLSMode != "implicit" && l.TLSMode != "starttls_required":
		return "implicit or starttls_required on a submission listener"
	case l.Port == 465 && l.TLSMode != "implicit", l.Port == 587 && l.TLSMode == "implicit":
		return "implicit on port 465, starttls_required on port 587 (RFC 8314 §3.3)"
	}

	return ""
}

// validateListenerTLS checks a listener's TLS mode against its protocol
// and profile: submission needs TLS before AUTH (RFC 8314 §3.3, RFC 3207
// §4); LMTP has none in this build.
func validateListenerTLS(l Listener, lp Path, tls map[string]TLSProfile, fail func(Code, Path, string, ...Source)) {
	mode := lp.Child("smtpd.tls_mode")

	switch {
	case l.Protocol == "submission" && submissionTLS(l) != "":
		fail(CodeConflict, mode, submissionTLS(l))
	case l.Protocol == "lmtp" && l.TLSMode != "none":
		fail(CodeValueNotImplemented, mode, "none on an LMTP listener")
	case l.TLSMode == "none" && l.TLSProfile != "":
		fail(CodeConflict, mode, "a TLS mode other than none when smtpd.tls_profile_ref is set")
	case l.TLSMode != "none" && l.TLSProfile == "":
		fail(CodeConflict, lp.Child("smtpd.tls_profile_ref"), "a tls.profiles entry for this TLS mode")
	}

	if l.TLSProfile == "" {
		return
	}

	p, ok := tls[string(l.TLSProfile)]
	if !ok {
		fail(CodeUnknownReference, lp.Child("smtpd.tls_profile_ref"), "the name of a tls.profiles entry")

		return
	}

	if len(p.Certificates) == 0 {
		fail(CodeConflict, lp.Child("smtpd.tls_profile_ref"), "a profile with at least one entry in tls.certificates")
	}
}

// nested reports whether two directories are equal or one contains the
// other.
func nested(a, b string) bool {
	rel, err := filepath.Rel(b, a)
	if err == nil && (rel == "." || !strings.HasPrefix(rel, "..")) {
		return true
	}

	rel, err = filepath.Rel(a, b)

	return err == nil && !strings.HasPrefix(rel, "..")
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}

	sort.Strings(keys)

	return keys
}

// warnUnrestricted warns about a listener reachable from other hosts
// without TLS: its clients cannot protect mail or logins on the way.
func warnUnrestricted(d *decoder, in Instance, ip Path, at func(Path) Source) {
	for _, lname := range sortedKeys(in.Listeners) {
		l := in.Listeners[lname]
		if l.TLSMode != "" && l.TLSMode != "none" {
			continue
		}

		for i, a := range l.Addresses {
			if !netip.MustParseAddr(a).Unmap().IsLoopback() {
				p := ip.Child("smtpd.listeners").Child(lname).Child("smtpd.addresses").Index(i)
				d.diags = append(d.diags, Diagnostic{
					Level: LevelWarning, Code: CodeListenerNotRestricted, Path: p,
					Expected: "smtpd.tls_mode starttls, starttls_required or implicit on a listener reachable from other hosts", Source: at(p),
				})

				break
			}
		}
	}
}

// resolveInherited fills values an instance inherits and records them as
// leaves, so config show names the supplying setting.
func resolveInherited(d *decoder, c *Config) {
	byPath := map[string]Leaf{}
	for _, l := range d.leaves {
		byPath[l.Path.String()] = l
	}

	inherit := func(to Path, from Path, key string) {
		src, ok := byPath[from.String()]
		if !ok {
			return
		}

		l := src
		l.Path, l.Origin = to, "inherited from "+key

		if r, ok := d.removed[to.String()]; ok {
			l.Origin += r.note
			l.Displaced = append(append([]Source(nil), r.displaced...), l.Displaced...)
		}

		d.leaves = append(d.leaves, l)
	}

	for _, name := range sortedKeys(c.Instances) {
		in := c.Instances[name]
		ip := Path{"core.instances", name}

		if in.Postmaster == "" {
			in.Postmaster = c.Postmaster

			inherit(ip.Child("core.postmaster"), Path{"core.postmaster"}, "core.postmaster")
		}

		if in.RoutingDefaults.RelayHost == "" && c.RoutingDefaults.RelayHost != "" {
			in.RoutingDefaults.RelayHost = c.RoutingDefaults.RelayHost

			inherit(ip.Child("routing.defaults").Child("routing.relayhost_ref"), Path{"routing.defaults", "routing.relayhost_ref"}, "routing.defaults")
		}

		for _, lname := range sortedKeys(in.Listeners) {
			l := in.Listeners[lname]
			if l.MaxConnections == 0 {
				l.MaxConnections = in.MaxConnections
				in.Listeners[lname] = l
				inherit(ip.Child("smtpd.listeners").Child(lname).Child("smtpd.max_connections"),
					ip.Child("smtpd.max_connections"), "smtpd.max_connections")
			}
		}

		c.Instances[name] = in
	}
}

// validateRouteNames checks every route name against the label charset.
func validateRouteNames(c *Config, fail func(Code, Path, string, ...Source)) {
	srs := 0

	for _, r := range c.Routes {
		if r.Transport == "srsmail" {
			srs++
		}
	}

	// A message carries the srsmail routes it takes (M6.1).
	if srs > queuewire.MaxSRSRoutes {
		fail(CodeConflict, Path{"routing.routes"}, fmt.Sprintf("at most %d srsmail routes", queuewire.MaxSRSRoutes))
	}

	for _, name := range sortedKeys(c.Routes) {
		if !routeName(name) {
			fail(CodeInvalidValue, Path{"routing.routes", name}, "a route name of 1 to 64 characters a-z, 0-9, '_', '.' or '-'")
		}

		validateRouteNextHop(c.Routes[name], Path{"routing.routes", name}, fail)
		validateRouteTLS(c.Routes[name], Path{"routing.routes", name}, c.TLS, fail)
		validateRouteAuth(c.Routes[name], Path{"routing.routes", name}, fail)
		validateRouteSRSMail(c.Routes, name, fail)
		validateRouteGRPC(c, c.Routes[name], Path{"routing.routes", name}, fail)
		validateRouteSession(c.Routes[name], Path{"routing.routes", name}, fail)
		validateAllowedNetworks(c.Routes[name], Path{"routing.routes", name}, fail)
		validateRemovedFields(c.Routes[name].DeliveryHeaders.Remove, Path{"routing.routes", name, "smtp.delivery_headers", "smtp.remove"}, fail)

		for i, e := range c.Routes[name].TemporaryReplies {
			if _, err := regexp.Compile(e); err != nil {
				fail(CodeInvalidValue, Path{"routing.routes", name, "smtp.temporary_replies"}.Index(i), "a regular expression in RE2 syntax")
			}
		}
	}
}

// validateRouteSession allows the settings of SMTP sessions only where the
// route opens one.
func validateRouteSession(r Route, p Path, fail func(Code, Path, string, ...Source)) {
	validateRouteProvenance(r, p.Child("smtp.provenance"), fail)

	if r.Transport == "smtp" || r.Transport == "lmtp" {
		return
	}

	if r.Chunking {
		fail(CodeConflict, p.Child("smtp.chunking"), "routing.transport: smtp or lmtp")
	}

	if r.ConnectionReuse.Enabled {
		fail(CodeConflict, p.Child("smtp.connection_reuse"), "routing.transport: smtp or lmtp")
	}
}

// validateRouteProvenance keeps the origin of messages within the
// operator's own systems: a fixed next hop, never the recipients' mail
// exchangers.
func validateRouteProvenance(r Route, p Path, fail func(Code, Path, string, ...Source)) {
	v := r.Provenance

	switch {
	case !v.XClient && !v.XForward && len(v.Attributes) == 0 && !v.Required:
		return
	case !v.XClient && !v.XForward:
		fail(CodeRequired, p, "smtp.xclient or smtp.xforward")
	case len(v.Attributes) == 0:
		fail(CodeRequired, p.Child("smtp.attributes"), "the attributes the next hop may learn")
	case r.NextHop == "mx" || r.Transport != "smtp" && r.Transport != "lmtp":
		fail(CodeConflict, p, "a fixed next hop over smtp or lmtp: the origin stays within the own systems")
	case v.XClient && r.Transport == "lmtp":
		fail(CodeConflict, p.Child("smtp.xclient"), "routing.transport: smtp")
	case v.XClient && !slices.Contains(v.Attributes, "ADDR"):
		fail(CodeRequired, p.Child("smtp.attributes"), "ADDR: XCLIENT without the address leaves the next hop with this server's own")
	}

	validateProvenanceAttributes(v, p, fail)
}

func validateProvenanceAttributes(v RouteProvenance, p Path, fail func(Code, Path, string, ...Source)) {
	for i, a := range v.Attributes {
		if !v.XForward && (a == "IDENT" || a == "SOURCE") {
			fail(CodeConflict, p.Child("smtp.attributes").Index(i), "an XCLIENT attribute; "+a+" needs smtp.xforward")
		}
	}

	uniqueAttributes(v.Attributes, p, "smtp.attributes", fail)
}

func uniqueAttributes(list []string, p Path, key string, fail func(Code, Path, string, ...Source)) {
	for i, a := range list {
		if slices.Contains(list[:i], a) {
			fail(CodeConflict, p.Child(key).Index(i), "each attribute once")
		}
	}
}

// validateXForward requires peers and attributes together and refuses LMTP.
// A PROXY listener is refused as for XCLIENT: the hop must be identified by
// its own socket address.
func validateXForward(l Listener, p Path, fail func(Code, Path, string, ...Source)) {
	x := l.XForward

	switch {
	case len(x.TrustedPeers) == 0 && len(x.Attributes) == 0:
		return
	case len(x.TrustedPeers) == 0:
		fail(CodeRequired, p.Child("smtpd.trusted_peers"), "the hops allowed to send XFORWARD")
	case len(x.Attributes) == 0:
		fail(CodeRequired, p.Child("smtpd.attributes"), "the XFORWARD attributes to offer")
	case l.Protocol == "lmtp":
		fail(CodeConflict, p, "an SMTP or submission listener")
	case l.ProxyProtocol.Version == "v1" || l.ProxyProtocol.Version == "v2":
		fail(CodeConflict, p, "a listener without smtpd.proxy_protocol: the hop is identified by its socket address")
	}

	uniqueAttributes(x.Attributes, p, "smtpd.attributes", fail)
}

// keptFields are the header fields smtp.remove may not name: the
// originator and date fields every message needs (RFC 5322 §3.6), the
// trace (RFC 5321 §4.4) and the signatures that cover the message.
var keptFields = []string{"from", "date", "received", "dkim-signature", "dkim2-signature", "message-instance"}

// validateRemovedFields checks smtp.remove: field names (RFC 5322 §3.6.8)
// outside keptFields, each once.
func validateRemovedFields(names []string, p Path, fail func(Code, Path, string, ...Source)) {
	seen := map[string]bool{}

	for i, n := range names {
		l := strings.ToLower(n)

		switch {
		case n == "" || strings.IndexFunc(n, func(r rune) bool { return r < 33 || r > 126 || r == ':' }) >= 0:
			fail(CodeInvalidValue, p.Index(i), "a header field name of printable ASCII without ':'")
		case slices.Contains(keptFields, l):
			fail(CodeConflict, p.Index(i), "a field outside From, Date, Received, DKIM-Signature, DKIM2-Signature and Message-Instance")
		case seen[l]:
			fail(CodeConflict, p.Index(i), "each field once")
		}

		seen[l] = true
	}
}

// validateRouteNextHop requires a next hop, except on a discard route
// (M5.3), which connects nowhere and so takes no next hop, TLS, login or
// source binding.
func validateRouteNextHop(r Route, p Path, fail func(Code, Path, string, ...Source)) {
	switch {
	case r.Transport == "grpc":
		if r.NextHop != "" {
			fail(CodeConflict, p.Child("smtp.next_hop"), "no SMTP next hop on a grpc route; its host is grpc.endpoint")
		}
	case r.Transport != "discard" && r.NextHop == "":
		fail(CodeRequired, p.Child("smtp.next_hop"), "the next hop of the route")
	case r.Transport != "discard":
	case r.NextHop != "":
		fail(CodeConflict, p.Child("smtp.next_hop"), "no next hop on a discard route")
	case r.TLSPolicy != "" || r.TLSProfile != "" || r.Auth.Set() || r.BindIPv4 != "" || r.BindIPv6 != "" || r.EHLOName != "":
		fail(CodeConflict, p, "no TLS, login, source binding or EHLO name on a discard route, which connects nowhere")
	}
}

// validateRouteAuth checks smtp.auth: a complete service account, only
// for a fixed SMTP next hop over TCP whose identity TLS verifies, so the
// credentials never reach an MX or an unverified peer (ARCHITECTURE
// "Outbound SMTP AUTH for a fixed relay host", "Credential boundary").
func validateRouteAuth(r Route, p Path, fail func(Code, Path, string, ...Source)) {
	a := r.Auth
	if !a.Set() {
		return
	}

	ap := p.Child("smtp.auth")

	if a.Mechanism == "" {
		fail(CodeRequired, ap.Child("smtp.mechanism"), "the login mechanism, plain")
	}

	if a.Username == "" || strings.ContainsFunc(a.Username, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
		fail(CodeInvalidValue, ap.Child("smtp.username"), "a nonempty user name without control characters")
	}

	if !a.Password.IsSet() {
		fail(CodeRequired, ap.Child("smtp.password"), "a ${file:...} reference to the password")
	}

	switch {
	case r.Transport != "smtp":
		fail(CodeConflict, ap, "routing.transport: smtp")
	case r.NextHop == "mx" || strings.HasPrefix(r.NextHop, "unix:"):
		fail(CodeConflict, ap, "a fixed host:port next hop, never mx or a Unix socket")
	case r.TLSPolicy != "verify":
		fail(CodeConflict, ap, "smtp.tls_policy: verify, so the relay's identity is checked before the login")
	}
}

// validateRouteTLS checks a route's STARTTLS policy: a Unix socket has
// no TLS, and a TLS profile only serves verify, whose CA it names.
func validateRouteTLS(r Route, p Path, profiles map[string]TLSProfile, fail func(Code, Path, string, ...Source)) {
	unix := strings.HasPrefix(r.NextHop, "unix:")

	if unix && r.TLSPolicy != "" && r.TLSPolicy != "none" {
		fail(CodeConflict, p.Child("smtp.tls_policy"), "none or no value for a Unix socket next hop")
	}

	if r.PolicyMap != "" && (unix || r.Transport != "smtp" && r.Transport != "lmtp") {
		fail(CodeConflict, p.Child("smtp.policy_map_ref"), "a TCP next hop or mx over smtp or lmtp")
	}

	if r.PolicyMap != "" && r.NextHop != "mx" && (r.TLSPolicy != "" || r.TLSProfile != "" || len(r.SPKI) > 0) {
		// A miss defers, so a second policy would never apply.
		fail(CodeConflict, p.Child("smtp.policy_map_ref"), "no smtp.tls_policy, smtp.tls_profile_ref or smtp.spki_sha256 beside the map of a fixed next hop")
	}

	if r.TLSPolicy == "fingerprint" && r.NextHop == "mx" {
		fail(CodeConflict, p.Child("smtp.tls_policy"), "a fixed next hop: the exchangers of every domain cannot share pins; name them per domain with smtp.policy_map_ref")
	}

	validateOutboundTLS(OutboundTLS{TLSPolicy: r.TLSPolicy, TLSProfile: r.TLSProfile, SPKI: r.SPKI}, p, profiles, fail)
}

// validateOutboundTLS checks the policy of a route or of a smtp.tls_profiles
// entry.
func validateOutboundTLS(o OutboundTLS, p Path, profiles map[string]TLSProfile, fail func(Code, Path, string, ...Source)) {
	if (o.TLSPolicy == "fingerprint") != (len(o.SPKI) > 0) {
		fail(CodeConflict, p.Child("smtp.spki_sha256"), "pins exactly with smtp.tls_policy: fingerprint")
	}

	for i, pin := range o.SPKI {
		if !fingerprint(pin) {
			fail(CodeInvalidValue, p.Child("smtp.spki_sha256").Index(i), "a SHA-256 digest: 64 hex digits, optionally in pairs with colons")
		}
	}

	if o.TLSProfile == "" {
		return
	}

	if o.TLSPolicy != "verify" {
		fail(CodeConflict, p.Child("smtp.tls_profile_ref"), "a TLS profile only with smtp.tls_policy verify")
	}

	if _, ok := profiles[string(o.TLSProfile)]; !ok {
		fail(CodeUnknownReference, p.Child("smtp.tls_profile_ref"), "the name of a tls.profiles entry")
	}
}

// routeName reports a name in the metric label charset.
func routeName(s string) bool {
	if len(s) == 0 || len(s) > 64 {
		return false
	}

	for _, r := range s {
		if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '_' && r != '.' && r != '-' {
			return false
		}
	}

	return true
}
