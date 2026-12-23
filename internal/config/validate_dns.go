package config

import (
	"net/netip"
	"slices"
	"strings"
	"time"
)

// validateDNS checks the resolver profiles, the instances' references
// and the routes that resolve mail exchangers (M3.4 WP-2b).
func validateDNS(c *Config, fail func(Code, Path, string, ...Source)) {
	for _, name := range sortedKeys(c.DNS) {
		validateDNSProfile(c.DNS[name], Path{"dns.profiles", name}, c.TLS, fail)
	}

	mx := false

	for _, name := range sortedKeys(c.Routes) {
		r, rp := c.Routes[name], Path{"routing.routes", name}

		// Return-Path belongs to final delivery only (RFC 5321 §4.4).
		if r.DeliveryHeaders.ReturnPath && !r.FinalDelivery {
			fail(CodeConflict, rp.Child("smtp.delivery_headers").Child("smtp.return_path"), "smtp.final_delivery: true for a Return-Path")
		}

		if r.NextHop != "mx" {
			// TLSA records are looked up for mail exchangers only.
			if r.TLSPolicy == "dane" || r.TLSPolicy == "dane_only" {
				fail(CodeConflict, rp.Child("smtp.tls_policy"), "smtp.next_hop: mx for a DANE policy")
			}

			continue
		}

		mx = true

		if r.Transport != "smtp" {
			fail(CodeConflict, rp.Child("routing.transport"), "smtp for an mx next hop")
		}
	}

	validateDNSInstances(c, mx, fail)
}

// validateDNSInstances checks each instance's resolver profile and the
// state directory its MTA-STS policies need.
func validateDNSInstances(c *Config, mx bool, fail func(Code, Path, string, ...Source)) {
	for _, name := range sortedKeys(c.Instances) {
		in, ip := c.Instances[name], Path{"core.instances", name}

		switch _, ok := c.DNS[string(in.DNSProfile)]; {
		case in.DNSProfile != "" && !ok:
			fail(CodeUnknownReference, ip.Child("dns.profile_ref"), "the name of a dns.profiles entry")
		case in.DNSProfile == "" && mx:
			fail(CodeRequired, ip.Child("dns.profile_ref"), "a resolver profile; a route resolves mail exchangers")
		case in.DNSProfile != "" && in.STSStateDirectory == "" && in.STSStateProfile == "":
			fail(CodeRequired, ip.Child("smtp.sts_state_directory"), "a directory, or smtp.sts_state_profile_ref, for the MTA-STS policies in force")
		case in.DNSProfile != "" && !pathComponent(string(in.DNSProfile)):
			// The profile names the subdirectory of its MTA-STS state.
			fail(CodeInvalidValue, ip.Child("dns.profile_ref"), "a profile name usable as a directory name: no path separator, not . or ..")
		}

		validateSTSProfile(c, in, ip.Child("smtp.sts_state_profile_ref"), fail)

		if _, ok := c.DNS[string(in.DNSCheckProfile)]; in.DNSCheckProfile != "" && !ok {
			fail(CodeUnknownReference, ip.Child("smtpd.dns_profile_ref"), "the name of a dns.profiles entry")
		}
	}
}

// validateSTSProfile checks the shared store of MTA-STS policies: one place
// only, and a role that is not the queue store's, whose tables only the queue
// manager writes.
func validateSTSProfile(c *Config, in Instance, p Path, fail func(Code, Path, string, ...Source)) {
	if in.STSStateProfile == "" {
		return
	}

	pg, ok := c.PostgreSQL[string(in.STSStateProfile)]

	switch {
	case !ok:
		fail(CodeUnknownReference, p, "the name of a postgresql.profiles entry")
	case in.STSStateDirectory != "":
		fail(CodeConflict, p, "smtp.sts_state_directory or smtp.sts_state_profile_ref, not both")
	case queueProfiles(c)[dbIdentity(pg)]:
		fail(CodeConflict, p, "a database role of its own: only the queue manager may write the queue store")
	}
}

func validateDNSProfile(p DNSProfile, pp Path, tls map[string]TLSProfile, fail func(Code, Path, string, ...Source)) {
	if int(p.Attempts) < len(p.Servers) {
		fail(CodeConflict, pp.Child("dns.attempts"), "at least one attempt per server")
	}

	if p.TrustAnchorFile != "" && p.DNSSEC != "local_validator" {
		fail(CodeConflict, pp.Child("dns.trust_anchor_file"), "dns.dnssec: local_validator")
	}

	if p.Transport != "tls" {
		// The AD bit is trusted only on loopback without TLS
		// (RFC 4035 §4.9).
		for i, s := range p.Servers {
			if a, err := netip.ParseAddr(s); err == nil && !a.Unmap().IsLoopback() && p.DNSSEC != "local_validator" {
				fail(CodeConflict, pp.Child("dns.servers").Index(i), "a loopback address with dns.transport "+p.Transport+"; any other resolver needs tls, or dns.dnssec: local_validator")
			}
		}

		if p.ServerName != "" || p.TLSProfile != "" {
			fail(CodeConflict, pp.Child("dns.transport"), "tls when dns.server_name or dns.tls_profile_ref is set")
		}

		return
	}

	if p.ServerName == "" {
		fail(CodeRequired, pp.Child("dns.server_name"), "the resolver's name in its certificate")
	}

	if _, ok := tls[string(p.TLSProfile)]; p.TLSProfile != "" && !ok {
		fail(CodeUnknownReference, pp.Child("dns.tls_profile_ref"), "the name of a tls.profiles entry")
	}
}

// validateTLSRPT checks the reporting organizations and the instances'
// references (M3.4 WP-7a). The service identifies a source by its client
// certificate, so the profile must carry one.
func validateTLSRPT(c *Config, fail func(Code, Path, string, ...Source)) {
	for _, name := range sortedKeys(c.TLSRPT) {
		o, op := c.TLSRPT[name], Path{"tlsrpt.organizations", name}

		switch p, ok := c.TLS[string(o.TLSProfile)]; {
		case !ok:
			fail(CodeUnknownReference, op.Child("tlsrpt.tls_profile_ref"), "the name of a tls.profiles entry")
		case len(p.Certificates) == 0:
			fail(CodeConflict, op.Child("tlsrpt.tls_profile_ref"), "a profile with a client certificate; the reporting service identifies the source by it")
		}

		// A closed batch must fit the handoff buffer.
		if o.MaxBatchBytes > o.MaxPendingBytes {
			fail(CodeConflict, op.Child("tlsrpt.max_batch_bytes"), "at most tlsrpt.max_pending_bytes")
		}
	}

	validateTLSRPTService(c, fail)

	for _, name := range sortedKeys(c.Instances) {
		in := c.Instances[name]
		if _, ok := c.TLSRPT[string(in.TLSRPTOrganization)]; in.TLSRPTOrganization != "" && !ok {
			fail(CodeUnknownReference, Path{"core.instances", name, "tlsrpt.organization_ref"}, "the name of a tlsrpt.organizations entry")
		}
	}
}

// validateTLSRPTService checks the reporting service (M3.4 WP-7b): it
// authenticates every source by a client certificate, so its profile
// requires and verifies one, and every organization it serves needs a
// sender, a directory of its own and its sources.
func validateTLSRPTService(c *Config, fail func(Code, Path, string, ...Source)) {
	svc, sp := c.TLSRPTService, Path{"tlsrpt.service"}
	if svc.Listen == "" {
		if (svc != TLSRPTService{FollowUp: svc.FollowUp}) {
			fail(CodeRequired, sp.Child("tlsrpt.listen"), "the service's listen address")
		}

		return
	}

	switch p, ok := c.TLS[string(svc.TLSProfile)]; {
	case svc.TLSProfile == "":
		fail(CodeRequired, sp.Child("tlsrpt.tls_profile_ref"), "a server profile that requires client certificates")
	case !ok:
		fail(CodeUnknownReference, sp.Child("tlsrpt.tls_profile_ref"), "the name of a tls.profiles entry")
	default:
		checkServiceProfile(p, sp.Child("tlsrpt.tls_profile_ref"), fail)
	}

	if _, ok := c.DNS[string(svc.DNSProfile)]; !ok {
		fail(CodeRequired, sp.Child("tlsrpt.dns_profile_ref"), "a resolver profile for the report targets")
	}

	validateTLSRPTSubmission(c, fail)
	validateTLSRPTReceiving(c, fail)

	dirs := map[string]string{}

	for _, name := range sortedKeys(c.TLSRPT) {
		o, op := c.TLSRPT[name], Path{"tlsrpt.organizations", name}

		if o.Sender == "" {
			fail(CodeRequired, op.Child("tlsrpt.sender"), "the report contact address")
		}

		if len(o.Sources) == 0 {
			fail(CodeRequired, op.Child("tlsrpt.sources"), "the client certificate names allowed to report")
		}

		// A day is pending until its end, the follow-up and the retry
		// window have passed; retention must outlast that by a day, or
		// compaction drops a report still being retried.
		if need := 48*time.Hour + svc.FollowUp.Std() + o.RetryWindow.Std(); o.Retention.Std() < need {
			fail(CodeConflict, op.Child("tlsrpt.retention"), "at least 48h plus tlsrpt.follow_up and tlsrpt.retry_window ("+need.String()+")")
		}

		if o.Storage == "postgresql" {
			validateTLSRPTStorage(c, o, op, fail)

			continue
		}

		if o.StorageProfile != "" {
			fail(CodeConflict, op.Child("tlsrpt.storage_profile_ref"), "tlsrpt.storage: postgresql")
		}

		switch other, dup := dirs[o.Directory]; {
		case o.Directory == "":
			fail(CodeRequired, op.Child("tlsrpt.directory"), "the organization's journal directory")
		case dup:
			fail(CodeConflict, op.Child("tlsrpt.directory"), "a directory of its own; "+other+" uses it")
		default:
			dirs[o.Directory] = name
		}
	}
}

// validateTLSRPTStorage checks the shared store of an organization's reports
// (M12.4).
func validateTLSRPTStorage(c *Config, o TLSRPTOrganization, op Path, fail func(Code, Path, string, ...Source)) {
	switch pg, known := c.PostgreSQL[string(o.StorageProfile)]; {
	case o.StorageProfile == "":
		fail(CodeRequired, op.Child("tlsrpt.storage_profile_ref"), "the database of tlsrpt.storage: postgresql")
	case !known:
		fail(CodeUnknownReference, op.Child("tlsrpt.storage_profile_ref"), "the name of a postgresql.profiles entry")
	case queueProfiles(c)[dbIdentity(pg)]:
		fail(CodeConflict, op.Child("tlsrpt.storage_profile_ref"), "a database role of its own: only the queue manager may write the queue store")
	}

	if o.Directory != "" {
		fail(CodeConflict, op.Child("tlsrpt.directory"), "tlsrpt.storage: local")
	}
}

// validateTLSRPTSubmission checks the reports sent by mail (M12.4): they need
// a DKIM signature (RFC 8460 §3) and a mail server, reached over verified TLS
// unless it is on this host.
func validateTLSRPTSubmission(c *Config, fail func(Code, Path, string, ...Source)) {
	svc, sp := c.TLSRPTService, Path{"tlsrpt.service"}
	mailed := false

	for _, name := range sortedKeys(c.TLSRPT) {
		o, op := c.TLSRPT[name], Path{"tlsrpt.organizations", name}

		if !slices.Contains(o.Transports, "mailto") {
			if o.DKIMSelector != "" || o.DKIMKey.IsSet() {
				fail(CodeConflict, op.Child("tlsrpt.transports"), "mailto when tlsrpt.dkim_selector or tlsrpt.dkim_key is set")
			}

			continue
		}

		mailed = true

		if o.DKIMSelector == "" {
			fail(CodeRequired, op.Child("tlsrpt.dkim_selector"), "the selector of the key that signs the reports")
		}

		if !o.DKIMKey.IsSet() {
			fail(CodeRequired, op.Child("tlsrpt.dkim_key"), "the private key that signs the reports")
		}
	}

	switch _, known := c.TLS[string(svc.SubmissionTLS)]; {
	case mailed && svc.Submission == "":
		fail(CodeRequired, sp.Child("tlsrpt.submission"), "the mail server for tlsrpt.transports mailto")
	case svc.SubmissionTLS != "" && !known:
		fail(CodeUnknownReference, sp.Child("tlsrpt.submission_tls_profile_ref"), "the name of a tls.profiles entry")
	case svc.Submission != "" && svc.SubmissionTLS == "" && !LocalEndpoint(svc.Submission):
		fail(CodeRequired, sp.Child("tlsrpt.submission_tls_profile_ref"), "verified TLS to a server that is not on this host")
	}
}

// validateTLSRPTReceiving checks the reception of foreign reports (M12.4):
// each domain belongs to one organization, each directory to one purpose, and
// the listener's certificate is not one for clients with certificates only.
func validateTLSRPTReceiving(c *Config, fail func(Code, Path, string, ...Source)) {
	domains, dirs, receiving := map[string]string{}, map[string]string{}, false

	for _, name := range sortedKeys(c.TLSRPT) {
		if d := c.TLSRPT[name].Directory; d != "" {
			dirs[d] = name
		}
	}

	for _, name := range sortedKeys(c.TLSRPT) {
		o, op := c.TLSRPT[name], Path{"tlsrpt.organizations", name}
		if !o.Receive {
			if len(o.ReceiveDomains) > 0 || o.ReceiveDirectory != "" {
				fail(CodeConflict, op.Child("tlsrpt.receive_reports"), "true when a domain or directory for received reports is set")
			}

			continue
		}

		receiving = true

		if len(o.ReceiveDomains) == 0 {
			fail(CodeRequired, op.Child("tlsrpt.receive_domains"), "the own domains whose reports to take")
		}

		for i, d := range o.ReceiveDomains {
			if other, dup := domains[strings.ToLower(d)]; dup {
				fail(CodeConflict, op.Child("tlsrpt.receive_domains").Index(i), "a domain once; "+other+" has it")
			}

			domains[strings.ToLower(d)] = name
		}

		switch other, dup := dirs[o.ReceiveDirectory]; {
		case o.ReceiveDirectory == "":
			fail(CodeRequired, op.Child("tlsrpt.receive_directory"), "the directory for received reports")
		case dup:
			fail(CodeConflict, op.Child("tlsrpt.receive_directory"), "a directory of its own; "+other+" uses it")
		default:
			dirs[o.ReceiveDirectory] = name
		}
	}

	validateTLSRPTReceiver(c, receiving, fail)
}

func validateTLSRPTReceiver(c *Config, receiving bool, fail func(Code, Path, string, ...Source)) {
	svc, sp := c.TLSRPTService, Path{"tlsrpt.service"}

	switch p, known := c.TLS[string(svc.ReceiveTLS)]; {
	case !receiving:
		if svc.ReceiveListen != "" || svc.ReceiveTLS != "" {
			fail(CodeConflict, sp.Child("tlsrpt.receive_listen"), "an organization with tlsrpt.receive_reports: true")
		}
	case svc.ReceiveListen == "":
		fail(CodeRequired, sp.Child("tlsrpt.receive_listen"), "the listen address for foreign reports")
	case !known || len(p.Certificates) == 0:
		fail(CodeRequired, sp.Child("tlsrpt.receive_tls_profile_ref"), "a tls.profiles entry with a server certificate")
	case p.ClientAuth != "none" || p.ClientCAFile != "" || p.ClientCRLFile != "":
		fail(CodeConflict, sp.Child("tlsrpt.receive_tls_profile_ref"), "a profile that asks no client certificate: anyone may send a report")
	}
}

// pathComponent reports whether name is one file name within a
// directory.
func pathComponent(name string) bool {
	return name != "." && name != ".." && !strings.ContainsAny(name, "/\\\x00")
}
