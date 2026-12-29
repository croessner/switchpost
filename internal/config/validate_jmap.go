package config

import (
	"maps"
	"net/url"
	"slices"
	"strings"
)

// JMAPListener is the name rules use for the native submission service in
// smtpd.listener_in_ref.
const JMAPListener = "jmap"

// hasListener reports a name rules may use: a listener's, or that of a service
// the instance offers.
func (in Instance) hasListener(name string) bool {
	switch name {
	case GRPCListener:
		return in.GRPCRelay.Listen != ""
	case JMAPListener:
		return in.JMAPSubmit.Enabled
	default:
		_, ok := in.Listeners[name]

		return ok
	}
}

// validateJMAPSubmit checks the native submission service of an instance
// (M17.1). Its fields may stand ready while it is off.
func validateJMAPSubmit(c *Config, in Instance, ip Path, fail func(Code, Path, string, ...Source)) {
	if _, taken := in.Listeners[JMAPListener]; taken {
		fail(CodeConflict, ip.Child("smtpd.listeners").Child(JMAPListener), "another name: rules name the native submission service "+JMAPListener)
	}

	j, p := in.JMAPSubmit, ip.Child("jmap.submit")

	if j.ServiceID != "" && !relayName(j.ServiceID) {
		fail(CodeInvalidValue, p.Child("jmap.service_id"), "a service name of 1 to 64 letters, digits, '.', '_', ':' and '-'")
	}

	validateJMAPFurther(j, p.Child("jmap.further_services"), fail)

	if !j.Enabled {
		return
	}

	for _, r := range []struct {
		missing   bool
		key, want string
	}{
		{j.Listen == "", "jmap.listen", "the service's address and port"},
		{j.ServiceID == "", "jmap.service_id", "the name of the service in jobs and logs"},
		{j.AuthorizedSAN == "", "jmap.authorized_san", "the DNS name of the service's client certificate"},
		{len(j.AccountDomains) == 0, "jmap.account_domains", "the domains of the users the service may submit for"},
	} {
		if r.missing {
			fail(CodeRequired, p.Child(r.key), r.want)
		}
	}

	validateGRPCProfile(c, j.TLSProfile, p.Child("jmap.tls_profile_ref"), true, fail)

	if t, ok := c.TLS[string(j.TLSProfile)]; ok && t.ClientCAFile == "" {
		fail(CodeConflict, p.Child("jmap.tls_profile_ref"), "a TLS profile with tls.client_ca_file, which verifies the service's certificate")
	}

	// The user a job names is looked up over the password path.
	if n, ok := c.Nauthilus[string(in.Authentication.ProfileRef)]; ok && n.Password.Endpoint == "" {
		fail(CodeConflict, p.Child("jmap.enabled"), "a Nauthilus profile with nauthilus.password in smtpd.authentication, which knows the users")
	}

	if !slices.ContainsFunc(in.MailFromRules, bindsJMAPSender) {
		fail(CodeRequired, ip.Child("smtpd.mail_from_rules"), "an enforced rule for the listener "+JMAPListener+" that decides which sender addresses an account may use, such as smtpd.use: sender_login")
	}
}

// validateJMAPFurther checks that each service has a name and a certificate of
// its own: the certificate alone decides which service calls.
func validateJMAPFurther(j JMAPSubmit, p Path, fail func(Code, Path, string, ...Source)) {
	taken := map[string]bool{strings.ToLower(j.AuthorizedSAN): true}

	for _, name := range slices.Sorted(maps.Keys(j.Further)) {
		at := p.Child(name)

		switch san := strings.ToLower(j.Further[name].AuthorizedSAN); {
		case !relayName(name):
			fail(CodeInvalidValue, at, "a service name of 1 to 64 letters, digits, '.', '_', ':' and '-'")
		case name == j.ServiceID:
			fail(CodeConflict, at, "another name than jmap.service_id")
		case taken[san]:
			fail(CodeConflict, at.Child("jmap.authorized_san"), "a DNS name that no other service has")
		default:
			taken[san] = true
		}
	}
}

// bindsJMAPSender reports a rule that judges every native submission's sender
// address with the account at hand.
func bindsJMAPSender(r MailFromRule) bool {
	judges := r.Use == "sender_login" || r.LuaRef != "" || r.HookRef != "" || r.PolicyServiceRef != "" || r.NauthilusRef != ""

	return judges && r.Mode != "observe" &&
		(len(r.When.Listeners) == 0 || slices.Contains(r.When.Listeners, JMAPListener)) && (len(r.When.Ingress) == 0 || slices.Contains(r.When.Ingress, JMAPListener))
}

// validateJMAPService checks the JMAP submission server (M20): nobody reaches it
// without TLS, and it knows its users, its store, its mail store and the
// instance that sends.
func validateJMAPService(c *Config, fail func(Code, Path, string, ...Source)) {
	svc, sp := c.JMAPService, Path{"jmap.service"}
	if svc.Listen == "" {
		if svc.TLSProfile != "" || svc.PublicURL != "" || svc.MetricsListen != "" || svc.Storage != "" || svc.MailStore.SessionURL != "" || svc.Handoff.Endpoint != "" {
			fail(CodeRequired, sp.Child("jmap.listen"), "the server's listen address")
		}

		return
	}

	auth, store, handoff := sp.Child("jmap.authentication"), sp.Child("jmap.mail_store"), sp.Child("jmap.handoff")

	for _, r := range []struct {
		missing bool
		at      Path
		want    string
	}{
		{svc.TLSProfile == "", sp.Child("jmap.tls_profile_ref"), "the TLS profile of the listener"},
		{svc.PublicURL == "", sp.Child("jmap.public_url"), "the public URL of the JMAP service"},
		{svc.Storage == "", sp.Child("jmap.storage_profile_ref"), "the PostgreSQL profile that keeps the submissions"},
		{svc.Authentication.Profile == "", auth.Child("jmap.nauthilus_profile_ref"), "the Nauthilus profile that knows the users"},
		{svc.MailStore.SessionURL == "", store.Child("jmap.session_url"), "the JMAP session resource of the mail store"},
		{svc.Handoff.Endpoint == "", handoff.Child("jmap.endpoint"), "the address of the instance's jmap.submit"},
		{svc.Handoff.Instance == "", handoff.Child("jmap.instance"), "the name of the instance that sends"},
		{svc.Handoff.TLSProfile == "", handoff.Child("jmap.tls_profile_ref"), "a TLS profile with the client certificate for jmap.submit"},
	} {
		if r.missing {
			fail(CodeRequired, r.at, r.want)
		}
	}

	validateJMAPProfiles(c, svc, sp, fail)
	validateJMAPLimits(svc.Limits, sp.Child("jmap.limits"), fail)

	if u, err := url.Parse(svc.PublicURL); err == nil && (strings.Trim(u.Path, "/") != "" || u.RawQuery != "" || u.ForceQuery) {
		fail(CodeInvalidValue, sp.Child("jmap.public_url"), "an origin such as https://mail.example.org, without a path")
	}
}

func validateJMAPLimits(l JMAPLimits, at Path, fail func(Code, Path, string, ...Source)) {
	if l.PerAccount > l.Concurrent {
		fail(CodeConflict, at.Child("jmap.max_concurrent_per_account"), "at most jmap.max_concurrent")
	}

	if l.MaxMessageBytes > l.PendingBytesAccount || l.PendingBytesAccount > l.PendingBytes {
		fail(CodeConflict, at.Child("jmap.max_pending_bytes_per_account"), "at least jmap.max_message_bytes and at most jmap.max_pending_bytes")
	}
}

// validateJMAPProfiles checks the profiles the JMAP submission server refers to.
func validateJMAPProfiles(c *Config, svc JMAPService, sp Path, fail func(Code, Path, string, ...Source)) {
	profile := func(ref Ref, at Path, server bool) {
		p, ok := c.TLS[string(ref)]

		switch {
		case ref == "":
		case !ok:
			fail(CodeUnknownReference, at, "the name of a tls.profiles entry")
		case server && len(p.Certificates) == 0:
			fail(CodeConflict, at, "a profile with a server certificate")
		case server && (p.ClientCRLFile != "" || !slices.Contains([]string{"none", "require_and_verify"}, p.ClientAuth)):
			fail(CodeValueNotImplemented, at, "a profile with tls.client_auth none or require_and_verify and no tls.client_crl_file; only SMTP listeners do more")
		}
	}

	handoff := sp.Child("jmap.handoff").Child("jmap.tls_profile_ref")

	profile(svc.TLSProfile, sp.Child("jmap.tls_profile_ref"), true)
	profile(svc.MailStore.TLSProfile, sp.Child("jmap.mail_store").Child("jmap.tls_profile_ref"), false)
	profile(svc.Handoff.TLSProfile, handoff, false)

	if p, ok := c.TLS[string(svc.Handoff.TLSProfile)]; ok && len(p.Certificates) == 0 {
		fail(CodeConflict, handoff, "a profile with the client certificate that jmap.submit expects")
	}

	if _, ok := c.PostgreSQL[string(svc.Storage)]; svc.Storage != "" && !ok {
		fail(CodeUnknownReference, sp.Child("jmap.storage_profile_ref"), "the name of a postgresql.profiles entry")
	}

	// The addresses of an account come over the password path, also for a user
	// who logged in with a token.
	at := sp.Child("jmap.authentication").Child("jmap.nauthilus_profile_ref")

	switch n, ok := c.Nauthilus[string(svc.Authentication.Profile)]; {
	case svc.Authentication.Profile == "":
	case !ok:
		fail(CodeUnknownReference, at, "the name of a nauthilus.profiles entry")
	case n.Password.Endpoint == "":
		fail(CodeConflict, at, "a profile with nauthilus.password, which knows the users and their addresses")
	}
}
