package config

import (
	"slices"
	"strings"
)

// passwordMechs and tokenMechs are the mechanisms each Nauthilus path
// checks.
var (
	passwordMechs = []string{"PLAIN", "LOGIN"}
	tokenMechs    = []string{"XOAUTH2", "OAUTHBEARER"}
)

// validateNauthilus checks each profile's paths: a path is present when
// its endpoint is set, and then needs TLS and a service credential.
func validateNauthilus(c *Config, fail func(Code, Path, string, ...Source)) {
	for _, name := range sortedKeys(c.Nauthilus) {
		p := c.Nauthilus[name]
		np := Path{"nauthilus.profiles", name}

		if p.Password.Endpoint == "" && p.OAuth.IntrospectionURL == "" {
			fail(CodeRequired, np, "nauthilus.password with nauthilus.endpoint or nauthilus.oauth with nauthilus.introspection_url")
		}

		validatePasswordPath(p.Password, np.Child("nauthilus.password"), c.TLS, fail)
		validateOAuthPath(p.OAuth, np.Child("nauthilus.oauth"), c.TLS, fail)
	}
}

func validatePasswordPath(p NauthilusPassword, pp Path, tls map[string]TLSProfile, fail func(Code, Path, string, ...Source)) {
	sa, sp := p.ServiceAuth, pp.Child("nauthilus.service_auth")

	if p.Endpoint == "" {
		if p.Tenant != "" || p.ServerName != "" || p.TLSProfile != "" || sa.clientSet() || sa.Method != "" || sa.Username.IsSet() || sa.Password.IsSet() || sa.Token.IsSet() {
			fail(CodeRequired, pp.Child("nauthilus.endpoint"), "the gRPC endpoint of this password path")
		}

		return
	}

	if p.Tenant != "" && !validTenant(p.Tenant) {
		fail(CodeInvalidValue, pp.Child("nauthilus.tenant"), "a Nauthilus tenant: 1 to 63 lower-case letters, digits or '-', not starting with '-'")
	}

	// The submitted password travels on this connection: never plaintext.
	if p.TLSProfile == "" {
		fail(CodeRequired, pp.Child("nauthilus.tls_profile_ref"), "a tls.profiles entry; the password path uses TLS")
	} else if _, ok := tls[string(p.TLSProfile)]; !ok {
		fail(CodeUnknownReference, pp.Child("nauthilus.tls_profile_ref"), "the name of a tls.profiles entry")
	}

	if sa.Method == "client_credentials" {
		checkClientCredentials(sa, sp, fail)

		return
	}

	checkServiceAuth(sa, sp, fail)
}

// validTenant is the name form Nauthilus accepts.
func validTenant(s string) bool {
	return s[0] != '-' && !strings.ContainsFunc(s, func(r rune) bool { return (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' })
}

// checkClientCredentials checks the grant's fields; the scopes are space
// separated on the wire (RFC 6749 §3.3).
func checkClientCredentials(sa NauthilusServiceAuth, sp Path, fail func(Code, Path, string, ...Source)) {
	if sa.TokenURL == "" {
		fail(CodeRequired, sp.Child("nauthilus.token_url"), "the token endpoint with method client_credentials")
	}

	if !sa.ClientID.IsSet() || !sa.ClientSecret.IsSet() {
		fail(CodeRequired, sp.Child("nauthilus.client_id"), "nauthilus.client_id and nauthilus.client_secret with method client_credentials")
	}

	if sa.Username.IsSet() || sa.Password.IsSet() || sa.Token.IsSet() {
		fail(CodeConflict, sp, "no username, password or token with method client_credentials")
	}

	for i, s := range sa.Scopes {
		if s == "" || strings.ContainsFunc(s, func(r rune) bool { return r <= ' ' || r > '~' || r == '"' || r == '\\' }) {
			fail(CodeInvalidValue, sp.Child("nauthilus.scopes").Index(i), "one scope of printable ASCII without spaces, quotes or backslashes")
		}
	}
}

func checkServiceAuth(sa NauthilusServiceAuth, sp Path, fail func(Code, Path, string, ...Source)) {
	if sa.clientSet() {
		fail(CodeConflict, sp, "client credentials fields only with method client_credentials of a password path")
	}

	switch sa.Method {
	case "client_credentials":
		fail(CodeConflict, sp.Child("nauthilus.method"), "basic or bearer; client_credentials is for the password path")
	case "":
		fail(CodeRequired, sp.Child("nauthilus.method"), "basic or bearer")
	case "basic":
		if !sa.Username.IsSet() || !sa.Password.IsSet() {
			fail(CodeRequired, sp.Child("nauthilus.username"), "nauthilus.username and nauthilus.password with method basic")
		}

		if sa.Token.IsSet() {
			fail(CodeConflict, sp.Child("nauthilus.token"), "no token with method basic")
		}
	case "bearer":
		if !sa.Token.IsSet() {
			fail(CodeRequired, sp.Child("nauthilus.token"), "a token with method bearer")
		}

		if sa.Username.IsSet() || sa.Password.IsSet() {
			fail(CodeConflict, sp.Child("nauthilus.username"), "no username or password with method bearer")
		}
	}
}

func validateOAuthPath(o NauthilusOAuth, op Path, tls map[string]TLSProfile, fail func(Code, Path, string, ...Source)) {
	if o.IntrospectionURL == "" {
		if o.TLSProfile != "" || o.AccountClaim != "" || o.ServiceAuth.ClientID.IsSet() || o.ServiceAuth.ClientSecret.IsSet() ||
			o.Issuer != "" || o.Audience != "" || o.Scope != "" {
			fail(CodeRequired, op.Child("nauthilus.introspection_url"), "the introspection endpoint of this OAuth path")
		}

		return
	}

	if o.TLSProfile != "" {
		if _, ok := tls[string(o.TLSProfile)]; !ok {
			fail(CodeUnknownReference, op.Child("nauthilus.tls_profile_ref"), "the name of a tls.profiles entry")
		}
	}

	if !o.ServiceAuth.ClientID.IsSet() || !o.ServiceAuth.ClientSecret.IsSet() {
		fail(CodeRequired, op.Child("nauthilus.service_auth"), "nauthilus.client_id and nauthilus.client_secret")
	}

	// The account comes from one named claim; no fallback.
	if o.AccountClaim == "" {
		fail(CodeRequired, op.Child("nauthilus.account_claim"), "the introspection claim that holds the account ID, such as sub")
	}
}

// validateAuth checks an instance's listeners against its authentication
// service: AUTH only on submission listeners (RFC 6409), each offered
// mechanism backed by a configured path, rules only with defaults.
func validateAuth(in Instance, ip Path, c *Config, fail func(Code, Path, string, ...Source)) {
	ap := ip.Child("smtpd.authentication")
	profile, haveProfile := c.Nauthilus[string(in.Authentication.ProfileRef)]

	if in.Authentication.ProfileRef != "" && !haveProfile {
		fail(CodeUnknownReference, ap.Child("smtpd.auth_profile_ref"), "the name of a nauthilus.profiles entry")
	}

	needProfile := in.JMAPSubmit.Enabled

	for _, name := range sortedKeys(in.Listeners) {
		lp := ip.Child("smtpd.listeners").Child(name)
		validateSubmissionCopies(in.Listeners[name], lp, fail)

		mp := lp.Child("smtpd.auth_mechanisms")
		if validateListenerAuth(in.Listeners[name], mp, profile, haveProfile, fail) {
			needProfile = true
		}
	}

	if needProfile && in.Authentication.ProfileRef == "" {
		fail(CodeRequired, ap.Child("smtpd.auth_profile_ref"), "a nauthilus.profiles entry for the submission listeners")
	}

	checkMechList(in.AuthDefaultMechs, ip.Child("smtpd.auth_capabilities_default_mechanisms"), fail)

	rp := ip.Child("smtpd.auth_capabilities_rules")
	if len(in.AuthCapabilityRule) > 0 && len(in.AuthDefaultMechs) == 0 {
		fail(CodeRequired, ip.Child("smtpd.auth_capabilities_default_mechanisms"), "the mechanisms for sessions that match no rule")
	}

	for i, r := range in.AuthCapabilityRule {
		checkMechList(r.Allow, rp.Index(i).Child("smtpd.allow_mechanisms"), fail)

		for j, ln := range r.When.Listeners {
			if !in.hasListener(ln) {
				fail(CodeUnknownReference, rp.Index(i).Child("smtpd.when").Child("smtpd.listener_in_ref").Index(j), "the name of a listener of this instance")
			}
		}
	}
}

// validateSubmissionCopies checks the M4.2 listener options: Bcc removal
// is for submitted copies only, never for mail an MX or relay passes on
// (ARCHITECTURE "Confirmed decision on the JMAP envelope and Bcc"),
// client workarounds are for mail programs, never for other servers, and
// proxy accounts need PLAIN, the mechanism with an authorization
// identity.
func validateSubmissionCopies(l Listener, lp Path, fail func(Code, Path, string, ...Source)) {
	if l.RemoveBcc && l.Protocol != "submission" {
		fail(CodeConflict, lp.Child("smtpd.remove_bcc"), "a listener with smtpd.protocol submission")
	}

	if len(l.ClientWorkarounds) > 0 && l.Protocol != "submission" {
		fail(CodeConflict, lp.Child("smtpd.client_workarounds"), "a listener with smtpd.protocol submission")
	}

	if len(l.AuthProxyAccounts) > 0 && !slices.Contains(l.AuthMechanisms, "PLAIN") {
		fail(CodeConflict, lp.Child("smtpd.auth_proxy_accounts"), "a listener that offers PLAIN, the mechanism with an authorization identity")
	}

	switch {
	case len(l.AuthProxyAccounts) > 0 && len(l.AuthProxyDomains) == 0:
		fail(CodeRequired, lp.Child("smtpd.auth_proxy_domains"), "the domains of the users the proxy accounts may name")
	case len(l.AuthProxyAccounts) == 0 && len(l.AuthProxyDomains) > 0:
		fail(CodeConflict, lp.Child("smtpd.auth_proxy_domains"), "smtpd.auth_proxy_accounts on the same listener")
	}
}

// validateListenerAuth checks one listener's mechanisms and reports
// whether it offers AUTH.
func validateListenerAuth(l Listener, mp Path, profile NauthilusProfile, haveProfile bool, fail func(Code, Path, string, ...Source)) bool {
	switch {
	case l.Protocol == "submission" && len(l.AuthMechanisms) == 0:
		fail(CodeRequired, mp, "the mechanisms of this submission listener; it accepts mail only after AUTH")

		return false
	case l.Protocol != "submission" && len(l.AuthMechanisms) > 0:
		fail(CodeConflict, mp, "no mechanisms on a listener that is not smtpd.protocol submission")

		return false
	case len(l.AuthMechanisms) == 0:
		return false
	}

	checkMechList(l.AuthMechanisms, mp, fail)

	if haveProfile {
		checkPaths(l.AuthMechanisms, profile, mp, fail)
	}

	return true
}

func checkMechList(mechs []string, p Path, fail func(Code, Path, string, ...Source)) {
	for i, m := range mechs {
		if slices.Index(mechs, m) != i {
			fail(CodeConflict, p.Index(i), "each mechanism once")
		}
	}
}

// checkPaths requires the Nauthilus path behind each offered mechanism.
func checkPaths(mechs []string, p NauthilusProfile, mp Path, fail func(Code, Path, string, ...Source)) {
	for i, m := range mechs {
		switch {
		case slices.Contains(passwordMechs, m) && p.Password.Endpoint == "":
			fail(CodeConflict, mp.Index(i), "a mechanism whose path is configured: "+m+" needs nauthilus.password")
		case slices.Contains(tokenMechs, m) && p.OAuth.IntrospectionURL == "":
			fail(CodeConflict, mp.Index(i), "a mechanism whose path is configured: "+m+" needs nauthilus.oauth")
		}
	}
}
