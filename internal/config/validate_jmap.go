package config

import "slices"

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

// bindsJMAPSender reports a rule that judges every native submission's sender
// address with the account at hand.
func bindsJMAPSender(r MailFromRule) bool {
	judges := r.Use == "sender_login" || r.LuaRef != "" || r.HookRef != "" || r.PolicyServiceRef != "" || r.NauthilusRef != ""

	return judges && r.Mode != "observe" &&
		(len(r.When.Listeners) == 0 || slices.Contains(r.When.Listeners, JMAPListener)) && (len(r.When.Ingress) == 0 || slices.Contains(r.When.Ingress, JMAPListener))
}
