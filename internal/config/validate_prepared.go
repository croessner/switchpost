package config

import "slices"

// validatePrepared checks the listeners with smtpd.prepared (M6.1): an
// SMTP listener that adds no field of its own, and no rule with an
// external entry (Lua, MTA hook, Milter, policy service or Nauthilus)
// that could apply to it, since such an entry could change the prepared
// copy or decide on it with facts the copy no longer carries. A rule is
// kept off the listener by naming the others in smtpd.listener_in_ref.
func validatePrepared(in Instance, ip Path, fail func(Code, Path, string, ...Source)) {
	if prepared := preparedListeners(in, ip, fail); len(prepared) != 0 {
		preparedRules(in, ip, prepared, "smtpd.prepared", fail)
	}

	validateRedirectContent(in, ip, fail)
}

// validateRedirectContent keeps every content change off the listeners
// with smtpd.redirect_accounts (M6.1): deliver reads the redirect marker
// from the queued message, so a stage that removed it would send a
// redirect through the unmarked route without SRS, and one that added it
// would let a reply pass as a redirect. No Milter, no rule with an
// external entry and no cleanup rule that can edit reaches them.
func validateRedirectContent(in Instance, ip Path, fail func(Code, Path, string, ...Source)) {
	var redirect []string

	for _, name := range sortedKeys(in.Listeners) {
		l := in.Listeners[name]
		if len(l.RedirectAccounts) == 0 {
			continue
		}

		redirect = append(redirect, name)

		if l.MilterService != "" {
			fail(CodeConflict, ip.Child("smtpd.listeners").Child(name).Child("smtpd.milter_service"), "empty: a Milter could change the redirect marker")
		}
	}

	if len(redirect) == 0 {
		return
	}

	preparedRules(in, ip, redirect, "smtpd.redirect_accounts", fail)

	// Cleanup rules know the ingress only: one that can edit and may see
	// submission reaches the redirect input.
	for i, r := range in.BeforeQueueRules {
		edits := r.LuaRef != "" || r.HeaderMapRef != "" || r.MIMEHeaderMapRef != "" || r.BodyMapRef != ""
		if edits && (len(r.When.Ingress) == 0 || slices.Contains(r.When.Ingress, "submission")) {
			fail(CodeConflict, ip.Child("cleanup.before_queue_rules").Index(i), "cleanup.ingress_in without submission on an instance with smtpd.redirect_accounts")
		}
	}
}

// preparedListeners checks and names the listeners with smtpd.prepared.
func preparedListeners(in Instance, ip Path, fail func(Code, Path, string, ...Source)) []string {
	var prepared []string

	for _, name := range sortedKeys(in.Listeners) {
		l := in.Listeners[name]
		if !l.Prepared {
			continue
		}

		prepared = append(prepared, name)
		lp := ip.Child("smtpd.listeners").Child(name)

		switch {
		case l.Protocol != "smtp":
			fail(CodeConflict, lp.Child("smtpd.protocol"), "smtp: a prepared copy is relayed, never submitted or delivered")
		case len(l.RedirectAccounts) > 0:
			fail(CodeConflict, lp.Child("smtpd.redirect_accounts"), "empty: a prepared copy left srsmail already")
		case l.AddMissingHeaders:
			fail(CodeConflict, lp.Child("smtpd.add_missing_headers"), "false: a prepared copy leaves as it came")
		case len(l.XClient.TrustedPeers) > 0:
			fail(CodeConflict, lp.Child("smtpd.xclient").Child("smtpd.trusted_peers"), "empty: a delegated client view would bypass smtpd.prepared_client_ip_in")
		case len(l.PreparedClients) == 0:
			fail(CodeConflict, lp.Child("smtpd.prepared_client_ip_in"), "the forwarding service's client prefixes: the exemptions never reach anyone else")
		}
	}

	for _, name := range sortedKeys(in.Listeners) {
		l := in.Listeners[name]
		if l.Prepared {
			continue
		}

		if len(l.PreparedClients) > 0 {
			fail(CodeConflict, ip.Child("smtpd.listeners").Child(name).Child("smtpd.prepared_client_ip_in"), "smtpd.prepared: true")
		}

		if l.PreparedGrantKey.IsSet() {
			fail(CodeConflict, ip.Child("smtpd.listeners").Child(name).Child("smtpd.prepared_grant_key"), "smtpd.prepared: true")
		}
	}

	return prepared
}

// preparedRules refuses the rules with an external entry that reach a
// listener in prepared, the listeners with option.
func preparedRules(in Instance, ip Path, prepared []string, option string, fail func(Code, Path, string, ...Source)) {
	type rule struct {
		path      Path
		external  bool
		listeners []string
	}

	var rules []rule

	for i, r := range in.RelayRules {
		rules = append(rules, rule{ip.Child("smtpd.relay_rules").Index(i), r.LuaRef != "", r.When.Listeners})
	}

	for i, r := range in.MailFromRules {
		rules = append(rules, rule{ip.Child("smtpd.mail_from_rules").Index(i), external(r.LuaRef, r.HookRef, r.PolicyServiceRef, r.NauthilusRef), r.When.Listeners})
	}

	for i, r := range in.RcptRules {
		rules = append(rules, rule{ip.Child("smtpd.rcpt_rules").Index(i), external(r.LuaRef, r.HookRef, r.MilterRef, r.PolicyServiceRef, r.NauthilusRef), r.When.Listeners})
	}

	for _, st := range []struct {
		key   string
		rules []StageRule
	}{
		{"smtpd.connect_rules", in.ConnectRules}, {"smtpd.helo_rules", in.HeloRules},
		{"smtpd.before_data_rules", in.BeforeDataRules}, {"smtpd.end_of_message_rules", in.EndOfMessageRules},
	} {
		for i, r := range st.rules {
			rules = append(rules, rule{ip.Child(st.key).Index(i), external(r.LuaRef, r.HookRef, r.MilterRef, r.PolicyServiceRef, r.NauthilusRef), r.When.Listeners})
		}
	}

	for _, r := range rules {
		reaches := len(r.listeners) == 0 || slices.ContainsFunc(r.listeners, func(l string) bool { return slices.Contains(prepared, l) })
		if r.external && reaches {
			fail(CodeConflict, r.path, "a rule without an external entry, or smtpd.listener_in_ref naming no listener with "+option)
		}
	}

	// The end-of-headers rules know no listener: a Lua entry there would
	// reach the prepared input.
	for i, r := range in.EndOfHeadersRules {
		if r.LuaRef != "" {
			fail(CodeConflict, ip.Child("smtpd.end_of_headers_rules").Index(i), "no Lua entry on an instance with a listener with "+option)
		}
	}
}

// external reports a rule that names an external entry.
func external(refs ...string) bool {
	return slices.ContainsFunc(refs, func(r string) bool { return r != "" })
}
