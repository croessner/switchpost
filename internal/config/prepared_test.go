package config

import (
	"strings"
	"testing"
)

// preparedSrc gives the fixture's listener smtpd.prepared, a second
// listener "hub", and adds rules after the instance's inbound domains.
func preparedSrc(t *testing.T, listener, rules string) string {
	t.Helper()

	src := validWith(t, "        smtpd.max_connections: 20\n", "        smtpd.max_connections: 20\n        smtpd.prepared: true\n        smtpd.prepared_client_ip_in: [\"127.0.0.1/32\"]\n"+listener+
		"      hub:\n        smtpd.protocol: smtp\n        smtpd.addresses: [\"127.0.0.1\"]\n        smtpd.port: 2526\n")

	return strings.Replace(src, "    smtpd.inbound_domains:\n", rules+"    smtpd.inbound_domains:\n", 1)
}

// TestPreparedListener (M6.1): a prepared listener is an SMTP listener
// that adds no field, and no rule with an external entry reaches it.
func TestPreparedListener(t *testing.T) {
	if g, diags := compileString(preparedSrc(t, "", "")); g == nil {
		t.Fatalf("refused: %v", diags)
	} else if !g.model.Instances["mx.Kunde.example"].Listeners["test"].Prepared {
		t.Fatal("not prepared")
	}

	lua := "    smtpd.relay_rules:\n      - smtpd.lua_ref: relay\n"
	for name, c := range map[string]struct{ src, path string }{
		"lmtp":              {strings.Replace(preparedSrc(t, "", ""), "        smtpd.protocol: smtp\n        smtpd.addresses: [\"127.0.0.1\", \"::1\"]", "        smtpd.protocol: lmtp\n        smtpd.addresses: [\"127.0.0.1\", \"::1\"]", 1), "smtpd.listeners/test/smtpd.protocol"},
		"no clients":        {strings.Replace(preparedSrc(t, "", ""), "        smtpd.prepared_client_ip_in: [\"127.0.0.1/32\"]\n", "", 1), "smtpd.listeners/test/smtpd.prepared_client_ip_in"},
		"clients without":   {strings.Replace(preparedSrc(t, "", ""), "        smtpd.port: 2526\n", "        smtpd.port: 2526\n        smtpd.prepared_client_ip_in: [\"127.0.0.1/32\"]\n", 1), "smtpd.listeners/hub/smtpd.prepared_client_ip_in"},
		"grant key without": {strings.Replace(preparedSrc(t, "", ""), "        smtpd.port: 2526\n", "        smtpd.port: 2526\n        smtpd.prepared_grant_key: \"${file:/run/secrets/grant}\"\n", 1), "smtpd.listeners/hub/smtpd.prepared_grant_key"},
		"missing headers":   {preparedSrc(t, "        smtpd.add_missing_headers: true\n", ""), "smtpd.listeners/test/smtpd.add_missing_headers"},
		"xclient":           {preparedSrc(t, "        smtpd.xclient:\n          smtpd.trusted_peers: [\"127.0.0.1/32\"]\n          smtpd.attributes: [ADDR]\n", ""), "smtpd.listeners/test/smtpd.xclient/smtpd.trusted_peers"},
		"redirect input":    {preparedSrc(t, "        smtpd.redirect_accounts: [\"svc-shardpost\"]\n", ""), "smtpd.listeners/test/smtpd.redirect_accounts"},
		"lua relay":         {preparedSrc(t, "", lua), "smtpd.relay_rules/0"},
		"lua on prepared":   {preparedSrc(t, "", "    smtpd.relay_rules:\n      - smtpd.lua_ref: relay\n        smtpd.when: {smtpd.listener_in_ref: [test]}\n"), "smtpd.relay_rules/0"},
		"mail hook":         {preparedSrc(t, "", "    smtpd.mail_from_rules:\n      - smtpd.mta_hook_ref: scan\n"), "smtpd.mail_from_rules/0"},
		"rcpt policy":       {preparedSrc(t, "", "    smtpd.rcpt_rules:\n      - smtpd.policy_service_ref: policy\n"), "smtpd.rcpt_rules/0"},
		"rcpt nauthilus":    {preparedSrc(t, "", "    smtpd.rcpt_rules:\n      - smtpd.nauthilus_ref: nauthilus\n"), "smtpd.rcpt_rules/0"},
		"connect milter":    {preparedSrc(t, "", "    smtpd.connect_rules:\n      - smtpd.milter_ref: milter\n"), "smtpd.connect_rules/0"},
		"helo lua":          {preparedSrc(t, "", "    smtpd.helo_rules:\n      - smtpd.lua_ref: helo\n"), "smtpd.helo_rules/0"},
		"data hook":         {preparedSrc(t, "", "    smtpd.before_data_rules:\n      - smtpd.mta_hook_ref: scan\n"), "smtpd.before_data_rules/0"},
		"eom milter":        {preparedSrc(t, "", "    smtpd.end_of_message_rules:\n      - smtpd.milter_ref: milter\n"), "smtpd.end_of_message_rules/0"},
		"header lua":        {preparedSrc(t, "", "    smtpd.end_of_headers_rules:\n      - smtpd.lua_ref: headers\n"), "smtpd.end_of_headers_rules/0"},
	} {
		if _, diags := compileString(c.src); !hasDiag(diags, CodeConflict, c.path) {
			t.Errorf("%s: want conflict at %s, got %v", name, c.path, diags)
		}
	}

	// A rule kept to the other listener, and a static one, may stay.
	for name, rules := range map[string]string{
		"scoped": "    smtpd.end_of_message_rules:\n      - smtpd.milter_ref: milter\n        smtpd.when: {smtpd.listener_in_ref: [hub]}\n",
		"static": "    smtpd.relay_rules:\n      - smtpd.action: permit\n        smtpd.when: {smtpd.client_ip_in: [\"127.0.0.1/32\"]}\n",
	} {
		for _, d := range func() Diagnostics { _, d := compileString(preparedSrc(t, "", rules)); return d }() {
			if d.Code == CodeConflict && strings.Contains(d.Path.String(), "_rules/0") {
				t.Errorf("%s: %v", name, d)
			}
		}
	}
}
