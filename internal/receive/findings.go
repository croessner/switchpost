package receive

import (
	"net/netip"
	"strings"

	"github.com/croessner/switchpost/internal/ipc/cleanupwire"
)

func addrText(a netip.Addr) string {
	if !a.IsValid() {
		return ""
	}

	return a.Unmap().String()
}

// findings are the results of SwitchPost's own checks of the client, for the
// ctx field of that name: its certificate, its partner identity, and the DNS
// and block list answers a rule asked for; and what the filters of
// smtpd.finding_sources found about the message. A failed check gives none, and
// no field the message brought is ever one.
func (f sessionFacts) findings() []cleanupwire.Finding {
	var out []cleanupwire.Finding

	add := func(source, check, result string) {
		x := cleanupwire.Finding{Source: source, Check: check, Result: result}

		switch {
		case !x.Valid() || len(out) >= cleanupwire.MaxFindings:
		case len(out) == cleanupwire.MaxFindings-1:
			// A script can tell a list that is not whole.
			out = append(out, cleanupwire.Finding{Source: "switchpost", Check: "findings", Result: "truncated"})
		default:
			out = append(out, x)
		}
	}

	switch {
	case f.certVerified:
		add("tls", "client_certificate", "verified")
	case f.certPresented:
		add("tls", "client_certificate", "unverified")
	}

	if f.partner != "" {
		add("identity", "partner", f.partner)
	}

	if f.checked != nil {
		for _, x := range f.checked.list {
			add(x.source, x.Method, x.Value)
		}
	}

	for _, x := range f.dns.findings(addrText(f.client), strings.ToLower(f.heloName)) {
		add(x.Source, x.Check, x.Result)
	}

	return out
}

// luaLimits are the limits of the transaction a script may plan with: the
// first two are the connection's, whatever a reload changed since.
func (s *session) luaLimits() map[string]int64 {
	out := map[string]int64{}

	for name, v := range map[string]int64{"max_message_bytes": s.maxMessage, "max_accepted_recipients": int64(s.maxRecipients), "max_recipients_per_domain": int64(s.p.MaxPerDomain)} {
		if v > 0 {
			out[name] = v
		}
	}

	return out
}
