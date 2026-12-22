package receive

import (
	"net/netip"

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
// and block list answers a rule asked for. A failed check gives none, and no
// field of the message is ever one.
func (f sessionFacts) findings() []cleanupwire.Finding {
	var out []cleanupwire.Finding

	add := func(source, check, result string) {
		if x := (cleanupwire.Finding{Source: source, Check: check, Result: result}); len(out) < cleanupwire.MaxFindings && x.Valid() {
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

	for _, x := range f.dns.findings(addrText(f.client)) {
		add(x.Source, x.Check, x.Result)
	}

	return out
}

// luaLimits are the limits of the transaction a script may plan with.
func (p *Policy) luaLimits() map[string]int64 {
	out := map[string]int64{}

	for name, v := range map[string]int64{"max_message_bytes": p.MaxMessage, "max_accepted_recipients": int64(p.MaxRecipients), "max_recipients_per_domain": int64(p.MaxPerDomain)} {
		if v > 0 {
			out[name] = v
		}
	}

	return out
}
