package config

import "strconv"

// validateQuotas checks the admission quotas (M3.4 WP-8b, ARCHITECTURE
// "Validation during loading"): every window limits something and its
// duration occurs once per profile; an instance names existing profiles
// without duplicates, at most one per key type.
//
// A conflict names the other entry as a related source (ARCHITECTURE "Validation during loading").
func validateQuotas(c *Config, fail func(Code, Path, string, ...Source), at func(Path) Source) {
	for _, name := range sortedKeys(c.InboundRateLimits) {
		p, pp := c.InboundRateLimits[name], Path{"smtpd.rate_limits", name}
		seen := map[Duration]Path{}

		for i, w := range p.Windows {
			wp := pp.Child("smtpd.windows").Child(strconv.Itoa(i))

			if w.MaxMessages == 0 && w.MaxAcceptedRcpts == 0 && w.MaxFinalRecipients == 0 {
				fail(CodeRequired, wp, "smtpd.max_messages, smtpd.max_accepted_recipients or smtpd.max_final_recipients")
			}

			if other, dup := seen[w.Window]; dup {
				// 1h and 60m are the same window: all its limits belong
				// in one entry.
				fail(CodeConflict, wp.Child("smtpd.window"), "a duration used once per profile; put all limits of this window in one entry", at(other))

				continue
			}

			seen[w.Window] = wp.Child("smtpd.window")
		}
	}

	for _, name := range sortedKeys(c.Instances) {
		in, ip := c.Instances[name], Path{"core.instances", name}
		if in.RateLimitsRef == nil {
			continue
		}

		rp := ip.Child("smtpd.rate_limits_ref")
		if len(in.RateLimitsRef) == 0 {
			fail(CodeRequired, rp, "at least one smtpd.rate_limits profile, or no list")
		}

		type first struct {
			name string
			path Path
		}

		keys := map[string]first{}

		for i, ref := range in.RateLimitsRef {
			p, ok := c.InboundRateLimits[ref]

			ep := rp.Child(strconv.Itoa(i))

			switch other, dup := keys[p.Key]; {
			case !ok:
				fail(CodeUnknownReference, ep, "the name of a smtpd.rate_limits entry")
			case dup && other.name == ref:
				fail(CodeConflict, ep, "each profile once", at(other.path))
			case dup:
				fail(CodeConflict, ep, "one profile per key type; "+other.name+" also uses "+p.Key, at(other.path))
			default:
				keys[p.Key] = first{ref, ep}
			}
		}
	}
}
