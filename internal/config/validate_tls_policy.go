package config

// validatePolicyMaps checks smtp.tls_profiles and the maps that name them
// (M12.2): every instance that uses a route needs the map of
// a route, and a value known at load names one of its profiles.
func validatePolicyMaps(c *Config, fail func(Code, Path, string, ...Source)) {
	// used says whether a map serves an mx route, whose keys are domains.
	used := map[string]map[bool]bool{}

	for _, name := range sortedKeys(c.Routes) {
		r := c.Routes[name]
		if r.PolicyMap == "" {
			continue
		}

		if used[r.PolicyMap] == nil {
			used[r.PolicyMap] = map[bool]bool{}
		}

		used[r.PolicyMap][r.NextHop == "mx"] = true

		for _, in := range sortedKeys(c.Instances) {
			if _, ok := c.Instances[in].Maps[r.PolicyMap]; !ok && RoutesUsed(*c, c.Instances[in])[name] {
				fail(CodeUnknownReference, Path{"routing.routes", name, "smtp.policy_map_ref"}, "the name of a lookup.maps entry of every instance that uses the route; instance "+in+" lacks it")
			}
		}
	}

	for _, name := range sortedKeys(c.Instances) {
		in, ip := c.Instances[name], Path{"core.instances", name}

		for _, p := range sortedKeys(in.OutboundTLS) {
			validateOutboundTLS(in.OutboundTLS[p], ip.Child("smtp.tls_profiles").Child(p), c.TLS, fail)
		}

		for _, m := range sortedKeys(in.Maps) {
			if used[m] != nil {
				validatePolicyMap(in, m, used[m], ip, fail)
			}
		}
	}
}

func validatePolicyMap(in Instance, name string, mx map[bool]bool, ip Path, fail func(Code, Path, string, ...Source)) {
	m, mp := in.Maps[name], ip.Child("lookup.maps").Child(name)

	check := func(v string, p Path) {
		o, ok := in.OutboundTLS[v]

		switch {
		case !ok:
			fail(CodeUnknownReference, p, "the name of a smtp.tls_profiles entry of this instance")
		case mx[false] && (o.TLSPolicy == "dane" || o.TLSPolicy == "dane_only"):
			fail(CodeConflict, p, "a profile without DANE: the map serves a fixed next hop")
		}
	}

	switch {
	case m.List():
		for _, ref := range knownMembers(in, m) {
			validatePolicyMap(in, ref, mx, ip, fail)
		}
	case m.Regexp():
		validatePatternValues(m, mp, true, func(v string) bool { _, ok := in.OutboundTLS[v]; return ok }, "the name of a smtp.tls_profiles entry of this instance", fail)
	case m.Dynamic():
		if m.ConnectionRef != "" && m.Service != "map" {
			fail(CodeConflict, mp.Child("lookup.service"), "map for TLS policies")
		}
	default:
		seen := map[string]string{}

		for _, k := range sortedKeys(m.Entries) {
			kp := mp.Child("lookup.entries").Child(k)

			if other, dup := seen[PolicyKey(k)]; dup {
				fail(CodeConflict, kp, "one entry per next hop or domain; "+other+" is the same one")
			}

			seen[PolicyKey(k)] = k

			if v := m.Entries[k]; len(v) != 1 {
				fail(CodeInvalidValue, kp, "exactly one smtp.tls_profiles name")
			} else {
				check(v[0], kp)
			}
		}
	}
}
