package config

// routingDefaults applies routing.defaults before the checks (M12.1): an
// explicit null relay host becomes the route DirectMX, and a served domain
// without a route takes the one of its class. An instance's own field, null
// included, comes before the global one.
func routingDefaults(d *decoder, c *Config) {
	null := map[string]bool{}

	for _, l := range d.leaves {
		if l.Value == "null" && l.typed == nil {
			null[l.Path.String()] = true
		}
	}

	direct := false

	// effective is the value of a field for an instance; cleared reports
	// that a null decided.
	effective := func(ip Path, own, global Ref, key string) (v Ref, cleared bool) {
		switch {
		case own != "":
			return own, false
		case null[ip.Child("routing.defaults").Child(key).String()]:
			return "", true
		case global != "":
			return global, false
		}

		return "", null[Path{"routing.defaults", key}.String()]
	}

	for _, name := range sortedKeys(c.Instances) {
		in, ip := c.Instances[name], Path{"core.instances", name}

		// An inherited name comes with its source from resolveInherited.
		if _, cleared := effective(ip, in.RoutingDefaults.RelayHost, c.RoutingDefaults.RelayHost, "routing.relayhost_ref"); cleared {
			in.RoutingDefaults.RelayHost, direct = DirectMX, true
		}

		relay, _ := effective(ip, in.RoutingDefaults.RelayTransport, c.RoutingDefaults.RelayTransport, "routing.relay_transport_ref")
		mailbox, _ := effective(ip, in.RoutingDefaults.MailboxTransport, c.RoutingDefaults.MailboxTransport, "routing.mailbox_transport_ref")

		for i := range in.InboundDomains {
			dom := &in.InboundDomains[i]

			switch {
			case dom.Route != "":
			case dom.Class == "relay":
				dom.Route = relay
			default:
				dom.Route = mailbox
			}
		}

		c.Instances[name] = in
	}

	if !direct {
		return
	}

	if _, taken := c.Routes[DirectMX]; taken {
		return // the operator's own route of that name serves
	}

	if c.Routes == nil {
		c.Routes = map[string]Route{}
	}

	c.Routes[DirectMX] = Route{Transport: "smtp", NextHop: "mx"}
}
