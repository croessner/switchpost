package config

import (
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

// adminUser is a local user name or a numeric user ID.
var adminUser = regexp.MustCompile(`^(?:[0-9]{1,10}|[a-z_][a-z0-9_.-]{0,31})$`)

// validateAdmin checks the management roles (M4.5 WP-2): every user is a
// local user name or numeric user ID and every instance exists.
func validateAdmin(c *Config, fail func(Code, Path, string, ...Source)) {
	for _, name := range sortedKeys(c.AdminRoles) {
		r, rp := c.AdminRoles[name], Path{"admin.roles", name}

		for i, u := range r.Users {
			if !adminUser.MatchString(u) {
				fail(CodeInvalidValue, rp.Child("admin.users").Index(i), "a local user name or a numeric user ID")
			}
		}

		if len(r.Users) == 0 && len(r.Principals) == 0 {
			fail(CodeRequired, rp.Child("admin.users"), "local users or remote admin.principals")
		}

		for i, p := range r.Principals {
			// No comma: the audit line joins a peer's matched names with
			// one.
			if p == "" || strings.ContainsFunc(p, func(c rune) bool { return c < 0x21 || c > 0x7e || c == ',' }) {
				fail(CodeInvalidValue, rp.Child("admin.principals").Index(i), "a certificate common name or DNS name, printable ASCII without spaces or commas")
			}
		}

		for i, in := range r.Instances {
			if _, ok := c.Instances[in]; !ok {
				fail(CodeUnknownReference, rp.Child("admin.instances").Index(i), "the name of a core.instances entry")
			}
		}
	}
}

// validateAdminRemote checks the remote listeners (M4.5 WP-2d): each
// names an instance, listens on its own address and authenticates every
// peer by a verified client certificate.
func validateAdminRemote(c *Config, fail func(Code, Path, string, ...Source)) {
	for _, name := range sortedKeys(c.AdminRemote) {
		r, rp := c.AdminRemote[name], Path{"admin.remote", name}

		if _, ok := c.Instances[name]; !ok {
			fail(CodeUnknownReference, rp, "the name of a core.instances entry")
		}

		switch p, ok := c.TLS[string(r.TLSProfile)]; {
		case !ok:
			fail(CodeUnknownReference, rp.Child("admin.tls_profile_ref"), "the name of a tls.profiles entry")
		default:
			checkServiceProfile(p, rp.Child("admin.tls_profile_ref"), fail)
		}
	}
}

// validatePrometheus checks the scrape settings (M4.5 WP-4): a TLS
// profile serves a certificate and verifies every client's.
func validatePrometheus(c *Config, fail func(Code, Path, string, ...Source)) {
	ref := c.Prometheus.TLSProfile
	if ref == "" {
		return
	}

	at := Path{"prometheus.scrape", "prometheus.tls_profile_ref"}

	switch p, ok := c.TLS[string(ref)]; {
	case !ok:
		fail(CodeUnknownReference, at, "the name of a tls.profiles entry")
	default:
		checkServiceProfile(p, at, fail)
	}
}

// checkServiceProfile checks the server profile of a service that
// authenticates its clients by certificate: a server certificate and
// require_and_verify; only SMTP listeners check tls.client_crl_file so
// far.
func checkServiceProfile(p TLSProfile, at Path, fail func(Code, Path, string, ...Source)) {
	switch {
	case len(p.Certificates) == 0 || p.ClientAuth != "require_and_verify":
		fail(CodeConflict, at, "a profile with a server certificate and tls.client_auth: require_and_verify")
	case p.ClientCRLFile != "":
		fail(CodeValueNotImplemented, at, "a profile without tls.client_crl_file; only SMTP listeners check CRLs")
	}
}

// validateTCPListens checks that the TLS reporting service and the remote
// management listeners bind an address and port no SMTP listener and no
// other of them binds, wildcard and dual-stack bindings included. A host name is compared by its spelling only.
// tcpListen is one TCP listener outside the SMTP listeners.
type tcpListen struct {
	addr string
	path Path
}

// tcpListens lists the TLS reporting service's, the MCP endpoint's, the
// remote management and every scrape listener.
func tcpListens(c *Config) []tcpListen {
	type listen = tcpListen

	list := []listen{}
	if c.TLSRPTService.Listen != "" {
		list = append(list, listen{c.TLSRPTService.Listen, Path{"tlsrpt.service", "tlsrpt.listen"}})
	}

	if c.TLSRPTService.ReceiveListen != "" {
		list = append(list, listen{c.TLSRPTService.ReceiveListen, Path{"tlsrpt.service", "tlsrpt.receive_listen"}})
	}

	if c.MCPService.Listen != "" {
		list = append(list, listen{c.MCPService.Listen, Path{"mcp.service", "mcp.listen"}})
	}

	if c.MCPService.MetricsListen != "" {
		list = append(list, listen{c.MCPService.MetricsListen, Path{"mcp.service", "mcp.metrics_listen"}})
	}

	for _, name := range sortedKeys(c.AdminRemote) {
		list = append(list, listen{c.AdminRemote[name].Listen, Path{"admin.remote", name, "admin.listen"}})
	}

	// The scrape listeners of every role (M4.5 WP-4).
	if c.TLSRPTService.MetricsListen != "" {
		list = append(list, listen{c.TLSRPTService.MetricsListen, Path{"tlsrpt.service", "tlsrpt.metrics_listen"}})
	}

	for _, name := range sortedKeys(c.Instances) {
		in := c.Instances[name]

		if a := in.GRPCRelay.Listen; a != "" {
			list = append(list, listen{a, Path{"core.instances", name, "grpc.relay", "grpc.listen"}})
		}

		if j := in.JMAPSubmit; j.Enabled && j.Listen != "" {
			list = append(list, listen{j.Listen, Path{"core.instances", name, "jmap.submit", "jmap.listen"}})
		}
	}

	for _, name := range sortedKeys(c.Instances) {
		pl := c.Instances[name].Prometheus

		for _, r := range []struct{ key, addr string }{
			{"prometheus.receive", pl.Receive}, {"prometheus.cleanup", pl.Cleanup}, {"prometheus.queue", pl.Queue}, {"prometheus.deliver", pl.Deliver},
		} {
			if r.addr != "" {
				list = append(list, listen{r.addr, Path{"core.instances", name, "prometheus.listeners", r.key}})
			}
		}
	}

	return list
}

func validateTCPListens(c *Config, ports map[int64][]binding, fail func(Code, Path, string, ...Source), at func(Path) Source) {
	list := tcpListens(c)
	names := map[string]Path{}

	for _, l := range list {
		host, port, err := net.SplitHostPort(l.addr)
		if err != nil {
			continue // the field's format check reports it
		}

		n, err := strconv.ParseInt(port, 10, 64)
		if err != nil {
			continue
		}

		addr, err := netip.ParseAddr(host)

		switch {
		case host == "":
			addr = netip.IPv6Unspecified()
		case err != nil:
			// A host name may resolve to any address, a wildcard
			// included: it conflicts with every binding of its port.
			if other, ok := names[strings.ToLower(l.addr)]; ok {
				fail(CodeConflict, l.path, "an address and port not bound by another listener", at(other))
			}

			for _, b := range ports[n] {
				fail(CodeConflict, l.path, "a port no other listener binds, since a host name may resolve to any address", at(b.path))
			}

			names[strings.ToLower(l.addr)] = l.path
			ports[n] = append(ports[n], binding{netip.IPv6Unspecified(), l.path, true})

			continue
		}

		own := binding{addr.Unmap(), l.path, true}

		for _, b := range ports[n] {
			if own.overlaps(b) {
				fail(CodeConflict, l.path, "an address and port not overlapping another listener, including wildcard and dual-stack bindings", at(b.path))
			}
		}

		ports[n] = append(ports[n], own)
	}
}
