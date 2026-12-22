package config

import (
	"fmt"
	"net/netip"
	"strings"

	"github.com/croessner/switchpost/internal/ipc/queuewire"
)

// validateBind checks the outbound source bindings of instances and
// routes (M3.4 WP-6, ARCHITECTURE "Outbound SMTP with EHLO names and
// source addresses"): auto, disabled or a local unicast address of the
// field's family, and at least one usable family for every TCP route of
// every instance after inheritance.
func validateBind(c *Config, fail func(Code, Path, string, ...Source)) {
	for _, name := range sortedKeys(c.Instances) {
		in, ip := c.Instances[name], Path{"core.instances", name}
		checkBind(in.BindIPv4, false, ip.Child("smtp.bind_ipv4"), fail)
		checkBind(in.BindIPv6, true, ip.Child("smtp.bind_ipv6"), fail)
	}

	for _, rname := range sortedKeys(c.Routes) {
		r, rp := c.Routes[rname], Path{"routing.routes", rname}
		checkBind(r.BindIPv4, false, rp.Child("smtp.bind_ipv4"), fail)
		checkBind(r.BindIPv6, true, rp.Child("smtp.bind_ipv6"), fail)

		// The queue budgets each recipient's stored identity in a lease
		// frame (queuewire.MaxBinding).
		for _, iname := range sortedKeys(c.Instances) {
			if !identityFits(r, EgressIdentity(rname, r, c.Instances[iname])) {
				fail(CodeConflict, rp.Child("smtp.next_hop"), fmt.Sprintf("an egress identity of at most %d printable ASCII bytes for instance %s: a shorter or plainer route name, socket path or EHLO name", queuewire.MaxBinding, iname))

				break
			}
		}

		if r.Transport == "discard" {
			continue
		}

		if strings.HasPrefix(r.NextHop, "unix:") {
			if r.BindIPv4 != "" || r.BindIPv6 != "" {
				fail(CodeConflict, rp.Child("smtp.next_hop"), "a TCP next hop for a source binding")
			}

			continue
		}

		literal, _ := netip.ParseAddrPort(r.NextHop)

		for _, iname := range sortedKeys(c.Instances) {
			in := c.Instances[iname]
			no4, no6 := Inherit(r.BindIPv4, in.BindIPv4) == "disabled", Inherit(r.BindIPv6, in.BindIPv6) == "disabled"

			switch a := literal.Addr().Unmap(); {
			case no4 && no6:
				fail(CodeConflict, rp.Child("smtp.bind_ipv4"), "at least one address family not disabled for instance "+iname)
			case a.Is4() && no4, a.Is6() && no6:
				// A literal next hop of a disabled family could never be
				// reached.
				fail(CodeConflict, rp.Child("smtp.next_hop"), "a next hop of an address family not disabled for instance "+iname)
			}
		}
	}
}

// identityFits reports an egress identity a lease frame holds; an
// srsmail route's also travels from receive to the queue as a return
// binding, in printable ASCII only.
func identityFits(r Route, id string) bool {
	if len(id) > queuewire.MaxBinding {
		return false
	}

	return r.Transport != "srsmail" || strings.IndexFunc(id, func(c rune) bool { return c < ' ' || c > '~' }) < 0
}

// EgressIdentity is the egress identity of a route for an instance: its
// name, effective EHLO name and source binding per family; the name keeps
// a later change of route from passing as the same identity. The queue stores it
// with each recipient at the first lease and deliver checks it before
// every attempt (ARCHITECTURE "Required stable mapping", M3.4 WP-6b). A
// Unix-socket next hop has none, except an srsmail route: its provider
// socket and producer instance hold the contexts a retry must find
// again, so another provider never sees a recipient the first one may
// have sent, and its mode and marker field the classification a retry
// must keep (M6.1).
func EgressIdentity(name string, r Route, in Instance) string {
	if r.Transport == "srsmail" {
		// The mode and the marker field decide what a queued message
		// is: a reload that changes either never reinterprets one an
		// earlier attempt has seen.
		return "route=" + name + " srsmail=" + r.NextHop + " instance=" + r.SRSMail.Instance + " mode=" + r.SRSMail.Mode + " marker=" + strings.ToLower(r.SRSMail.MarkerField)
	}

	// The instance behind the endpoint takes over the queue's duty: a bound
	// recipient never moves to another one by a reload (M8.1).
	if r.Transport == "grpc" {
		return "route=" + name + " grpc=" + strings.ToLower(r.GRPCEndpoint) + " instance=" + r.GRPCDestination
	}

	if strings.HasPrefix(r.NextHop, "unix:") || r.Transport == "discard" {
		return ""
	}

	ehlo := r.EHLOName
	if ehlo == "" {
		ehlo = in.EHLOName
	}

	if ehlo == "" {
		ehlo = in.Hostname
	}

	return "route=" + name + " ehlo=" + strings.ToLower(ehlo) + " v4=" + Inherit(r.BindIPv4, in.BindIPv4) + " v6=" + Inherit(r.BindIPv6, in.BindIPv6)
}

// Inherit returns a route's binding or, when absent, the instance's; auto
// when neither is set.
func Inherit(route, instance string) string {
	switch {
	case route != "":
		return route
	case instance != "":
		return instance
	}

	return "auto"
}

func checkBind(v string, six bool, p Path, fail func(Code, Path, string, ...Source)) {
	if v == "" || v == "auto" || v == "disabled" {
		return
	}

	a, err := netip.ParseAddr(v)

	family := "IPv4"
	if six {
		family = "IPv6"
	}

	if err != nil || a.Zone() != "" || a.Is4In6() || a.Is6() != six || !a.IsGlobalUnicast() && !a.IsPrivate() && !a.IsLoopback() {
		fail(CodeInvalidValue, p, "auto, disabled or a local unicast "+family+" address")
	}
}
