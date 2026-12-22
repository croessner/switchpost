package receive

import (
	"context"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// DNS block lists (M10.2, docs/status.md): smtpd.use: dnsbl in the RCPT
// rules, like Postfix reject_rbl_client. A list answers with addresses of
// 127.0.0.0/8 (RFC 5782 §2.1); everything else is no listing.

// actionListed is a positive listing.
const actionListed = "dnsbl_listed"

var (
	dnsblAnswers = netip.MustParsePrefix("127.0.0.0/8")
	// dnsblErrors is the range large lists answer with when they refuse a
	// query, for example one through a public resolver.
	dnsblErrors = netip.MustParsePrefix("127.255.255.0/24")
	// dnsblNever is the address a list never lists (RFC 5782 §5); one that
	// answers with it for a client answers everything.
	dnsblNever = netip.MustParseAddr("127.0.0.1")
)

// dnsblName is the name a client's address has in a zone: its octets, or
// for IPv6 its nibbles, reversed (RFC 5782 §2.1, §2.4).
func dnsblName(a netip.Addr, zone string) string {
	var b strings.Builder

	if a = a.Unmap(); a.Is4() {
		for _, o := range slices.Backward(a.AsSlice()) {
			b.WriteString(strconv.Itoa(int(o)))
			b.WriteByte('.')
		}

		return b.String() + zone
	}

	const hex = "0123456789abcdef"

	for _, o := range slices.Backward(a.AsSlice()) {
		b.WriteByte(hex[o&15])
		b.WriteByte('.')
		b.WriteByte(hex[o>>4])
		b.WriteByte('.')
	}

	return b.String() + zone
}

// dnsblCheck asks the rule's zones for the client: the first listing
// decides, and a zone that gave no usable answer counts only when no other
// one lists the client.
func (r *rules) dnsblCheck(ctx context.Context, c *rcptRule, f sessionFacts) string {
	if r.dns == nil {
		return "error"
	}

	if !f.client.IsValid() {
		return "continue"
	}

	result := "continue"

	for i, zone := range c.zones {
		key := "dnsbl:" + c.id + "/" + strconv.Itoa(i) + ":" + zone + ":" + f.client.Unmap().String()

		v, ok := f.dns.get(r.dnsProfile, key)
		if !ok {
			v = r.dnsblZone(ctx, c, f.client, zone)
			f.dns.put(r.dnsProfile, key, v)

			switch v {
			case actionListed:
				f.dns.note(r.dnsProfile, foundKey{source: "dnsbl", check: zone, client: addrText(f.client)}, "listed")
			case "continue":
				f.dns.note(r.dnsProfile, foundKey{source: "dnsbl", check: zone, client: addrText(f.client)}, "not_listed")
			}
		}

		switch v {
		case actionListed:
			r.log.Info("client on a block list", "rule", c.id, "zone", zone, "listener", f.listener)

			return actionListed
		case "error":
			r.log.Warn("dns check unavailable", "check", "dnsbl", "zone", zone, "listener", f.listener)

			result = "error"
		}
	}

	if result == "error" && c.onError == "continue" {
		return "continue"
	}

	return result
}

func (r *rules) dnsblZone(ctx context.Context, c *rcptRule, client netip.Addr, zone string) string {
	ips, err := r.dns.A(ctx, dnsblName(client, zone))
	if err != nil {
		return "error"
	}

	result := "continue"

	for _, ip := range ips {
		switch {
		case !dnsblAnswers.Contains(ip) || dnsblErrors.Contains(ip) || ip == dnsblNever:
			result = "error"
		case len(c.codes) == 0 || inPrefixes(c.codes, ip):
			return actionListed
		}
	}

	return result
}
