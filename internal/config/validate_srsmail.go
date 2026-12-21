package config

import (
	"fmt"
	"slices"
	"strings"
)

// srsmailIdentifier reports an srsmail identifier: 1 to 64 characters
// a-z, A-Z, 0-9, '_' or '-'.
func srsmailIdentifier(s string) bool {
	return s != "" && len(s) <= 64 && strings.IndexFunc(s, func(r rune) bool {
		return (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && r != '_' && r != '-'
	}) < 0
}

// validateRouteSRSMail checks a route with routing.transport: srsmail
// (M6.1): its private API on a Unix socket, the complete producer
// identity, the unchanged copy (no delivery header, TLS or login of its
// own) and a route for unmarked messages that delivers them by itself.
// A provider block on another transport is refused, so a redirect never
// leaves without SRS by a configuration slip.
func validateRouteSRSMail(routes map[string]Route, name string, fail func(Code, Path, string, ...Source)) {
	r, p := routes[name], Path{"routing.routes", name}
	sp := p.Child("forwarding.srsmail")

	if r.Transport != "srsmail" {
		if r.SRSMail.Set() {
			fail(CodeConflict, sp, "routing.transport: srsmail")
		}

		return
	}

	switch {
	case !strings.HasPrefix(r.NextHop, "unix:"):
		fail(CodeConflict, p.Child("smtp.next_hop"), "the Unix socket of the srsmail API")
	case r.FinalDelivery:
		fail(CodeConflict, p.Child("smtp.final_delivery"), "false: srsmail relays the copy")
	case r.DeliveryHeaders.PerRecipient() || r.DeliveryHeaders.ReturnPath || len(r.DeliveryHeaders.Remove) > 0 || r.Auth.Set():
		fail(CodeConflict, p, "no smtp.delivery_headers and no smtp.auth: srsmail gets the message as queued")
	}

	validateSRSMailProvider(r.SRSMail, sp, fail)

	if r.SRSMail.Mode == "return" {
		validateSRSMailReturn(r.SRSMail, sp, fail)

		return
	}

	if r.SRSMail.ClassicLocalRoute != "" || len(r.SRSMail.LocalDomains) > 0 {
		fail(CodeConflict, sp.Child("forwarding.classic_local_route"), "forwarding.mode: return")
	}

	if r.SRSMail.SigningDomain == "" {
		fail(CodeRequired, sp.Child("forwarding.signing_domain"), "the signing domain of the forwarded copies")
	}

	validateUnmarkedRoute(routes, r.SRSMail.UnmarkedRoute, sp.Child("forwarding.unmarked_route_ref"), fail)
}

// validateSRSMailReturn checks a return route: srsmail's routes, and no
// setting of the redirect mode, which a return never reads.
func validateSRSMailReturn(s SRSMailRoute, sp Path, fail func(Code, Path, string, ...Source)) {
	if s.SigningDomain != "" || s.UnmarkedRoute != "" || s.RequireTLS {
		fail(CodeConflict, sp, "no forwarding.signing_domain, forwarding.unmarked_route_ref or forwarding.require_tls on a return route: srsmail's return route decides them")
	}

	switch {
	case s.ClassicLocalRoute == "" && len(s.LocalDomains) > 0:
		fail(CodeRequired, sp.Child("forwarding.classic_local_route"), "the classic local route the local domains take")
	case s.ClassicLocalRoute != "" && !srsmailIdentifier(s.ClassicLocalRoute):
		fail(CodeInvalidValue, sp.Child("forwarding.classic_local_route"), "1 to 64 characters a-z, A-Z, 0-9, '_' or '-'")
	case s.ClassicLocalRoute != "" && len(s.LocalDomains) == 0:
		fail(CodeRequired, sp.Child("forwarding.local_domains"), "the domains whose return targets take the classic local route")
	}
}

// validateSRSMailProvider checks the producer identity and the marker.
func validateSRSMailProvider(s SRSMailRoute, sp Path, fail func(Code, Path, string, ...Source)) {
	if !s.Token.IsSet() {
		fail(CodeRequired, sp.Child("forwarding.token"), "a ${file:...} reference to the producer's bearer token")
	}

	for _, f := range []struct{ key, v string }{{"forwarding.instance", s.Instance}, {"forwarding.route", s.Route}} {
		if !srsmailIdentifier(f.v) {
			fail(CodeInvalidValue, sp.Child(f.key), "1 to 64 characters a-z, A-Z, 0-9, '_' or '-'")
		}
	}

	if strings.IndexFunc(s.MarkerField, func(r rune) bool { return r < 33 || r > 126 || r == ':' }) >= 0 || slices.ContainsFunc([]string{"Received", "Bcc", "Resent-Bcc", "Date", "Message-ID"}, func(n string) bool { return strings.EqualFold(s.MarkerField, n) }) {
		fail(CodeInvalidValue, sp.Child("forwarding.marker_field"), "the header field name the mailbox server prepends to a redirect, not Received, which deliver reads as trace, nor Bcc or Resent-Bcc, which smtpd.remove_bcc removes, nor Date or Message-ID, which smtpd.add_missing_headers adds")
	}

	// A return whose copy a script edited also holds that copy beside
	// the queued original.
	if charge := SRSMailCharge + srsReturnCopy(s); s.WorkingSetBytes < charge*s.MaxMessageBytes {
		fail(CodeConflict, sp.Child("forwarding.working_set_bytes"), fmt.Sprintf("at least %d times forwarding.max_message_bytes: one request holds the message, two base64 copies and their encoding, and a return an edited copy as well", charge))
	}
}

// SRSMailCharge is what one srsmail request holds per message byte: the
// message, its two base64 copies (4/3 each) in the context and the
// encoded request, rounded up.
const SRSMailCharge = 7

// srsReturnCopy is the per-byte charge of a return route's edited copy.
func srsReturnCopy(s SRSMailRoute) int64 {
	if s.Mode == "return" {
		return 1
	}

	return 0
}

// validateUnmarkedRoute checks the route of unmarked messages: one that
// delivers by itself and gains no X-Original-To, which receive kept no
// received address apart for.
func validateUnmarkedRoute(routes map[string]Route, ref Ref, up Path, fail func(Code, Path, string, ...Source)) {
	if ref == "" {
		return
	}

	u, ok := routes[string(ref)]

	switch {
	case !ok:
		fail(CodeUnknownReference, up, "the name of a routing.routes entry")
	case u.Transport == "srsmail":
		fail(CodeConflict, up, "a route that delivers by itself, not through srsmail")
	case u.DeliveryHeaders.XOriginalTo:
		fail(CodeConflict, up, "a route without smtp.x_original_to: receive kept no received address apart for it")
	}
}
