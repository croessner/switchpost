package receive

import (
	"context"
	"slices"

	"github.com/croessner/switchpost/internal/ipc/cleanupwire"
)

// The address mappings of a session; a listener with smtpd.prepared
// (M6.1) has none, like Postfix's receive_override_options
// no_address_mappings: its copies are already prepared for their
// targets, so rewriting, expanding or copying them again would change
// what the forwarding service signed and bound.

// prependList is the PREPEND fields for cleanup: none on a prepared
// input, whose copy gains only its Received field, so no field reaches a
// copy srsmail already signed, and none from a redirect account, where
// an added field could pose as the redirect marker.
func (s *session) prependList() []string {
	if s.prepared || s.redirectInput() {
		return nil
	}

	return s.prepend.list()
}

// redirectInput reports a message from a redirect account (M6.1): its
// own login, never a service acting for another user, on a listener
// that names it.
func (s *session) redirectInput() bool {
	return s.auth != nil && s.auth.service == "" && s.auth.account != "" && slices.Contains(s.redirectAccounts, s.auth.account)
}

// canonicalSender is the session's canonical form of sender.
func (s *session) canonicalSender(ctx context.Context, sender string) (string, bool) {
	if s.prepared {
		return sender, true
	}

	return s.p.Rules.canonicalSender(ctx, sender)
}

// canonicalRecipient is the session's canonical form of a recipient.
func (s *session) canonicalRecipient(ctx context.Context, addr string) (string, bool) {
	if s.prepared {
		return addr, true
	}

	return s.p.Rules.canonicalRecipient(ctx, addr)
}

// aliasDomains are the served domains whose addresses expand as
// aliases; none on a prepared input.
func (s *session) aliasDomains() map[string]string {
	if s.prepared {
		return nil
	}

	return s.p.Domains
}

// copies are the transaction's automatic blind copies; none on a
// prepared input.
func (s *session) copies(ctx context.Context) ([]cleanupwire.Recipient, bool) {
	if s.prepared {
		return nil, true
	}

	return s.p.Rules.copies(ctx, s.from, s.sender, s.sources)
}

// redirectMarkerName is the marker field recorded with a redirect input's
// message, empty for any other.
func (s *session) redirectMarkerName() string {
	if !s.redirectInput() {
		return ""
	}

	return s.redirectMarker
}

// redirectRouteName is the relay host recorded with a redirect input's
// message, empty for any other.
func (s *session) redirectRouteName() string {
	if !s.redirectInput() {
		return ""
	}

	return s.redirectRoute
}
