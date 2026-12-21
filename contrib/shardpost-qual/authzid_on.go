//go:build ignore

// The authorization identity of a ShardPost revision that has
// outbound.Relay.AuthzID (jmap.submission.authzid); run.sh adds this file
// when the export has it, and authzid_off.go otherwise.
package main

import (
	"errors"

	"shardpost/internal/outbound"
)

func setAuthzID(r *outbound.Relay) { r.AuthzID = true }

func delegation(err error) string {
	switch {
	case errors.Is(err, outbound.ErrNoDelegation):
		return "unavailable"
	case errors.Is(err, outbound.ErrDelegationRefused):
		return "refused"
	default:
		return ""
	}
}
