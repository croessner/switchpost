//go:build ignore

// A ShardPost revision without outbound.Relay.AuthzID: -authzid is not
// available, and run.sh does not ask the tests for it.
package main

import "shardpost/internal/outbound"

func setAuthzID(*outbound.Relay) {
	panic("spqual: this ShardPost revision has no jmap.submission.authzid")
}

func delegation(error) string { return "" }
