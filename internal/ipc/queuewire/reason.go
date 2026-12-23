package queuewire

// noAttempt are the deferral reasons of a lease that made no attempt at the peer.
var noAttempt = map[string]bool{
	"hook.skipped": true, "route.selected": true, "limits.recipients": true, "lua.deferred": true, "route.lookup": true,
	"route.binding_changed": true, "connect.bind": true, "connect.family_disabled": true, "budget.wait": true, "budget.unavailable": true,
	"relay.call_limit": true, "relay.busy": true, "route.own_endpoint": true, "route.outside_networks": true,
	"route.tls_policy_lookup": true, "route.tls_policy_unknown": true, "route.tls_policy_missing": true, "mx.paused": true,
	"srsmail.route_changed": true, "srsmail.marker_changed": true, "srsmail.busy": true, "srsmail.skipped": true,
}

// NoAttempt reports such a reason; see queue.NoAttempt.
func NoAttempt(reason string) bool { return noAttempt[reason] }
