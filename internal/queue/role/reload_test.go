//go:build unix

package role

import (
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/config"
)

// TestStartView (M4.5 WP-1, M16.3): the values the queue role builds at start refuse
// a reload by name; the report settings, retry schedule, limits and routes do not.
func TestStartView(t *testing.T) {
	ic := instance(t)
	base := startView(ic, nil, nil)

	for name, tc := range map[string]struct {
		edit func(*config.Instance)
		want string
	}{
		"soft bounce":  {func(c *config.Instance) { c.SoftBounce = true }, ""},
		"dsn max age":  {func(c *config.Instance) { c.Retry.DSNMaxAge = config.Duration(time.Hour) }, ""},
		"attempts":     {func(c *config.Instance) { c.Retry.MaxAttempts = 7 }, ""},
		"limits":       {func(c *config.Instance) { c.Concurrency.MaxActive = 1 }, ""},
		"egress ident": {func(c *config.Instance) { c.EHLOName = "other.test" }, ""},
		"store":        {func(c *config.Instance) { c.Store.MaxMessages = 7 }, "queue.store"},
		"lease":        {func(c *config.Instance) { c.Lease.Duration = config.Duration(time.Hour) }, "queue.lease"},
		"outage":       {func(c *config.Instance) { c.TargetOutage.MaxProbes = 9 }, "smtp.target_outage"},
		"hostname":     {func(c *config.Instance) { c.Hostname = "other.test" }, "core.hostname"},
	} {
		c := ic
		tc.edit(&c)

		var got []string

		for k, v := range startView(c, nil, nil) {
			if !reflect.DeepEqual(v, base[k]) {
				got = append(got, k)
			}
		}

		if strings.Join(got, " ") != tc.want {
			t.Errorf("%s: %v, want %s", name, got, tc.want)
		}
	}
}

// TestLeaseRoutes (M16.3): the shape of leases follows the routes and the egress
// identity of the instance.
func TestLeaseRoutes(t *testing.T) {
	ic := instance(t)
	routes := map[string]config.Route{
		"out": {NextHop: "mx", MaxConcurrency: 3, MaxRecipients: 5}, "hub": {NextHop: "hub.example.test:25", Transport: "lmtp", MinTransactionInterval: config.Duration(time.Second)},
	}

	one := leaseRoutes(routes, ic)
	if !one.OneDomain["out"] || one.OneDomain["hub"] || !one.FinalRoutes["hub"] || one.RecipientCaps["out"] != 5 || one.Bindings["out"] == "" {
		t.Errorf("%+v", one)
	}

	if l := leaseLimits(ic, routes); l.Route["out"] != 3 || l.Interval["hub"] != time.Second || l.MaxActive != int(ic.Concurrency.MaxActive) {
		t.Errorf("%+v", l)
	}

	ic.EHLOName = "other.test"
	if leaseRoutes(routes, ic).Bindings["out"] == one.Bindings["out"] {
		t.Error("the egress identity ignores the EHLO name")
	}
}

// TestQueueLeavesClassified: every value of the queue
// view that is not restart-class is either applied by a reload, refused
// through startView, or unused by the queue role. A new field fails here
// until it is classified, so a reload can never leave it silently stale.
func TestQueueLeavesClassified(t *testing.T) {
	live := []string{
		"logging.level", "routing.defaults/routing.", "dsn.templates/",
		"core.instances/*/core.postmaster", "core.instances/*/core.soft_bounce", "core.instances/*/dsn.",
		"core.instances/*/smtpd.inbound_domains/*/smtpd.domain", "core.instances/*/smtpd.inbound_domains/*/smtpd.route_ref",
		"core.instances/*/routing.defaults/routing.", "core.instances/*/queue.retry/", "core.instances/*/queue.concurrency/",
		// Lease shapes, limits and egress identities (M16.3).
		"routing.routes/*/routing.transport", "routing.routes/*/smtp.next_hop", "routing.routes/*/smtp.final_delivery",
		"routing.routes/*/smtp.delivery_headers/", "routing.routes/*/smtp.ehlo_name", "routing.routes/*/smtp.bind_ipv", "routing.routes/*/forwarding.srsmail/forwarding.instance",
		"routing.routes/*/grpc.endpoint", "routing.routes/*/grpc.destination_instance", "routing.routes/*/smtp.max_recipients", "routing.routes/*/smtp.max_concurrency", "routing.routes/*/smtp.min_transaction_interval",
		"core.instances/*/smtp.ehlo_name", "core.instances/*/smtp.bind_ipv",
		// The config.check and ops.explain runtime starts anew with each
		// activation (M4.5 WP-3).
		"core.instances/*/lua.", "core.instances/*/lookup.maps/",
		// Advice and class bounds follow the active generation (M7.1).
		"core.instances/*/queue.classes/", "core.instances/*/queue.overload/", "core.instances/*/queue.retry_profiles/", "core.instances/*/queue.max_pace_duration",
	}
	refused := []string{"core.instances/*/queue.store/"} // startView
	unused := []string{
		"core.max_generations", "core.reload_timeout", "core.drain_timeout", // read by the reload itself
		"admin.manifest/", // held against a candidate before the role judges it
		// Deliver's and receive's values the queue view carries.
		"routing.routes/*/smtp.tls_", "routing.routes/*/smtp.auth/", "routing.routes/*/forwarding.srsmail/", "routing.routes/*/smtp.temporary_replies", "routing.routes/*/smtp.chunking", "routing.routes/*/smtp.connection_reuse/", "routing.routes/*/smtp.provenance/", "routing.routes/*/routing.allowed_networks", "routing.routes/*/smtp.spki_sha256", "routing.routes/*/smtp.policy_map_ref", "routing.routes/*/smtp.destination_limit_map_ref", "routing.routes/*/smtp.default_destination_limit_ref", "core.instances/*/smtpd.inbound_domains/*/smtpd.recipients_map_ref", "core.instances/*/smtpd.inbound_domains/*/smtpd.domain_map_ref", "core.instances/*/smtpd.inbound_domains/*/smtpd.recipient_service_ref", "core.instances/*/smtpd.inbound_domains/*/smtpd.route_allowlist_ref", "core.instances/*/smtpd.inbound_domains/*/smtpd.recipient_class",
		"core.instances/*/queue.handoff_timeout",
	}

	in := func(set []string, p string) bool {
		for _, q := range set {
			if p == q || (strings.HasSuffix(q, "/") || strings.HasSuffix(q, ".") || strings.HasSuffix(q, "_") || strings.HasSuffix(q, "ipv")) && strings.HasPrefix(p, q) {
				return true
			}
		}

		return false
	}

	for _, l := range config.SchemaLeaves("queue") {
		if l.Reload == "restart" {
			continue
		}

		if in(live, l.Path) {
			continue
		}

		if !in(refused, l.Path) && !in(unused, l.Path) {
			t.Errorf("%s (%s) is not classified for the queue reload", l.Path, l.Reload)
		}
	}
}
