//go:build unix

package role

import (
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/config"
)

// TestStartView (M4.5 WP-1): the values the queue role builds at start
// refuse a reload by name; soft bounce, report settings, the report
// lifetime and the inbound domains that route reports do not.
func TestStartView(t *testing.T) {
	ic := instance(t)
	routes := map[string]config.Route{"out": {NextHop: "mx"}, "hub": {NextHop: "hub.example.test:25"}}
	base := startView(ic, routes, nil, nil)

	diff := func(next map[string]any) []string {
		var out []string

		for k, v := range next {
			if !reflect.DeepEqual(v, base[k]) {
				out = append(out, k)
			}
		}

		return out
	}

	for name, tc := range map[string]struct {
		edit func(*config.Instance, map[string]config.Route)
		want []string
	}{
		"soft bounce": {func(c *config.Instance, _ map[string]config.Route) { c.SoftBounce = true }, nil},
		"dsn max age": {func(c *config.Instance, _ map[string]config.Route) { c.Retry.DSNMaxAge = config.Duration(time.Hour) }, nil},
		"template":    {func(c *config.Instance, _ map[string]config.Route) { c.TemplateRef = "kunde" }, nil},
		"domains": {func(c *config.Instance, _ map[string]config.Route) {
			c.InboundDomains = []config.InboundDomain{{Domain: "a.test"}}
		}, nil},
		"next hop": {func(_ *config.Instance, r map[string]config.Route) {
			r["hub"] = config.Route{NextHop: "other.example.test:25"}
		}, nil},
		"attempts":    {func(c *config.Instance, _ map[string]config.Route) { c.Retry.MaxAttempts = 7 }, []string{"queue.retry"}},
		"limits":      {func(c *config.Instance, _ map[string]config.Route) { c.Concurrency.MaxActive = 1 }, []string{"queue.concurrency"}},
		"mx to fixed": {func(_ *config.Instance, r map[string]config.Route) { r["out"] = config.Route{NextHop: "x.test:25"} }, []string{"routing.routes (mx leases)"}},
		"final": {func(_ *config.Instance, r map[string]config.Route) {
			r["hub"] = config.Route{NextHop: "hub.example.test:25", Transport: "lmtp"}
		}, []string{"routing.routes (final delivery)"}},
		"egress ident": {func(c *config.Instance, _ map[string]config.Route) { c.EHLOName = "other.test" }, []string{"routing.routes (egress identities)"}},
	} {
		c := ic
		r := map[string]config.Route{}

		for k, v := range routes {
			r[k] = v
		}

		tc.edit(&c, r)

		if got := diff(startView(c, r, nil, nil)); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: %v, want %v", name, got, tc.want)
		}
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
		"core.instances/*/routing.defaults/routing.", "core.instances/*/queue.retry/queue.dsn_max_age",
		// The config.check and ops.explain runtime starts anew with each
		// activation (M4.5 WP-3).
		"core.instances/*/lua.", "core.instances/*/lookup.maps/",
		// Advice and class bounds follow the active generation (M7.1).
		"core.instances/*/queue.classes/", "core.instances/*/queue.overload/", "core.instances/*/queue.retry_profiles/", "core.instances/*/queue.max_pace_duration",
	}
	refused := []string{
		// Lease shapes and egress identities (startView).
		"routing.routes/*/routing.transport", "routing.routes/*/smtp.next_hop", "routing.routes/*/smtp.final_delivery",
		"routing.routes/*/smtp.delivery_headers/", "routing.routes/*/smtp.ehlo_name", "routing.routes/*/smtp.bind_ipv", "routing.routes/*/forwarding.srsmail/forwarding.instance",
		"routing.routes/*/grpc.endpoint", "routing.routes/*/grpc.destination_instance",
		"core.instances/*/smtp.ehlo_name", "core.instances/*/smtp.bind_ipv",
		"core.instances/*/queue.store/", "core.instances/*/queue.retry/", "core.instances/*/queue.concurrency/",
	}
	unused := []string{
		// Deliver's and receive's values the queue view carries.
		"routing.routes/*/smtp.tls_", "routing.routes/*/smtp.auth/", "routing.routes/*/forwarding.srsmail/", "routing.routes/*/smtp.temporary_replies", "routing.routes/*/smtp.chunking", "routing.routes/*/smtp.connection_reuse/", "routing.routes/*/smtp.provenance/", "routing.routes/*/routing.allowed_networks", "routing.routes/*/smtp.spki_sha256", "routing.routes/*/smtp.policy_map_ref", "core.instances/*/smtpd.inbound_domains/*/smtpd.recipients_map_ref", "core.instances/*/smtpd.inbound_domains/*/smtpd.domain_map_ref", "core.instances/*/smtpd.inbound_domains/*/smtpd.recipient_class",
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

		// The report lifetime is live although queue.retry is refused.
		if in(live, l.Path) {
			continue
		}

		if !in(refused, l.Path) && !in(unused, l.Path) {
			t.Errorf("%s (%s) is not classified for the queue reload", l.Path, l.Reload)
		}
	}
}
