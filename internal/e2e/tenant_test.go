//go:build e2e && unix

package e2e

import (
	"fmt"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// TestTenantIsolation (M4.5d, ARCHITECTURE "Independent instances with
// the same local identifier remain separate"): two tenants run side by
// side with the same instance name, listener, route and domain names and
// the same egress name; with the PostgreSQL store they share one
// database in their own namespaces (the reuse of queue IDs and lease
// tokens there is TestTenantsReuseIDs). Tenant A's relay defers; A holds
// its message, its queue manager is killed and restarted, and the
// released message is delivered once by A's relay. Tenant B delivers its
// own message once meanwhile, and neither management socket sees the
// other's job.
func TestTenantIsolation(t *testing.T) {
	roles := func(cfg, _ string) string {
		return cfg + fmt.Sprintf("admin.roles:\n  ops:\n    admin.permissions: [inspect, queue_mutate]\n    admin.users: [\"%d\"]\n", os.Getuid())
	}

	a := startConfig(t, "2s", roles)
	b := startConfig(t, "2s", roles)

	var refuse atomic.Bool

	refuse.Store(true)

	a.relay.mu.Lock()
	a.relay.rcpt = func(string) string {
		if refuse.Load() {
			return "451 4.7.1 try again later"
		}

		return "250 2.1.5 ok"
	}
	a.relay.mu.Unlock()

	queued := func(e *env, subject string) string {
		t.Helper()

		reply := send(t, e.dial(), "sender@example.test", []string{"ben@example.org"}, "Subject: "+subject+"\r\n\r\nsynthetic body\r\n")
		expect(t, reply, "250 2.0.0 Queued as ")

		return strings.TrimPrefix(reply, "250 2.0.0 Queued as ")
	}

	qa := queued(a, "tenant A")
	qb := queued(b, "tenant B")

	eventually(t, "tenant A deferral", func() bool { return len(a.logLines("queue", "recipient outcome")) == 1 })

	if got := b.relay.wait(t, 1); len(got[0].to) != 1 || !strings.Contains(got[0].data, "tenant B") {
		t.Fatalf("tenant B delivery: %+v", got[0].to)
	}

	// Neither management socket knows the other tenant's job.
	if _, errOut, err := a.admin("inspect", qb); err == nil || !strings.Contains(errOut, "not_found") {
		t.Fatalf("tenant A inspected B's job: %v %s", err, errOut)
	}

	if _, errOut, err := b.admin("inspect", qa); err == nil || !strings.Contains(errOut, "not_found") {
		t.Fatalf("tenant B inspected A's job: %v %s", err, errOut)
	}

	j := a.inspect(qa)
	a.adminOK(`"changed": [`, "hold", qa, "--reason", "tenant rehearsal", "--version", j.Version)

	// A's queue manager dies and restarts; the hold survives it.
	a.kill("queue")
	a.restart("queue")

	held := a.inspect(qa)
	if !held.Held {
		t.Fatalf("tenant A after its restart: %+v", held)
	}

	refuse.Store(false)
	a.adminOK(`"changed": [`, "release", qa, "--reason", "tenant rehearsal", "--version", held.Version)

	if got := a.relay.wait(t, 1); !strings.Contains(got[0].data, "tenant A") {
		t.Fatalf("tenant A delivery: %s", got[0].data)
	}

	// Nothing crossed over and nothing was repeated.
	time.Sleep(3 * time.Second)

	if n, m := a.relay.count(), b.relay.count(); n != 1 || m != 1 {
		t.Fatalf("deliveries: tenant A %d, tenant B %d", n, m)
	}
}
