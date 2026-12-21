package cleanup

import (
	"testing"

	"github.com/croessner/switchpost/internal/ipc/cleanupwire"
	"github.com/croessner/switchpost/internal/ipc/queuewire"
)

// TestVisible: automatic copies neither appear in the Received for
// clause nor suppress it.
func TestVisible(t *testing.T) {
	copyVia := []queuewire.Via{{Origin: queuewire.NoOrigin, Rule: "bcc", RuleID: "r", Hidden: true}}
	rs := []cleanupwire.Recipient{
		{Effective: "a@example.test"},
		{Effective: "audit@company.test", Via: copyVia},
		{Effective: "b@example.test", Via: []queuewire.Via{{Origin: 1, Address: "b@example.test"}}},
	}

	if v := visible(rs); len(v) != 2 || v[0].Effective != "a@example.test" || v[1].Effective != "b@example.test" {
		t.Fatalf("visible: %+v", v)
	}

	if v := visible(rs[:2]); len(v) != 1 {
		t.Fatalf("one visible recipient plus a copy: %+v", v)
	}
}
