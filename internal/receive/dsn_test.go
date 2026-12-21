package receive

import (
	"strings"
	"testing"

	"github.com/croessner/switchpost/internal/queue"
)

// TestReceiveDSNParameters (M3.5 WP-1, RFC 3461 §4): receive offers DSN,
// and RET, ENVID, NOTIFY and ORCPT reach the queue with the job; a bad
// value is refused with 501.
func TestReceiveDSNParameters(t *testing.T) {
	addrs, st := pipelineWith(t, nil, nil)

	c := dial(t, addrs["mx"])
	if got := c.cmd("EHLO client.example.test"); !strings.Contains(got, "DSN") {
		t.Fatalf("DSN not offered: %q", got)
	}

	expect(t, c.cmd("MAIL FROM:<a@example.org> RET=FULL ENVID=a=b"), "501 ")
	expect(t, c.cmd("MAIL FROM:<a@example.org> RET=hdrs ENVID=QQ+2B1"), "250 ")
	expect(t, c.cmd("RCPT TO:<x@example.test> NOTIFY=NEVER,DELAY"), "501 ")
	expect(t, c.cmd("RCPT TO:<x@example.test> NOTIFY=SUCCESS,DELAY ORCPT=rfc822;X@example.test"), "250 ")

	got := sendMessage(t, c, "Subject: t\r\n\r\nbody\r\n")
	expect(t, got, "250 2.0.0")

	j, ok := st.Job(queue.QueueID(strings.TrimPrefix(got, "250 2.0.0 Queued as ")))
	if !ok || j.Env.Ret != "HDRS" || j.Env.EnvID != "QQ+2B1" || len(j.Env.Recipients) != 1 {
		t.Fatalf("envelope: %+v", j.Env)
	}

	if v := j.Env.Recipients[0].Via[0]; v.Notify != "SUCCESS,DELAY" || v.ORCPT != "rfc822;X@example.test" {
		t.Errorf("via: %+v", v)
	}
}
