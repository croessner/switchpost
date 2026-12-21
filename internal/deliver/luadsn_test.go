//go:build unix

package deliver

import (
	"log/slog"
	"strings"
	"testing"

	"github.com/croessner/switchpost/internal/queue"
	"github.com/croessner/switchpost/internal/queue/filestore"
)

// dsnPolicy defers a report returning the full original and passes the
// others; it checks the
// facts it sees (M4.4 WP-3c).
const dsnPolicy = `
local p = { dsn = {} }
function p.dsn.transmit(ctx, params)
  if ctx.original_queue_id == nil or ctx.route.name ~= "relay" or ctx.recipient ~= "a@example.test" or type(ctx.tls.requirements) ~= "table" then
    error("dsn facts")
  end
  if ctx.report_kind ~= "final" or ctx.return_mode == "" then error("kind") end
  if ctx.return_mode == "full" then return { action = "defer", reason = "ok" } end
  return { action = "continue", reason = "ok" }
end
return p
`

// TestDSNTransmit (M4.4 WP-3c): dsn.transmit runs before a generated
// report is handed off with the report's kind and return mode; a defer
// holds the report without an attempt, the other goes. An ordinary message never reaches the
// stage (the script would fail on its facts and on_error defer holds).
func TestDSNTransmit(t *testing.T) {
	f := newFixture(t)
	p := &peer{rcpt: func(to string) string {
		if strings.Contains(to, "remote.test") {
			return "550 5.1.1 unknown"
		}

		return "250 2.1.5 ok"
	}, final: all("250 2.0.0 queued")}
	addr := p.listen(t, "tcp", "127.0.0.1:0")
	f.luaDeliverer(map[string]Route{"relay": {NextHop: addr}}, luaInstance(t, "dsn.lua", dsnPolicy, false, "dsn.transmit"), slog.New(slog.DiscardHandler))

	orig := f.publish("x@example.test", message, "relay", "y@remote.test")
	if j := f.waitFinal(orig, allFinal); j.Rcpts[0].State != queue.StateFailed {
		t.Fatalf("ordinary message: %+v", j.Rcpts[0])
	}

	orig2 := f.publish("x@example.test", "Subject: second\r\n\r\nbody\r\n", "relay", "z@remote.test")
	f.waitFinal(orig2, allFinal)

	final := f.publishEnv(queue.Envelope{Report: &queue.ReportOf{QueueID: orig, Recipients: []int{0}, Return: "headers"}}, message, "relay", "a@example.test")
	full := f.publishEnv(queue.Envelope{Report: &queue.ReportOf{QueueID: orig2, Recipients: []int{0}, Return: "full"}}, "Subject: delay\r\n\r\nbody\r\n", "relay", "a@example.test")

	if j := f.waitFinal(final, allFinal); j.Rcpts[0].State != queue.StateRelayed {
		t.Fatalf("final report: %+v", j.Rcpts[0])
	}

	// A report an older queue generated has no return mode: the field is
	// absent, never empty.
	orig3 := f.publish("x@example.test", "Subject: third\r\n\r\nbody\r\n", "relay", "w@remote.test")
	f.waitFinal(orig3, allFinal)

	legacy := f.publishEnv(queue.Envelope{Report: &queue.ReportOf{QueueID: orig3, Recipients: []int{0}}}, "Subject: legacy\r\n\r\nbody\r\n", "relay", "a@example.test")
	if j := f.waitFinal(legacy, allFinal); j.Rcpts[0].State != queue.StateRelayed {
		t.Fatalf("legacy report: %+v", j.Rcpts[0])
	}

	if j := f.waitFinal(full, func(j filestore.Job) bool { return j.Rcpts[0].State == queue.StateDeferred }); j.Rcpts[0].Reason != reasonLuaDeferred || j.Rcpts[0].Attempts != 0 {
		t.Fatalf("full report: %+v", j.Rcpts[0])
	}
}
