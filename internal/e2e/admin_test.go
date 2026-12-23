//go:build e2e

package e2e

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/testpki"
)

// adminJob is the part of the inspect answer the test reads.
type adminJob struct {
	Version string `json:"version"`
	Held    bool   `json:"held"`
	Hold    struct {
		Source string `json:"source"`
		Reason string `json:"reason"`
	} `json:"hold"`
	Recipients []struct {
		State string   `json:"state"`
		Locks []string `json:"locks"`
	} `json:"recipients"`
}

// admin runs "switchpost-queue admin" against the running queue manager.
func (e *env) admin(args ...string) (string, string, error) {
	e.t.Helper()

	var out, errOut bytes.Buffer

	cmd := exec.Command(adminClient(e.t), append([]string{"admin"}, append(args, "--config", e.config, "--instance", "mx1", "--json")...)...)
	cmd.Stdout, cmd.Stderr = &out, &errOut
	err := cmd.Run()

	return out.String(), errOut.String(), err
}

// adminClient is the program the management commands run with: this
// build's, or the one SWITCHPOST_E2E_CLIENT names (contrib/skew-qual).
func adminClient(t *testing.T) string {
	t.Helper()

	if p := os.Getenv("SWITCHPOST_E2E_CLIENT"); p != "" {
		return p
	}

	return filepath.Join(build(t), "switchpost-queue")
}

// adminOK runs an admin command that must succeed and contain want.
func (e *env) adminOK(want string, args ...string) {
	e.t.Helper()

	if out, errOut, err := e.admin(args...); err != nil || !strings.Contains(out, want) {
		e.t.Fatalf("%v: %v %s %s", args, err, out, errOut)
	}
}

func (e *env) inspect(qid string) adminJob {
	e.t.Helper()

	out, errOut, err := e.admin("inspect", qid)
	if err != nil {
		e.t.Fatalf("inspect: %v %s", err, errOut)
	}

	var j adminJob
	if err := json.Unmarshal([]byte(out), &j); err != nil {
		e.t.Fatalf("inspect: %v %s", err, out)
	}

	return j
}

// TestAdminHoldRelease (M4.5 WP-2): an operator with a role inspects a
// deferred job over the management socket, holds it so its retry does not
// start, is refused with a stale version, and releases it, after which it
// is delivered; every mutation is audited by the queue manager.
func TestAdminHoldRelease(t *testing.T) {
	e := startConfig(t, "2s", func(cfg, _ string) string {
		return cfg + fmt.Sprintf("admin.roles:\n  ops:\n    admin.permissions: [inspect, queue_mutate]\n    admin.users: [\"%d\"]\n", os.Getuid())
	})

	var refusals atomic.Int32

	e.relay.mu.Lock()
	e.relay.rcpt = func(string) string {
		if refusals.Add(1) == 1 {
			return "451 4.7.1 try again later"
		}

		return "250 2.1.5 ok"
	}
	e.relay.mu.Unlock()

	reply := send(t, e.dial(), "sender@example.test", []string{"ben@example.org"}, message)
	expect(t, reply, "250 2.0.0 Queued as ")
	qid := strings.TrimPrefix(reply, "250 2.0.0 Queued as ")

	eventually(t, "deferral recorded", func() bool { return len(e.logLines("queue", "recipient outcome")) == 1 })

	e.adminOK(`"queue_mutate"`, "status")
	e.adminOK(`"generation": "1"`, "status")

	// An activated reload moves the generation the status reports.
	e.hup(t, "queue", "reload activated", 1)
	e.adminOK(`"generation": "2"`, "status")

	j := e.inspect(qid)
	if j.Recipients[0].State != "deferred" || j.Held {
		t.Fatalf("before hold: %+v", j)
	}

	adminHistory(t, e, qid)

	e.adminOK(`"changed": [`, "hold", qid, "--reason", "e2e hold", "--version", j.Version)

	held := e.inspect(qid)
	if !held.Held || len(held.Recipients[0].Locks) != 1 || held.Recipients[0].Locks[0] != "operator" {
		t.Fatalf("after hold: %+v", held)
	}

	// The listing finds the held job, and no job with a delivered
	// recipient.
	e.adminOK(qid, "list", "--held", "true")
	e.adminOK(`"jobs": []`, "list", "--state", "delivered")

	// The retry would come after 2s; held, nothing is attempted.
	time.Sleep(5 * time.Second)

	if n := refusals.Load(); n != 1 {
		t.Fatalf("attempts while held: %d", n)
	}

	// The version before the hold is stale now.
	if _, errOut, err := e.admin("release", qid, "--reason", "stale", "--version", j.Version); err == nil || !strings.Contains(errOut, "stale_version") {
		t.Fatalf("stale release: %v %s", err, errOut)
	}

	e.adminOK(`"changed": [`, "release", qid, "--reason", "e2e release", "--version", held.Version)

	got := e.relay.wait(t, 1)
	if len(got[0].to) != 1 || got[0].to[0] != "ben@example.org" {
		t.Fatalf("delivery after release: %+v", got[0].to)
	}

	adminAudited(t, e)
}

// adminHistory checks that the history holds the deferral with its
// attempt's evidence ID (M4.5 WP-2c), and only the fixed reply fields,
// never peer text.
func adminHistory(t *testing.T, e *env, qid string) {
	t.Helper()

	hist, errOut, err := e.admin("history", qid)
	if err != nil || !strings.Contains(hist, `"id": "A`) || !strings.Contains(hist, `"state": "deferred"`) || !strings.Contains(hist, `"code": 451`) || strings.Contains(hist, "try again later") {
		t.Fatalf("history: %v %s %s", err, hist, errOut)
	}
}

// adminAudited checks the three audit lines of TestAdminHoldRelease and
// that a command without a served socket fails.
func adminAudited(t *testing.T, e *env) {
	t.Helper()

	audit := e.logLines("queue", "admin audit")
	if len(audit) != 3 || audit[0]["reason"] != "e2e hold" || audit[1]["outcome"] != "stale_version" || audit[2]["outcome"] != "applied" {
		t.Fatalf("audit: %v", audit)
	}

	if _, _, err := e.admin("status", "--socket", filepath.Join(e.dir, "run", "none.sock")); err == nil {
		t.Fatal("status against a missing socket succeeded")
	}
}

// TestAdminActivate (M4.5 WP-2b): an operator with simulate plans the
// configuration on disk and one with activate activates it over the
// management socket; a change the queue role builds only at start is
// listed in the plan and refused, and the generation stays.
func TestAdminActivate(t *testing.T) {
	e := startConfig(t, "2s", func(cfg, _ string) string {
		return cfg + fmt.Sprintf("admin.roles:\n  ops:\n    admin.permissions: [inspect, simulate, activate]\n    admin.users: [\"%d\"]\n", os.Getuid())
	})

	orig, err := os.ReadFile(e.config)
	if err != nil {
		t.Fatal(err)
	}

	host := `    core.hostname: "mx.example.test"` + "\n"
	soft := strings.Replace(string(orig), host, host+"    core.soft_bounce: true\n", 1)

	e.writeConfig(t, soft)
	e.adminOK(`soft_bounce"`, "config-check")
	e.adminOK(`"generation": "1"`, "status")

	if _, errOut, err := e.admin("activate"); err == nil || !strings.Contains(errOut, "--reason") {
		t.Fatalf("activate without a reason: %v %s", err, errOut)
	}

	// A plan against another generation than the active one is stale.
	if _, errOut, err := e.admin("activate", "--reason", "e2e stale", "--generation", "9"); err == nil || !strings.Contains(errOut, "stale_version") {
		t.Fatalf("stale activation: %v %s", err, errOut)
	}

	e.adminOK(`"activated": true`, "activate", "--reason", "e2e soft bounce", "--generation", "1")
	e.adminOK(`"generation": "2"`, "status")

	// The retry policy is built at start: planned as a restart, refused.
	retry := strings.Replace(soft, "    queue.retry:\n", "    queue.retry:\n      queue.max_attempts: 7\n", 1)
	e.writeConfig(t, retry)
	e.adminOK(`"queue.retry"`, "config-check")

	if _, errOut, err := e.admin("activate", "--reason", "e2e retry", "--generation", "2"); err == nil || !strings.Contains(errOut, "reload_refused") {
		t.Fatalf("activation of a restart change: %v %s", err, errOut)
	}

	e.adminOK(`"generation": "2"`, "status")

	audit := e.logLines("queue", "admin audit")
	if len(audit) != 3 || audit[0]["outcome"] != "stale_version" || audit[1]["outcome"] != "activated" || audit[1]["reason"] != "e2e soft bounce" || audit[2]["outcome"] != "reload_refused" {
		t.Fatalf("audit: %v", audit)
	}
}

// TestAdminRemote (M4.5 WP-2d): with admin.remote, the queue manager also
// serves the API over mutual TLS; the client certificate's name gets its
// role's rights capped by the listener, a certificate no role names gets
// nothing, and the local socket keeps working.
func TestAdminRemote(t *testing.T) {
	ca := testpki.NewCA(t, "admin CA")
	listen := fmt.Sprintf("127.0.0.1:%d", freePort(t))

	e := startConfig(t, "2s", func(cfg, dir string) string {
		leaf := func(name string, l testpki.Leaf) (string, string) {
			d := filepath.Join(dir, name)
			if err := os.Mkdir(d, 0o700); err != nil {
				t.Fatal(err)
			}

			return l.Write(t, d)
		}
		srvChain, srvKey := leaf("admin-server", ca.Server(t, "127.0.0.1"))
		opsChain, opsKey := leaf("ops", ca.Client(t, "ops.example.test"))
		intChain, intKey := leaf("intruder", ca.Client(t, "intruder.example.test"))

		caFile := filepath.Join(dir, "admin-ca.pem")
		if err := os.WriteFile(caFile, ca.PEM, 0o600); err != nil {
			t.Fatal(err)
		}

		return cfg + fmt.Sprintf(`tls.profiles:
  admin-server:
    tls.certificates:
      - tls.chain: "${file:%s}"
        tls.private_key: "${file:%s}"
    tls.client_auth: require_and_verify
    tls.client_ca_file: %q
  ops-client:
    tls.ca_file: %q
    tls.certificates:
      - tls.chain: "${file:%s}"
        tls.private_key: "${file:%s}"
  intruder-client:
    tls.ca_file: %q
    tls.certificates:
      - tls.chain: "${file:%s}"
        tls.private_key: "${file:%s}"
admin.roles:
  local:
    admin.permissions: [inspect]
    admin.users: ["%d"]
  remote-ops:
    admin.permissions: [inspect, queue_mutate, activate]
    admin.principals: ["ops.example.test"]
admin.remote:
  mx1:
    admin.listen: %q
    admin.tls_profile_ref: admin-server
    admin.permissions: [inspect, queue_mutate]
`, srvChain, srvKey, caFile, caFile, opsChain, opsKey, caFile, intChain, intKey, os.Getuid(), listen)
	})

	eventually(t, "remote listener ready", func() bool { return len(e.logLines("queue", "remote management listener ready")) == 1 })

	remote := []string{"--remote", listen, "--tls-profile", "ops-client"}

	// The remote peer is its certificate's name, with inspect and
	// queue_mutate; activate is capped away.
	e.adminOK(`"principal": "ops.example.test"`, append([]string{"status"}, remote...)...)
	e.adminOK(`"queue_mutate"`, append([]string{"status"}, remote...)...)

	if out, _, _ := e.admin(append([]string{"status"}, remote...)...); strings.Contains(out, `"activate"`) || strings.Contains(out, `"uid"`) {
		t.Fatalf("remote status: %s", out)
	}

	e.adminOK(`"jobs": []`, append([]string{"list"}, remote...)...)

	if _, errOut, err := e.admin(append([]string{"activate", "--reason", "r", "--generation", "1"}, remote...)...); err == nil || !strings.Contains(errOut, "forbidden") {
		t.Fatalf("remote activate beyond the cap: %v %s", err, errOut)
	}

	// A certificate of the same CA that no role names.
	if _, errOut, err := e.admin("status", "--remote", listen, "--tls-profile", "intruder-client"); err == nil || !strings.Contains(errOut, "forbidden") {
		t.Fatalf("unnamed certificate: %v %s", err, errOut)
	}

	// The local socket still serves its own role.
	e.adminOK(`"uid": `, "status")

	if refused := e.logLines("queue", "admin request refused"); len(refused) < 2 {
		t.Fatalf("refusals not logged: %v", refused)
	}
	// A change of a TLS profile the listener does not serve leaves the
	// queue's reload free; one of its own profile is refused.
	orig, err := os.ReadFile(e.config)
	if err != nil {
		t.Fatal(err)
	}

	intruder := "  intruder-client:\n"
	e.writeConfig(t, strings.Replace(string(orig), intruder, intruder+"    tls.min_version: \"1.3\"\n", 1))
	e.hup(t, "queue", "reload activated", 1)

	server := "  admin-server:\n"
	e.writeConfig(t, strings.Replace(string(orig), server, server+"    tls.min_version: \"1.3\"\n", 1))
	e.hup(t, "queue", "reload refused, keeping the active generation", 1)
}

// adviceLua reviews a candidate and explains a recorded deferral (M4.5
// WP-3); a change of logging.level makes the review fail.
const adviceLua = `
local p = { config = {}, ops = {} }

function p.config.check(ctx, params)
  for _, path in ipairs(ctx.changed_paths) do
    if path == "logging.level" then error("review failed") end
    if string.sub(path, -17) == "lua.source_sha256" then error("script changed") end
    if string.sub(path, -16) == "core.soft_bounce" and ctx.candidate[path] == "true" then
      return { action = "suggest", reason = "review", finding = "soft_bounce", path = path }
    end
  end
  return { action = "continue", reason = "no_match" }
end

function p.ops.explain(ctx, params)
  for _, e in ipairs(ctx.events) do
    if e.kind == "attempt_deferred" and e.time_utc ~= nil then
      return { action = "suggest", reason = "recorded", explanation = "recorded_deferral", evidence_ids = { e.id } }
    end
  end
  return { action = "continue", reason = "no_match" }
end

return p
`

// TestAdminLua (M4.5 WP-3): the queue manager runs config.check on the
// management API's plan and activation, reporting a verified finding as a
// warning and refusing the candidate when the review fails, and answers
// ops.explain with evidence from the recorded history.
func TestAdminLua(t *testing.T) {
	var root string

	e := startConfig(t, "1m", func(cfg, dir string) string {
		root = filepath.Join(dir, "lua")
		if err := os.Mkdir(root, 0o700); err != nil {
			t.Fatal(err)
		}

		if err := os.WriteFile(filepath.Join(root, "advice.lua"), []byte(adviceLua), 0o600); err != nil {
			t.Fatal(err)
		}

		block := fmt.Sprintf(`    lua.root: %q
    lua.worker:
      lua.processes: 1
    lua.bindings:
      review:
        lua.api_version: 1
        lua.language: lua51
        lua.file: advice.lua
        lua.stage: config.check
        lua.mode: enforce
        lua.on_error: block_activation
        lua.read: [candidate, changed_paths]
        lua.actions: [suggest]
        lua.findings: [soft_bounce]
        lua.reason_keys: [review, no_match]
      explain:
        lua.api_version: 1
        lua.language: lua51
        lua.file: advice.lua
        lua.stage: ops.explain
        lua.mode: enforce
        lua.on_error: unavailable
        lua.read: [events, evidence_ids]
        lua.actions: [suggest]
        lua.explanations: [recorded_deferral]
        lua.reason_keys: [recorded, no_match]
    lua.calls:
      - lua.stage: config.check
        lua.binding_ref: review
      - lua.stage: ops.explain
        lua.binding_ref: explain
    smtpd.limits:`, root)

		cfg = strings.Replace(cfg, "    smtpd.limits:", block, 1)

		return cfg + fmt.Sprintf("admin.roles:\n  ops:\n    admin.permissions: [inspect, simulate, activate]\n    admin.users: [\"%d\"]\n", os.Getuid())
	})

	e.relay.mu.Lock()
	e.relay.rcpt = func(string) string { return "451 4.7.1 try again later" }
	e.relay.mu.Unlock()

	reply := send(t, e.dial(), "sender@example.test", []string{"ben@example.org"}, message)
	expect(t, reply, "250 2.0.0 Queued as ")
	qid := strings.TrimPrefix(reply, "250 2.0.0 Queued as ")

	eventually(t, "deferral recorded", func() bool { return len(e.logLines("queue", "recipient outcome")) >= 1 })

	e.adminOK(`"status": "suggested"`, "explain", qid, "--question", "why is it waiting")
	e.adminOK(`"recorded_deferral"`, "explain", qid)
	e.adminOK(`"inferred": true`, "explain", qid)

	orig, err := os.ReadFile(e.config)
	if err != nil {
		t.Fatal(err)
	}

	host := `    core.hostname: "mx.example.test"` + "\n"
	e.writeConfig(t, strings.Replace(string(orig), host, host+"    core.soft_bounce: true\n", 1))
	e.adminOK(`"finding": "soft_bounce"`, "config-check")
	e.adminOK(`"activated": true`, "activate", "--reason", "e2e lua review", "--generation", "1")

	if f := e.logLines("queue", "configuration finding"); len(f) < 2 {
		t.Fatalf("findings not logged: %v", f)
	}

	// A failed review refuses the candidate and keeps the generation.
	soft, err := os.ReadFile(e.config)
	if err != nil {
		t.Fatal(err)
	}

	e.writeConfig(t, strings.Replace(string(soft), "logging.format: json\n", "logging.format: json\nlogging.level: debug\n", 1))

	if _, errOut, err := e.admin("config-check"); err == nil || !strings.Contains(errOut, "config.check failed") {
		t.Fatalf("failed review accepted: %v %s", err, errOut)
	}

	e.adminOK(`"generation": "2"`, "status")

	// Every other role reviews what it activates on its own SIGHUP, with
	// its active generation's script (M7.1): a finding is a warning, a
	// failed review keeps the generation.
	broken, err := os.ReadFile(e.config)
	if err != nil {
		t.Fatal(err)
	}

	for _, role := range []string{"receive", "cleanup", "deliver"} {
		e.writeConfig(t, string(soft))
		e.hup(t, role, "configuration finding", 1)
		e.hup(t, role, "reload activated", 1)
		e.writeConfig(t, string(broken))
		e.hup(t, role, "reload refused, keeping the active generation", 1)

		if l := e.logLines(role, "reload refused, keeping the active generation")[0]; !strings.Contains(fmt.Sprint(l["error"]), "config.check failed") {
			t.Fatalf("%s: %v", role, l)
		}
	}

	// A changed script under the same binding is visible to the active
	// review, which refuses it here; the candidate's script never reviews
	// itself.
	e.writeConfig(t, string(soft))

	if err := os.WriteFile(filepath.Join(root, "advice.lua"), []byte(adviceLua+"-- changed\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	if _, errOut, err := e.admin("config-check"); err == nil || !strings.Contains(errOut, "config.check failed") {
		t.Fatalf("changed script not reviewed: %v %s", err, errOut)
	}

	if err := os.WriteFile(filepath.Join(root, "advice.lua"), []byte(adviceLua), 0o600); err != nil {
		t.Fatal(err)
	}

	e.adminOK(`"generation": "2"`, "config-check")
}

// TestDiagnosticsAgree (release gate 10): the offline check and the
// running queue manager report the same code at the same path for a broken
// candidate, and the generation stays.
func TestDiagnosticsAgree(t *testing.T) {
	e := startConfig(t, "2s", func(cfg, _ string) string {
		return cfg + fmt.Sprintf("admin.roles:\n  ops:\n    admin.permissions: [inspect, simulate, activate]\n    admin.users: [\"%d\"]\n", os.Getuid())
	})

	orig, err := os.ReadFile(e.config)
	if err != nil {
		t.Fatal(err)
	}

	socket := filepath.Join(e.dir, "run", "admin.sock")

	for name, tc := range map[string]struct{ old, with string }{
		"unknown field":     {"    smtp.max_parallel: 4\n", "    smtp.max_parallel: 4\n    smtp.max_attempt: 4\n"},
		"unknown reference": {"        smtpd.route_ref: mailbox\n", "        smtpd.route_ref: mailbax\n"},
		"invalid value":     {"    smtp.max_parallel: 4\n", "    smtp.max_parallel: -4\n"},
		"not implemented":   {"  mailbox:\n    routing.transport: lmtp\n", "  mailbox:\n    routing.transport: grpc\n"},
	} {
		e.writeConfig(t, mustReplace(string(orig), tc.old, tc.with))

		out, err := exec.Command(filepath.Join(build(t), "switchpost-queue"), "config", "check", "--config", e.config, "--json").Output()

		var report struct {
			Diagnostics []struct {
				Level string   `json:"level"`
				Code  string   `json:"code"`
				Path  []string `json:"path"`
			} `json:"diagnostics"`
		}

		if err == nil || json.Unmarshal(out, &report) != nil || len(report.Diagnostics) == 0 {
			t.Fatalf("%s: offline check: %v %s", name, err, out)
		}

		// The program needs no configuration of its own with --socket, so
		// what it prints is the queue manager's answer.
		_, errOut, err := e.admin("config-check", "--socket", socket)
		if err == nil || !strings.Contains(errOut, "reload_refused: ") {
			t.Fatalf("%s: the queue manager answered %v %s", name, err, errOut)
		}

		_, errOut, _ = strings.Cut(errOut, "reload_refused: ")

		// A broken candidate does not lock the operator out.
		e.adminOK(`"generation": "1"`, "status", "--socket", socket)

		for _, d := range report.Diagnostics {
			at := strings.Join(d.Path, "/")
			if d.Level == "error" && (!strings.Contains(errOut, d.Code) || !strings.Contains(errOut, at)) {
				t.Errorf("%s: offline %s at %s, queue manager: %s", name, d.Code, at, errOut)
			}
		}
	}
}

// TestAdminCopyFailures (M7.1): a refused automatic copy is listed by its
// job and position, without the hidden address, also after the queue's
// restart; the visible recipient is delivered and the sender hears nothing.
func TestAdminCopyFailures(t *testing.T) {
	e := startConfig(t, "1m", func(cfg, _ string) string {
		cfg = mustReplace(cfg, "    smtpd.limits:\n", `    bcc.rules:
      - bcc.id: journal
        bcc.source: always
        bcc.target: "journal@example.org"
        bcc.allowed_domains: ["example.org"]
        bcc.route_ref: relay
    smtpd.limits:
`)

		return cfg + fmt.Sprintf("admin.roles:\n  ops:\n    admin.permissions: [inspect]\n    admin.users: [\"%d\"]\n", os.Getuid())
	})

	e.relay.mu.Lock()
	e.relay.rcpt = func(string) string { return "550 5.7.1 no copies here" }
	e.relay.mu.Unlock()

	e.adminOK(`"failures": []`, "copy-failures")

	reply := send(t, e.dial(), "sender@example.test", []string{"user@example.test"}, message)
	expect(t, reply, "250 2.0.0 Queued as ")
	qid := strings.TrimPrefix(reply, "250 2.0.0 Queued as ")

	eventually(t, "the failure escalated", func() bool { return len(e.logLines("queue", "automatic copy failed")) == 1 })

	for range 2 {
		out, errOut, err := e.admin("copy-failures", "--limit", "10")
		if err != nil || !strings.Contains(out, fmt.Sprintf("%q: %q", "queue_id", qid)) || !strings.Contains(out, `"code": 550`) {
			t.Fatalf("listing: %v %s %s", err, out, errOut)
		}

		if strings.Contains(out, "journal@") {
			t.Fatalf("the hidden address is listed: %s", out)
		}

		if _, err := e.stop("queue"); err != nil {
			t.Fatal(err)
		}

		e.restart("queue")
		e.waitSocket("admin.sock")
	}

	e.adminOK(`"failures": []`, "copy-failures", "--pending")
}

// TestQueueAdministration (M16.2): against running roles an operator finds stuck
// mail by its destination, sends one message another way, retries another at once
// and cancels the rest in bulk, once with the report the sender is owed; without
// the right, and with an outdated preview, nothing changes.
func TestQueueAdministration(t *testing.T) {
	e := startConfig(t, "1h", func(cfg, _ string) string {
		return cfg + fmt.Sprintf("admin.roles:\n  ops:\n    admin.permissions: [inspect, queue_mutate, queue_cancel]\n    admin.users: [\"%d\"]\n", os.Getuid())
	})

	var later atomic.Bool

	later.Store(true)

	e.relay.mu.Lock()
	e.relay.rcpt = func(string) string {
		if later.Load() {
			return "451 4.7.1 try again later"
		}

		return "250 2.1.5 ok"
	}
	e.relay.mu.Unlock()

	ids := e.stuck(t, 5)

	e.adminOK(ids[0], "list", "--domain", "relay.example.test", "--state", "deferred", "--newer-than", "1h")

	// One goes to the mailbox route instead, one is retried on its own.
	e.adminOK(`"changed": [`, "retry", ids[0], "--route", "mailbox", "--reason", "the partner is down", "--version", e.inspect(ids[0]).Version)

	if got := e.lmtp.wait(t, 1); got[0].to[0] != "far0@relay.example.test" {
		t.Errorf("moved to %v", got[0].to)
	}

	later.Store(false)
	e.adminOK(`"changed": [`, "retry", ids[1], "--reason", "try now", "--version", e.inspect(ids[1]).Version)
	e.relay.wait(t, 1)

	// The rest is cancelled in bulk, by what the preview showed.
	filter := []string{"bulk", "cancel", "--on-route", "relay", "--state", "deferred", "--report", "--reason", "given up"}

	first := e.bulk(filter...)
	if first.Jobs != 3 || first.Recipients != 3 || first.Applied {
		t.Fatalf("preview: %+v", first)
	}

	e.adminOK(`"changed": [`, "cancel", ids[2], "--no-report", "--reason", "quietly", "--version", e.inspect(ids[2]).Version)

	if out, _, err := e.admin(append(filter, "--confirm", first.Token)...); err == nil {
		t.Errorf("an outdated preview was carried out: %s", out)
	}

	second := e.bulk(filter...)
	if done := e.bulk(append(filter, "--confirm", second.Token)...); second.Jobs != 2 || !done.Applied || done.Changed != 2 {
		t.Fatalf("second preview %+v, done %+v", second, done)
	}

	// Two reports reach the sender's mailbox, none for the quiet one.
	got := e.lmtp.wait(t, 3)
	for _, d := range got[1:] {
		if d.from != "" || !strings.Contains(d.data, "Action: failed") {
			t.Errorf("no failure report: %+v", d)
		}
	}
}

type bulkAnswer struct {
	Jobs, Recipients, Changed int
	Token                     string
	Applied                   bool
}

func (e *env) bulk(args ...string) bulkAnswer {
	e.t.Helper()

	out, errOut, err := e.admin(args...)

	var a bulkAnswer
	if jerr := json.Unmarshal([]byte(out), &a); err != nil || jerr != nil {
		e.t.Fatalf("%v: %v %v\n%s%s", args, err, jerr, out, errOut)
	}

	return a
}

// stuck queues n messages to the relay and waits until each was tried once.
func (e *env) stuck(t *testing.T, n int) []string {
	t.Helper()

	var ids []string
	for i := range n {
		ids = append(ids, queuedID(t, send(t, e.dialWhenReady(), "sender@example.test", []string{fmt.Sprintf("far%d@relay.example.test", i)}, message)))
	}

	for _, id := range ids {
		eventually(t, "the first attempt of "+id, func() bool { return e.inspect(id).Recipients[0].State == "deferred" })
	}

	return ids
}
