//go:build unix

package receive

import (
	"log/slog"
	"regexp"
	"slices"
	"strconv"
	"testing"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/ipc/cleanupwire"
)

// luaFieldsPolicy refuses unless every field arrives as documented; the
// message with the subject "refuse" is refused by cleanup.
const luaFieldsPolicy = `
local p = { inbound = {}, cleanup = {} }

local function found(list, source, check, result)
  for _, f in ipairs(list) do
    if f.source == source and f.check == check and f.result == result then return true end
  end
  return false
end

function p.inbound.rcpt(ctx, params)
  local want, got = ctx.recipient == "dsn@example.test" and "NOTIFY ORCPT " or "", ""
  for _, o in ipairs(ctx.rcpt_options) do got = got .. o .. " " end
  if got ~= want then
    return { action = "reject", reply_key = "rcpt.denied", reason = "ok" }
  end
  return { action = "continue", reason = "ok" }
end

function p.inbound.before_data(ctx, params)
  if ctx.limits.max_message_bytes ~= 1048576 or ctx.limits.max_accepted_recipients ~= 100 or ctx.limits.max_recipients_per_domain ~= 7 then
    return { action = "reject", reply_key = "data.denied", reason = "ok" }
  end
  return { action = "continue", reason = "ok" }
end

local function findings(ctx)
  return #ctx.findings == 3 and found(ctx.findings, "tls", "client_certificate", "verified") and
    found(ctx.findings, "identity", "partner", "north") and found(ctx.findings, "dnsbl", "bl.test", "not_listed")
end

function p.inbound.end_of_message(ctx, params)
  if not findings(ctx) then
    return { action = "defer", reply_key = "message.deferred", reason = "ok" }
  end
  return { action = "continue", reason = "ok" }
end

function p.cleanup.before_queue(ctx, params)
  if not findings(ctx) or ctx.limits.max_mime_depth ~= 9 or ctx.limits.max_received_headers ~= 100 then
    return { action = "defer", reply_key = "message.deferred", reason = "ok" }
  end
  for _, h in ipairs(ctx.headers) do
    if h.name == "Subject" and h.value == "refuse" then
      return { action = "reject", reply_key = "message.denied", reason = "ok" }
    end
  end
  return { action = "continue", reason = "ok" }
end

return p
`

// TestLuaFields (M10.6): the RCPT parameter names, the limits and the
// findings of SwitchPost's own checks reach the scripts of receive and
// cleanup, and the footer of a message cleanup refuses names its queue ID.
func TestLuaFields(t *testing.T) {
	ca, profiles := tlsProfiles(t, "verify_if_given")
	client := ca.Client(t, "client.example.test")
	mutate := luaInstance(t, luaFieldsPolicy)

	addrs, st := pipelineOpts(t, func(ic *config.Instance) {
		mutate(ic)
		tlsListeners(ic)

		mx := ic.Listeners["mx"]
		mx.IdentityMap = "partners"
		ic.Listeners["mx"] = mx
		ic.Maps["partners"] = config.LookupMap{Type: "static", Entries: map[string][]string{certFingerprint(client.Cert.Leaf.RawSubjectPublicKeyInfo): {"north"}}}

		binding := func(stage string, read, keys []string) config.LuaBinding {
			return config.LuaBinding{
				APIVersion: 1, Language: "lua51", File: "policy.lua", Stage: stage, Mode: "enforce", OnError: "defer",
				Read: read, Required: read, Actions: []string{"reject", "defer"}, ReplyKeys: keys, ReasonKeys: []string{"ok"}, Budget: config.LuaBindingBudget{MaxLookups: -1},
			}
		}
		ic.LuaBindings = map[string]config.LuaBinding{
			"rcpt":   binding("inbound.rcpt", []string{"recipient", "rcpt_options"}, []string{"rcpt.denied"}),
			"data":   binding("inbound.before_data", []string{"limits"}, []string{"data.denied"}),
			"eom":    binding("inbound.end_of_message", []string{"findings"}, []string{"message.deferred"}),
			"before": binding("cleanup.before_queue", []string{"findings", "limits", "headers"}, []string{"message.denied", "message.deferred"}),
		}
		always := config.StageCondition{AcceptedRcptGT: -1}
		ic.DNSCheckProfile = "local"
		ic.RcptRules = []config.RcptRule{{ID: "bl", Mode: "enforce", Use: "dnsbl", Zones: []string{"bl.test"}}, {ID: "lua", Mode: "enforce", LuaRef: "rcpt"}}
		ic.BeforeDataRules = []config.StageRule{{ID: "lua", Mode: "enforce", When: always, LuaRef: "data"}}
		ic.EndOfMessageRules = []config.StageRule{{ID: "lua", Mode: "enforce", When: always, LuaRef: "eom"}}
		ic.BeforeQueueRules = []config.CleanupRule{{ID: "lua", LuaRef: "before"}}
		ic.Staging.MaxBytes = 1 << 20

		l := &ic.Limits
		l.MaxPerDomain, l.MaxReceivedHeaders = 7, 100
		l.MaxHeaderBytes, l.MaxHeaderFields, l.MaxMIMEDepth, l.MaxMIMEParts, l.MaxMIMEBoundary = 1<<20, 5000, 9, 100, 70
		ic.RejectFooters = []config.RejectFooter{{ReplyKey: "message.denied", Text: "Refused as {queue_id}"}}
	}, func(o *RoleOptions) {
		o.TLS = profiles
		o.dns = &fakeDNS{}
		o.Log = slog.New(slog.NewTextHandler(t.Output(), nil))
	})

	c := dial(t, addrs["mx"])
	c.ehlo()
	c.startTLS(ca, &client.Cert)
	c.ehlo()

	transaction := func(msg string) string {
		t.Helper()
		expect(t, c.cmd("MAIL FROM:<a@example.org>"), "250 ")
		expect(t, c.cmd("RCPT TO:<dsn@example.test> NOTIFY=NEVER ORCPT=rfc822;x@y.test"), "250 ")
		expect(t, c.cmd("RCPT TO:<plain@example.test>"), "250 ")

		return sendMessage(t, c, msg)
	}

	expect(t, transaction("Subject: hi\r\n\r\nbody\r\n"), "250 2.0.0")

	got := transaction("Subject: refuse\r\n\r\nbody\r\n")
	if !regexp.MustCompile(`^550 5\.7\.1 Message refused - Refused as [0-9A-Za-z]{6,}$`).MatchString(got) {
		t.Errorf("refusal: %q", got)
	}

	if n := len(st.Candidates(100)); n != 1 {
		t.Errorf("%d jobs", n)
	}
}

// TestFindings: what the session did not check gives no finding, an
// unverified certificate says so, and a client XCLIENT names starts anew.
func TestFindings(t *testing.T) {
	r, _ := testRules(t, nil)
	s := newSession(&Policy{Rules: r}, "192.0.2.7", false)

	if got := s.facts().findings(); len(got) != 0 {
		t.Errorf("without checks: %v", got)
	}

	s.certPresented = true
	s.helo = "old.example.test"
	s.dnsMemo.use("local")

	for _, n := range []struct{ source, check, helo, result string }{
		{"dnsbl", "bl.test", "", "listed"}, {"dnsbl", "bl.test", "", "not_listed"}, // another rule reads it differently
		{"dns", "reverse_client_hostname", "", "unknown"}, {"dns", "helo_hostname", "old.example.test", "known"}, {"dns", "helo_hostname", "other.test", "known"},
	} {
		s.dnsMemo.note("local", foundKey{source: n.source, check: n.check, client: "192.0.2.7", helo: n.helo}, n.result)
	}

	if n := len(s.facts().findings()); n != 4 {
		t.Errorf("%d findings with the hello name", n)
	}

	s.helo = "[192.0.2.7]" // a new hello leaves the old name's finding behind

	var got []string
	for _, f := range s.facts().findings() {
		got = append(got, f.Source+" "+f.Check+" "+f.Result)
	}

	if want := []string{"tls client_certificate unverified", "dns reverse_client_hostname unknown", "dnsbl bl.test listed"}; !slices.Equal(got, want) {
		t.Errorf("findings %v", got)
	}

	s.delegated, s.clientAddr = true, s.clientAddr.Next()

	if got := s.facts().findings(); len(got) != 0 {
		t.Errorf("another client's findings: %v", got)
	}

	// Another resolver profile knows nothing yet, and a long list says that
	// it is not whole.
	s.delegated, s.certPresented, s.clientAddr = false, false, s.clientAddr.Prev()
	s.dnsMemo.use("other")

	if got := s.facts().findings(); len(got) != 0 {
		t.Errorf("findings of another profile: %v", got)
	}

	for i := range 100 {
		s.dnsMemo.note("other", foundKey{source: "dnsbl", check: strconv.Itoa(i) + ".test", client: "192.0.2.7"}, "not_listed")
	}

	if got := s.facts().findings(); len(got) != cleanupwire.MaxFindings || got[len(got)-1].Result != "truncated" {
		t.Errorf("%d findings, last %v", len(got), got[len(got)-1])
	}
}
