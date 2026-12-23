//go:build unix

package deliver

import (
	"errors"
	"log/slog"
	"strconv"
	"strings"
	"testing"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/luaapi"
	"github.com/croessner/switchpost/internal/luahost"
	"github.com/croessner/switchpost/internal/queue"
	"github.com/croessner/switchpost/internal/queue/filestore"
	"github.com/croessner/switchpost/internal/queue/service"
)

// transmitPolicy edits the copy by its Subject: "edit" adds X-Policy,
// replaces Subject and removes X-Trace; "signed" replaces the Subject a
// DKIM signature names; "hold" defers. It checks the facts it sees.
const transmitPolicy = `
local p = { outbound = {} }
function p.outbound.transmit(ctx, params)
  if ctx.protocol ~= "smtp" or ctx.route.name ~= "relay" or ctx.sender ~= "a@example.test" or #ctx.recipients ~= 1 or ctx.message_bytes <= 0 then
    error("transmit facts")
  end
  local subject, trace
  for _, h in ipairs(ctx.headers) do
    if h.name == "Subject" then subject = h end
    if h.name == "X-Trace" then trace = h end
  end
  if subject.value == "hold" then return { action = "defer", reason = "ok" } end
  local changes = {
    { op = "add_header", name = "X-Policy", value = "checked" },
    { op = "replace_header", id = subject.id, value = "edited" },
  }
  if trace then changes[#changes + 1] = { op = "remove_header", id = trace.id } end
  return { action = "edit", changes = changes, reason = "ok" }
end
return p
`

// TestOutboundLuaTransmit (M4.4 WP-3b): an edit changes the copy that
// leaves (added fields at the end of the section, as at cleanup), with SIZE following it, and the delivery header fields go
// above the edited section; a change to a field a DKIM signature names
// and a defer hold the recipient without an attempt.
func TestOutboundLuaTransmit(t *testing.T) {
	for name, tc := range map[string]struct {
		msg, want string
		headers   config.DeliveryHeaders
		state     queue.State
	}{
		"edit":                  {"X-Trace: t1\r\nSubject: s\r\n\r\nbody\r\n", "Subject: edited\r\nX-Policy: checked\r\n\r\nbody\r\n", config.DeliveryHeaders{}, queue.StateRelayed},
		"with delivery headers": {"Subject: s\r\n\r\nbody\r\n", "Delivered-To: x@remote.test\r\nSubject: edited\r\nX-Policy: checked\r\n\r\nbody\r\n", config.DeliveryHeaders{DeliveredTo: true}, queue.StateRelayed},
		"signed":                {"DKIM-Signature: v=1; d=example.test; h=from:subject; b=x\r\nSubject: s\r\n\r\nbody\r\n", "", config.DeliveryHeaders{}, queue.StateDeferred},
		"hold":                  {"Subject: hold\r\n\r\nbody\r\n", "", config.DeliveryHeaders{}, queue.StateDeferred},
	} {
		f := newFixture(t)
		p := &peer{size: true, rcpt: func(string) string { return "250 2.1.5 ok" }, final: all("250 2.0.0 queued")}
		addr := p.listen(t, "tcp", "127.0.0.1:0")

		f.luaDeliverer(map[string]Route{"relay": {NextHop: addr, Headers: tc.headers}}, luaInstance(t, "transmit.lua", transmitPolicy, false, "outbound.transmit"), slog.New(slog.DiscardHandler))

		qid := f.publish("a@example.test", tc.msg, "relay", "x@remote.test")
		r := f.waitFinal(qid, func(j filestore.Job) bool { return j.Rcpts[0].State != queue.StateReady }).Rcpts[0]

		p.mu.Lock()
		got, mails := p.messages, p.mails
		p.mu.Unlock()

		if r.State != tc.state {
			t.Errorf("%s: %+v", name, r)

			continue
		}

		if tc.state == queue.StateDeferred {
			if r.Reason != reasonLuaDeferred || r.Attempts != 0 || len(got) != 0 {
				t.Errorf("%s: %+v sent %q", name, r, got)
			}

			continue
		}

		if len(got) != 1 || got[0] != tc.want || !strings.HasSuffix(mails[0], " SIZE="+strconv.Itoa(len(tc.want))) {
			t.Errorf("%s: sent %q, MAIL %q", name, got, mails)
		}
	}
}

// TestOutboundLuaTransmitObserved: an observed edit changes nothing. A
// copy no edit changed leaves as stored, also an unterminated header
// section, which the client refuses to send anyway
// (client.local), so only reading covers that case.
func TestOutboundLuaTransmitObserved(t *testing.T) {
	f := newFixture(t)
	p := &peer{rcpt: func(string) string { return "250 2.1.5 ok" }, final: all("250 2.0.0 queued")}
	addr := p.listen(t, "tcp", "127.0.0.1:0")
	f.luaDeliverer(map[string]Route{"relay": {NextHop: addr}}, luaInstance(t, "transmit.lua", transmitPolicy, true, "outbound.transmit"), slog.New(slog.DiscardHandler))

	qid := f.publish("a@example.test", message, "relay", "x@remote.test")
	f.waitFinal(qid, allFinal)

	p.mu.Lock()
	defer p.mu.Unlock()

	if len(p.messages) != 1 || p.messages[0] != message {
		t.Fatalf("sent %q", p.messages)
	}
}

// TestOutboundLuaTransmitSigned: the signer signs the edited copy, so
// the signature covers the change (before final signing).
func TestOutboundLuaTransmitSigned(t *testing.T) {
	s := &fakeSigner{res: signedPlan}
	f := newQueueFixture(t, func(s queue.Store) queue.Store { return s }, func(c *service.Config) { c.SignSubmitted = true })
	p := &peer{size: true, rcpt: func(string) string { return "250 2.1.5 ok" }, final: all("250 2.0.0 queued")}
	addr := p.listen(t, "tcp", "127.0.0.1:0")

	lua, err := openLua(nil, "mx1", luaInstance(t, "transmit.lua", transmitPolicy, false, "outbound.transmit"), slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}

	f.delivererCfg(map[string]Route{"relay": {NextHop: addr}}, func(c *Config) {
		c.Lua, c.DKIM2 = lua, &DKIM2{Signer: s, Submitted: true, Tenant: "main"}
	})

	edited := "Subject: edited\r\nX-Policy: checked\r\n\r\nbody\r\n"
	qid := f.publishEnv(queue.Envelope{From: "a@example.test", Account: "acct-1"}, "Subject: s\r\n\r\nbody\r\n", "relay", "x@remote.test")

	if j := f.waitFinal(qid, allFinal); j.Rcpts[0].State != queue.StateRelayed {
		t.Fatalf("%+v", j.Rcpts[0])
	}

	if calls := s.seen(); len(calls) != 1 || calls[0].msg != edited {
		t.Fatalf("signed %+v", calls)
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	if len(p.messages) != 1 || p.messages[0] != signedFields+edited {
		t.Fatalf("sent %q", p.messages)
	}
}

// TestApplyTransmit: signature fields and the names their h= tags list,
// folded or spaced, are off limits; a DKIM2 chain refuses every edit.
func TestApplyTransmit(t *testing.T) {
	bd := luaapi.Binding{HeaderNames: []string{"X-Policy", "Subject", "To", "TLS-Required", "Message-Instance"}}
	head := splitFields([]byte("ARC-Message-Signature: i=1; h=\r\n\tSubject : To; b=x\r\nSubject: s\r\nTo: t\r\nX-Policy: old\r\n"))

	if len(head) != 4 || head[0].Name != "ARC-Message-Signature" || !strings.Contains(string(head[0].Raw), "\tSubject") {
		t.Fatalf("split %+v", head)
	}

	signed := signedNames(head)
	for name, c := range map[string]luaapi.Change{
		"replace signed":   {Op: "replace_header", ID: "h2", Value: "x"},
		"remove signed":    {Op: "remove_header", ID: "h3"},
		"add signed name":  {Op: "add_header", Name: "subject", Value: "x"},
		"add signature":    {Op: "add_header", Name: "DKIM2-Signature", Value: "x"},
		"add TLS-Required": {Op: "add_header", Name: "TLS-Required", Value: "No"},
		"add instance":     {Op: "add_header", Name: "Message-Instance", Value: "v=1; i=1"},
	} {
		if _, err := applyTransmit(bd, head, []luaapi.Change{c}, signed); !errors.Is(err, errSignedField) {
			t.Errorf("%s: %v", name, err)
		}
	}

	for _, name := range []string{"Bcc", "Resent-Bcc"} {
		if _, err := applyTransmit(luaapi.Binding{HeaderNames: []string{name}}, head, []luaapi.Change{{Op: "add_header", Name: name, Value: "x@y.test"}}, signed); !errors.Is(err, errBlindField) {
			t.Errorf("add %s: %v", name, err)
		}
	}

	if out, err := applyTransmit(bd, head, []luaapi.Change{{Op: "replace_header", ID: "h4", Value: "new"}}, signed); err != nil || string(out[3].Raw) != "X-Policy: new\r\n" {
		t.Fatalf("unsigned field: %v %+v", err, out)
	}

	chain := splitFields([]byte("DKIM2-Signature: i=1; b=x\r\nX-Policy: old\r\n"))
	if _, err := applyTransmit(bd, chain, []luaapi.Change{{Op: "replace_header", ID: "h2", Value: "new"}}, signedNames(chain)); !errors.Is(err, errSignedField) {
		t.Fatalf("DKIM2 chain: %v", err)
	}
}

// TestOutboundLuaTransmitHidden: a lease of automatic
// copies never reaches the stage; the archive keeps the unedited copy.
func TestOutboundLuaTransmitHidden(t *testing.T) {
	f := newFixture(t)
	p := &peer{rcpt: func(string) string { return "250 2.1.5 ok" }, final: all("250 2.0.0 queued")}
	addr := p.listen(t, "tcp", "127.0.0.1:0")
	f.luaDeliverer(map[string]Route{"relay": {NextHop: addr}}, luaInstance(t, "transmit.lua", transmitPolicy, false, "outbound.transmit"), slog.New(slog.DiscardHandler))

	qid := f.publishHidden("a@example.test", "Subject: hold\r\n\r\nbody\r\n", "relay", "arch@remote.test")
	if j := f.waitFinal(qid, allFinal); j.Rcpts[0].State != queue.StateRelayed {
		t.Fatalf("%+v", j.Rcpts[0])
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	if len(p.messages) != 1 || p.messages[0] != "Subject: hold\r\n\r\nbody\r\n" {
		t.Fatalf("sent %q", p.messages)
	}
}

// TestOutboundLuaTransmitPrepared (M6.1): outbound.transmit never runs
// on a copy srsmail prepared, so a script can neither edit nor hold it.
func TestOutboundLuaTransmitPrepared(t *testing.T) {
	f := newFixture(t)
	p := &peer{rcpt: func(string) string { return "250 2.1.5 ok" }, final: all("250 2.0.0 queued")}
	addr := p.listen(t, "tcp", "127.0.0.1:0")
	f.luaDeliverer(map[string]Route{"relay": {NextHop: addr}}, luaInstance(t, "transmit.lua", transmitPolicy, false, "outbound.transmit"), slog.New(slog.DiscardHandler))

	qid := f.publishEnv(queue.Envelope{From: "a@example.test", Prepared: true}, "Subject: hold\r\n\r\nbody\r\n", "relay", "x@remote.test")
	if j := f.waitFinal(qid, allFinal); j.Rcpts[0].State != queue.StateRelayed {
		t.Fatalf("%+v", j.Rcpts[0])
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	if len(p.messages) != 1 || p.messages[0] != "Subject: hold\r\n\r\nbody\r\n" {
		t.Fatalf("sent %q", p.messages)
	}
}

// TestSplitFieldsUnterminated: the last field of an
// unterminated section is ended, so an added field starts its own line.
func TestSplitFieldsUnterminated(t *testing.T) {
	out, err := luahost.Apply([]string{"X-Policy"}, splitFields([]byte("Subject: s")), []luaapi.Change{{Op: "add_header", Name: "X-Policy", Value: "v"}})
	if err != nil || len(out) != 2 || string(out[0].Raw) != "Subject: s\r\n" {
		t.Fatalf("%v %+v", err, out)
	}
}
