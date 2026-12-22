//go:build unix

package receive

import (
	"strings"
	"testing"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/ipc/queuewire"
	"github.com/croessner/switchpost/internal/queue"
)

// TestXForwardRecord (M11.3): a trusted hop's XFORWARD is kept with the job
// apart from the client view, which is stored only where a route passes it
// on; it changes neither the trace nor any decision and ends with its
// message. XCLIENT HELO and PROTO stay for the session, whatever the
// intermediary's own hello says. Another peer is offered neither.
func TestXForwardRecord(t *testing.T) {
	trusted := []string{"127.0.0.0/8", "::1/128"}

	for _, keep := range []bool{false, true} {
		addrs, st := pipelineOpts(t, func(ic *config.Instance) {
			l := ic.Listeners["mx"]
			l.XForward = config.XForward{TrustedPeers: trusted, Attributes: []string{"NAME", "ADDR", "IDENT", "SOURCE"}}
			l.XClient = config.XClient{TrustedPeers: trusted, Attributes: []string{"ADDR", "PORT", "HELO", "PROTO"}}
			ic.Listeners["mx"] = l
			ic.HeloRules = []config.StageRule{{ID: "bad", Mode: "enforce", When: config.StageCondition{HeloNameKind: "single_label", AcceptedRcptGT: -1}, Action: "reject"}}
		}, func(o *RoleOptions) {
			if keep {
				o.Routes = map[string]config.Route{"filter": {Transport: "smtp", NextHop: "127.0.0.1:1", Provenance: config.RouteProvenance{XForward: true}}}
			}
		})

		c := dial(t, addrs["mx"])
		if r := c.ehlo(); !strings.Contains(r, "XFORWARD NAME ADDR IDENT SOURCE") || !strings.Contains(r, "XCLIENT ADDR PORT PROTO HELO") {
			t.Fatalf("EHLO %q", r)
		}

		send := func() queue.Envelope {
			t.Helper()
			expect(t, c.cmd("MAIL FROM:<a@example.org>"), "250 ")
			expect(t, c.cmd("RCPT TO:<user@example.test>"), "250 ")
			expect(t, c.cmd("DATA"), "354 ")

			r := c.cmd("Subject: x\r\n\r\nb\r\n.")
			expect(t, r, "250 ")

			j, ok := st.Job(queue.QueueID(strings.TrimPrefix(r, "250 2.0.0 Queued as ")))
			if !ok {
				t.Fatal("no job")
			}

			return j.Env
		}

		record := func(e queue.Envelope) queuewire.Provenance {
			t.Helper()

			p, ok := queuewire.DecodeProvenance(e.Provenance)
			if !ok {
				t.Fatalf("stored %q", e.Provenance)
			}

			if (p.Client != nil) != keep {
				t.Errorf("client view stored: %v, want %v", p.Client != nil, keep)
			}

			return p
		}

		expect(t, c.cmd("XFORWARD NAME=up.test ADDR=IPV6:2001:db8::1"), "250 ")
		expect(t, c.cmd("XFORWARD IDENT=X1 SOURCE=LOCAL NAME=[UNAVAILABLE]"), "250 ")

		first := send()
		if p := record(first); p.Forwarded == nil || *p.Forwarded != (queuewire.Origin{Addr: "IPV6:2001:db8::1", Ident: "X1", Source: "LOCAL"}) || strings.Contains(first.Client, "2001:db8") {
			t.Errorf("forwarded record %+v, client %s", p.Forwarded, first.Client)
		}

		if p := record(send()); p.Forwarded != nil {
			t.Errorf("record outlived its message: %+v", p.Forwarded)
		}

		// The HELO an intermediary names is judged and kept.
		expect(t, c.cmd("XCLIENT HELO=single"), "220 ")
		expect(t, c.cmd("EHLO filter.test"), "550 ")
		expect(t, c.cmd("EHLO filter.test"), "550 ")

		d := dial(t, addrs["mx"])
		c = d
		c.ehlo()
		expect(t, c.cmd("XCLIENT ADDR=198.51.100.9 PORT=99 HELO=real.test PROTO=SMTP"), "220 ")
		c.ehlo()

		p := record(send())
		if keep && *p.Client != (queuewire.Origin{Addr: "198.51.100.9", Port: "99", Proto: "SMTP", Helo: "real.test"}) {
			t.Errorf("client view %+v", p.Client)
		}
	}

	addrs, _ := pipelineWith(t, func(ic *config.Instance) {
		l := ic.Listeners["mx"]
		l.XForward = config.XForward{TrustedPeers: []string{"192.0.2.0/24"}, Attributes: []string{"NAME"}}
		ic.Listeners["mx"] = l
	}, nil)

	c := dial(t, addrs["mx"])
	if r := c.ehlo(); strings.Contains(r, "XFORWARD") {
		t.Errorf("offered to a stranger: %q", r)
	}

	expect(t, c.cmd("XFORWARD NAME=a.test"), "500 ")
}
