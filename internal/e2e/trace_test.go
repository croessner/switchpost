//go:build e2e && unix

package e2e

import (
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"google.golang.org/protobuf/encoding/protowire"

	"github.com/croessner/switchpost/internal/testpki"
)

// tracedSpan is what TestTrace reads of an exported span.
type tracedSpan struct {
	trace, span, parent, name string
	links                     []string
	attrs                     map[string]string
}

// traceSink is an OTLP collector for spans and log records.
type traceSink struct {
	mu    sync.Mutex
	spans []tracedSpan
	logs  int
	raw   []byte
}

// fields calls f for every length-delimited field of a message.
func fields(b []byte, f func(num protowire.Number, v []byte)) {
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return
		}

		b = b[n:]

		if typ == protowire.BytesType {
			v, _ := protowire.ConsumeBytes(b)
			f(num, v)
		}

		if n = protowire.ConsumeFieldValue(num, typ, b); n < 0 {
			return
		}

		b = b[n:]
	}
}

// records calls f for every record of an export request.
func records(b []byte, f func([]byte)) {
	fields(b, func(_ protowire.Number, res []byte) {
		fields(res, func(n protowire.Number, scope []byte) {
			if n != 2 {
				return
			}

			fields(scope, func(n protowire.Number, r []byte) {
				if n == 2 {
					f(r)
				}
			})
		})
	})
}

func readSpan(b []byte) tracedSpan {
	s := tracedSpan{attrs: map[string]string{}}

	fields(b, func(n protowire.Number, v []byte) {
		switch n {
		case 1:
			s.trace = hex.EncodeToString(v)
		case 2:
			s.span = hex.EncodeToString(v)
		case 4:
			s.parent = hex.EncodeToString(v)
		case 5:
			s.name = string(v)
		case 9:
			var kv []string

			fields(v, func(n protowire.Number, x []byte) {
				if n == 2 {
					fields(x, func(_ protowire.Number, y []byte) { x = y })
				}

				kv = append(kv, string(x))
			})

			s.attrs[kv[0]] = kv[1]
		case 13:
			id := ""

			fields(v, func(_ protowire.Number, x []byte) { id += hex.EncodeToString(x) })

			s.links = append(s.links, id)
		}
	})

	return s
}

func (c *traceSink) ServeHTTP(_ http.ResponseWriter, r *http.Request) {
	b, _ := io.ReadAll(r.Body)

	c.mu.Lock()
	defer c.mu.Unlock()

	if strings.HasSuffix(r.URL.Path, "/logs") {
		records(b, func([]byte) { c.logs++ })

		return
	}

	c.raw = append(c.raw, b...)

	records(b, func(r []byte) { c.spans = append(c.spans, readSpan(r)) })
}

func (c *traceSink) reset() {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.spans = nil
}

// named returns the spans of a name in export order.
func (c *traceSink) named(name string) []tracedSpan {
	c.mu.Lock()
	defer c.mu.Unlock()

	var out []tracedSpan

	for _, s := range c.spans {
		if s.name == name {
			out = append(out, s)
		}
	}

	return out
}

// TestTrace (M7.1, docs/telemetry.md "Correlation and cost"): a submission
// is one trace across receive and cleanup; each delivery attempt is a trace
// of its own, linked to the acceptance and to the attempt before it, also
// when the queue and the worker restarted in between. No address leaves with
// a span, and the operational log goes out only as a copy.
func TestTrace(t *testing.T) {
	ca, sink := testpki.NewCA(t, "collector CA"), &traceSink{}
	srv := httptest.NewUnstartedServer(sink)
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{ca.Server(t, "127.0.0.1").Cert}, MinVersion: tls.VersionTLS12}
	srv.StartTLS()
	t.Cleanup(srv.Close)

	e := startConfig(t, "3s", func(cfg, dir string) string {
		path := filepath.Join(dir, "collector-ca.pem")
		if err := os.WriteFile(path, ca.PEM, 0o600); err != nil {
			t.Fatal(err)
		}

		return fmt.Sprintf(`tls.profiles:
  collector:
    tls.ca_file: %q
otel.traces: true
otel.traces_endpoint: "%[2]s/v1/traces"
otel.sample_rate: "1"
otel.logs: true
otel.logs_endpoint: "%[2]s/v1/logs"
otel.traces_batch:
  otel.interval: "200ms"
otel.tls: {otel.tls_profile_ref: collector}
`, path, srv.URL) + cfg
	})

	var tries atomic.Int32

	e.relay.mu.Lock()
	e.relay.rcpt = func(string) string {
		if tries.Add(1) == 1 {
			return "451 4.7.1 try again later"
		}

		return "250 2.1.5 ok"
	}
	e.relay.mu.Unlock()

	// A discarded transaction before it is a submission of its own.
	c := e.dial()
	expect(t, c.cmd("EHLO client.example.test"), "250")
	expect(t, c.cmd("MAIL FROM:<sender@example.test>"), "250 ")
	expect(t, c.cmd("RSET"), "250 ")
	expect(t, c.cmd("NOOP"), "250 ")
	eventually(t, "the discarded submission", func() bool { return len(sink.named("submission")) == 1 && len(sink.named("smtp_command noop")) == 0 })
	sink.reset()

	expect(t, send(t, e.dial(), "sender@example.test", []string{"ben@example.org"}, message), "250 2.0.0 Queued as ")
	eventually(t, "the first attempt exported", func() bool { return len(sink.named("delivery")) == 1 })

	for _, r := range []string{"deliver", "queue"} {
		if _, err := e.stop(r); err != nil {
			t.Fatal(err)
		}
	}

	e.restart("queue")
	e.restart("deliver")
	waitFor(t, "the second attempt exported", func() bool { return len(sink.named("delivery")) == 2 })

	sub, clean, del := sink.named("submission"), sink.named("cleanup"), sink.named("delivery")
	if len(sub) != 1 || len(clean) != 1 || clean[0].trace != sub[0].trace || clean[0].parent != sub[0].span {
		t.Fatalf("submission %+v, cleanup %+v", sub, clean)
	}

	checkLinks(t, sub[0].trace+sub[0].span, del)
	checkTraceDetail(t, e, sink, sub[0], del[1])
}

// checkLinks: each attempt is its own trace, linked to the acceptance and
// the second one to the first.
func checkLinks(t *testing.T, accepted string, del []tracedSpan) {
	t.Helper()

	if len(del[0].links) != 1 || del[0].links[0] != accepted || strings.HasPrefix(accepted, del[0].trace) {
		t.Fatalf("first attempt %+v, acceptance %s", del[0], accepted)
	}

	if len(del[1].links) != 2 || del[1].links[0] != accepted || del[1].links[1] != del[0].trace+del[0].span || del[1].trace == del[0].trace {
		t.Fatalf("second attempt %+v, first %+v", del[1], del[0])
	}
}

// checkTraceDetail checks the steps below the spans, the log's reference to
// the trace and that no address was exported.
func checkTraceDetail(t *testing.T, e *env, sink *traceSink, sub, del tracedSpan) {
	t.Helper()

	for name, parent := range map[string]tracedSpan{"smtp_command rcpt": sub, "smtp_command data": sub, "tcp_connect tcp": del, "transport_command rcpt": del} {
		found := false
		for _, s := range sink.named(name) {
			found = found || s.trace == parent.trace && s.parent == parent.span
		}

		if !found {
			t.Errorf("no span %q below %q", name, parent.name)
		}
	}

	if l := e.logLines("queue", "message queued"); len(l) != 1 || l[0]["trace_id"] != sub.trace {
		t.Errorf("queue log %v, trace %s", l, sub.trace)
	}

	sink.mu.Lock()
	defer sink.mu.Unlock()

	if strings.Contains(string(sink.raw), "example.org") || strings.Contains(string(sink.raw), "sender@") {
		t.Error("an address was exported with a span")
	}

	if sink.logs == 0 {
		t.Error("no log record exported")
	}
}
