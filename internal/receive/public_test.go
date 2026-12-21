package receive

import (
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/config"
)

// TestPublicListener qualifies a listener reachable from other hosts:
// bound to the unspecified address, it refuses relaying for a foreign
// client, closes a client that sends only errors, an overlong command
// and an idle one, and bounds one client's connections by admission.
func TestPublicListener(t *testing.T) {
	var (
		mu    sync.Mutex
		asked []string
		v4    string
	)

	_, _ = pipelineOpts(t, func(ic *config.Instance) {
		ic.Listeners = map[string]config.Listener{"mx": {Protocol: "smtp", Addresses: []string{"0.0.0.0", "::"}, Port: 25, MaxConnections: 10}}
		ic.Admission = limits(30, 0, 100)
		ic.Admission.MaxConnectionsPerIP, ic.Admission.MaxConnectionStarts = 2, 100
		ic.Timeouts.Command = config.Duration(time.Second)
	}, func(o *RoleOptions) {
		bound, once := o.Bound, sync.Once{}
		o.Bound = func(name string, a net.Addr) {
			// startReceiveAll waits for one address per listener.
			once.Do(func() { bound(name, a) })
		}
		o.Listen = func(network, addr string) (net.Listener, error) {
			mu.Lock()

			asked = append(asked, network+" "+addr)
			mu.Unlock()

			// The test serves loopback only, so no other host reaches it;
			// the address asked for is checked above.
			// Both families are served on IPv4 loopback, so the test
			// needs no IPv6 on the host; the family asked for is checked.
			l, err := net.Listen("tcp4", "127.0.0.1:0")
			if err == nil && network == "tcp4" {
				mu.Lock()
				v4 = l.Addr().String()
				mu.Unlock()
			}

			return l, err
		}
	})

	mu.Lock()
	if len(asked) != 2 || !slices.Contains(asked, "tcp4 0.0.0.0:25") || !slices.Contains(asked, "tcp6 [::]:25") {
		t.Fatalf("listened on %v", asked)
	}

	addr := v4
	mu.Unlock()

	// No relaying for a client the rules do not name.
	c := dial(t, addr)
	expect(t, c.cmd("EHLO client.example.net"), "250 ")
	expect(t, c.cmd("MAIL FROM:<a@example.net>"), "250 ")
	expect(t, c.cmd("RCPT TO:<x@foreign.example>"), "550 5.7.1")
	expect(t, c.cmd("QUIT"), "221 ")

	// Errors only: closed after smtpd.max_session_errors.
	c = dial(t, addr)

	var last string
	for range 12 {
		if last = c.cmd("BOGUS"); strings.HasPrefix(last, "421") {
			break
		}
	}

	expect(t, last, "421 ")

	// An overlong command line is refused, not buffered.
	c = dial(t, addr)
	if r := c.cmd("EHLO " + strings.Repeat("a", 20000)); !strings.HasPrefix(r, "5") && !strings.HasPrefix(r, "421") {
		t.Fatalf("overlong line: %q", r)
	}

	// An idle client is closed after the command timeout.
	c = dial(t, addr)

	time.Sleep(1500 * time.Millisecond)

	line, _ := c.r.ReadString('\n')
	expect(t, line, "421 Timeout")

	// One client holds at most smtpd.max_connections_per_ip.
	a, b := dial(t, addr), dial(t, addr)
	expect(t, a.cmd("NOOP"), "250 ")
	expect(t, b.cmd("NOOP"), "250 ")

	third, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}

	defer func() { _ = third.Close() }()

	_ = third.SetDeadline(time.Now().Add(5 * time.Second))

	buf := make([]byte, 512)
	n, _ := third.Read(buf)
	expect(t, string(buf[:n]), "421 ")
}

// TestTraceClientHidden: smtpd.trace_client hide names the client
// localhost in the Received field, without its address or hello name.
func TestTraceClientHidden(t *testing.T) {
	addrs, st := pipelineWith(t, func(ic *config.Instance) {
		l := ic.Listeners["mx"]
		l.TraceClient = "hide"
		ic.Listeners["mx"] = l
	}, nil)

	c := dial(t, addrs["mx"])
	expect(t, c.cmd("EHLO laptop.example.test"), "250 ")
	expect(t, c.cmd("MAIL FROM:<sender@example.org>"), "250 ")
	expect(t, c.cmd("RCPT TO:<user@example.test>"), "250 ")
	expect(t, c.cmd("DATA"), "354 ")

	got := c.cmd("Subject: synthetic\r\n\r\nbody\r\n.")
	expect(t, got, "250 2.0.0 Queued as ")

	qid := strings.TrimPrefix(got, "250 2.0.0 Queued as ")
	b := readStored(t, st, qid)

	if !strings.HasPrefix(b, "Received: from localhost\r\n\tby mx.example.test with ESMTP id "+qid) || strings.Contains(b, "127.0.0.1") || strings.Contains(b, "laptop") {
		t.Fatalf("trace field: %q", strings.SplitN(b, "\r\n\r\n", 2)[0])
	}
}
