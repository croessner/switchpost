package receive

import (
	"net"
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
	)

	addrs, _ := pipelineOpts(t, func(ic *config.Instance) {
		ic.Listeners = map[string]config.Listener{"mx": {Protocol: "smtp", Addresses: []string{"0.0.0.0"}, Port: 25, MaxConnections: 10}}
		ic.Admission = limits(30, 0, 100)
		ic.Admission.MaxConnectionsPerIP, ic.Admission.MaxConnectionStarts = 2, 100
		ic.Timeouts.Command = config.Duration(time.Second)
	}, func(o *RoleOptions) {
		o.Listen = func(network, addr string) (net.Listener, error) {
			mu.Lock()

			asked = append(asked, addr)
			mu.Unlock()

			return net.Listen(network, "0.0.0.0:0")
		}
	})

	mu.Lock()
	if len(asked) != 1 || !strings.HasPrefix(asked[0], "0.0.0.0:") {
		t.Fatalf("listened on %v", asked)
	}
	mu.Unlock()

	_, port, _ := net.SplitHostPort(addrs["mx"])
	addr := net.JoinHostPort("127.0.0.1", port)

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
