//go:build e2e

package e2e

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// scrapeConfig adds a scrape listener for every role of the instance and
// returns the configuration and the addresses by role.
func scrapeConfig(t *testing.T, cfg string) (string, map[string]string) {
	t.Helper()

	addrs := map[string]string{}
	block := "    prometheus.listeners:\n"

	for _, r := range []string{"receive", "cleanup", "queue", "deliver"} {
		addrs[r] = fmt.Sprintf("127.0.0.1:%d", freePort(t))
		block += fmt.Sprintf("      prometheus.%s: %q\n", r, addrs[r])
	}

	host := `    core.hostname: "mx.example.test"` + "\n"
	if !strings.Contains(cfg, host) {
		t.Fatal("configuration template changed")
	}

	return strings.Replace(cfg, host, host+block, 1), addrs
}

// scrape reads one role's metrics; an error is a failed scrape, as
// Prometheus would record it with up 0.
func scrape(addr string) (string, error) {
	c := &http.Client{Timeout: 2 * time.Second}

	res, err := c.Get("http://" + addr + "/metrics")
	if err != nil {
		return "", err
	}
	defer res.Body.Close()

	body, err := io.ReadAll(res.Body)
	if err != nil {
		return "", err
	}

	if res.StatusCode != http.StatusOK {
		return "", fmt.Errorf("status %d", res.StatusCode)
	}

	return string(body), nil
}

// TestScrape (M4.5 WP-4): every role serves its metrics on its own
// listener; the queue manager's counters follow delivery; a stopped role
// is a failed scrape while the others keep answering and mail keeps
// flowing.
func TestScrape(t *testing.T) {
	var addrs map[string]string

	e := startConfig(t, "1m", func(cfg, _ string) string {
		cfg, addrs = scrapeConfig(t, cfg)

		return cfg
	})

	for role, addr := range addrs {
		var body string

		eventually(t, role+" scrape", func() bool {
			b, err := scrape(addr)
			body = b

			return err == nil
		})

		if !strings.Contains(body, `switchpost_build_info{role="`+role+`",version="`) {
			t.Fatalf("%s: no build information:\n%s", role, body)
		}
	}

	expect(t, send(t, e.dial(), "sender@example.test", []string{"ben@example.org"}, message), "250 2.0.0 Queued as ")

	roleCounters(t, addrs)
	alertNames(t, addrs)

	// A stopped role is a failed scrape; the rest still answer and mail
	// still flows (telemetry contract, failure scenarios).
	e.kill("deliver")

	if _, err := scrape(addrs["deliver"]); err == nil {
		t.Fatal("a stopped role still answered a scrape")
	}

	for _, r := range []string{"receive", "cleanup", "queue"} {
		if _, err := scrape(addrs[r]); err != nil {
			t.Fatalf("%s scrape while deliver is down: %v", r, err)
		}
	}

	e.restart("deliver")
	eventually(t, "deliver scrape after restart", func() bool { _, err := scrape(addrs["deliver"]); return err == nil })
	expect(t, send(t, e.dial(), "sender@example.test", []string{"ben@example.org"}, message), "250 2.0.0 Queued as ")
	eventually(t, "second delivery", func() bool {
		b, err := scrape(addrs["queue"])

		return err == nil && strings.Contains(b, `switchpost_queue_recipient_outcomes_total{route="relay",outcome="relayed"} 2`)
	})
}

// deliverTimings waits for the histograms of the delivery's own steps
// (M7.1).
func deliverTimings(t *testing.T, addr string) {
	t.Helper()

	eventually(t, "deliver timings", func() bool {
		b, err := scrape(addr)

		return err == nil && strings.Contains(b, `switchpost_tcp_connect_seconds_count{network="tcp",result="ok"} `) &&
			strings.Contains(b, `switchpost_transport_command_seconds_count{protocol="smtp",command="greeting",class="2xx"} 1`) &&
			strings.Contains(b, `switchpost_transport_command_seconds_count{protocol="smtp",command="data",class="2xx"} 1`)
	})
}

// roleCounters waits for every role's counters of the one delivery
// TestScrape sends (M4.5 WP-4a, WP-4b).
func roleCounters(t *testing.T, addrs map[string]string) {
	t.Helper()

	eventually(t, "queue counters", func() bool {
		b, err := scrape(addrs["queue"])

		return err == nil && strings.Contains(b, "switchpost_queue_published_total 1\n") &&
			strings.Contains(b, `switchpost_queue_recipient_outcomes_total{route="relay",outcome="relayed"} 1`)
	})

	// Receive and cleanup count the session and the message (M4.5
	// WP-4b; the readiness probe connects as well); no address or
	// reply text reaches a label.
	eventually(t, "receive counters", func() bool {
		b, err := scrape(addrs["receive"])

		return err == nil && strings.Contains(b, `switchpost_connections_total{listener="test"} `) &&
			strings.Contains(b, `switchpost_smtp_replies_total{listener="test",command="data",class="2xx"} 1`+"\n") &&
			strings.Contains(b, `switchpost_message_bytes_count{listener="test"} 1`+"\n") &&
			strings.Contains(b, `switchpost_smtp_command_seconds_count{listener="test",command="rcpt",class="2xx"} 1`+"\n") &&
			strings.Contains(b, `switchpost_connection_setup_seconds_count{listener="test",class="2xx"} `) &&
			!strings.Contains(b, "example.org")
	})

	eventually(t, "cleanup counters", func() bool {
		b, err := scrape(addrs["cleanup"])

		return err == nil && strings.Contains(b, `switchpost_cleanup_messages_total{outcome="released"} 1`+"\n")
	})

	eventually(t, "deliver counters", func() bool {
		b, err := scrape(addrs["deliver"])

		return err == nil && strings.Contains(b, `switchpost_egress_recipient_attempts_total{egress="mx1"} 1`+"\n") &&
			strings.Contains(b, `switchpost_recipient_results_total{route="relay",outcome="relayed"} 1`) &&
			strings.Contains(b, `switchpost_egress_smtp_replies_total{egress="mx1",class="2xx"} 1`)
	})

	deliverTimings(t, addrs["deliver"])
}

// alertNames checks that every SwitchPost series the shipped alert rules
// read is one some role exports, so a renamed family cannot silence an
// alert (M4.5 WP-4c).
func alertNames(t *testing.T, addrs map[string]string) {
	t.Helper()

	rules, err := os.ReadFile(filepath.Join("..", "..", "contrib", "prometheus", "switchpost-alerts.yml"))
	if err != nil {
		t.Fatal(err)
	}

	var exported strings.Builder

	for _, addr := range addrs {
		b, err := scrape(addr)
		if err != nil {
			t.Fatal(err)
		}

		exported.WriteString(b)
	}

	names := regexp.MustCompile(`switchpost_[a-z0-9_]+`).FindAllString(string(rules), -1)
	if len(names) == 0 {
		t.Fatal("no series in the alert rules")
	}

	for _, n := range names {
		// The OTLP exporter's own series exist only with otel.metrics;
		// otlp.TestRunFamilies checks their names.
		if strings.HasPrefix(n, "switchpost_otlp_") {
			continue
		}

		if !strings.Contains(exported.String(), "# TYPE "+n+" ") {
			t.Errorf("the alert rules read %s, which no role exports", n)
		}
	}
}
