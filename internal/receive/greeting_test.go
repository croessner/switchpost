package receive

import (
	"bufio"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/config"
)

// TestGreetingDelay: smtpd.greeting_delay holds the 220 greeting and
// refuses a client that talks first without running its command
// (RFC 5321 §4.3.1).
func TestGreetingDelay(t *testing.T) {
	const delay = 300 * time.Millisecond

	addrs, _ := pipelineWith(t, func(ic *config.Instance) {
		l := ic.Listeners["mx"]
		l.GreetingDelay = config.Duration(delay)
		ic.Listeners["mx"] = l
	}, nil)

	start := time.Now()
	c := dial(t, addrs["mx"])

	if took := time.Since(start); took < delay {
		t.Errorf("greeting after %s", took)
	}

	expect(t, c.cmd("EHLO client.example"), "250 ")

	early, err := net.Dial("tcp", addrs["mx"])
	if err != nil {
		t.Fatal(err)
	}

	defer early.Close()

	_ = early.SetDeadline(time.Now().Add(10 * time.Second))

	if _, err := early.Write([]byte("EHLO talker.example\r\n")); err != nil {
		t.Fatal(err)
	}

	got, _ := bufio.NewReader(early).ReadString('\n')
	if !strings.HasPrefix(got, "421 ") {
		t.Errorf("early talker: %q", got)
	}
}

// TestErrorDelay: smtpd.error_delay holds every reply once
// smtpd.error_delay_after commands have failed.
func TestErrorDelay(t *testing.T) {
	const delay = 200 * time.Millisecond

	addrs, _ := pipelineWith(t, func(ic *config.Instance) {
		ic.Admission.ErrorDelay, ic.Admission.ErrorDelayAfter = config.Duration(delay), 2
	}, nil)

	c := dial(t, addrs["mx"])
	expect(t, c.cmd("EHLO client.example"), "250 ")

	start := time.Now()

	expect(t, c.cmd("XX"), "500 ")

	if took := time.Since(start); took >= delay {
		t.Errorf("first failure waited %s", took)
	}

	start = time.Now()

	expect(t, c.cmd("XX"), "500 ")
	expect(t, c.cmd("NOOP"), "250 ")

	if took := time.Since(start); took < 2*delay {
		t.Errorf("replies after the second failure took %s", took)
	}
}
