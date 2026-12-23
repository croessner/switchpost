package receive

import (
	"bufio"
	"crypto/tls"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/config"
)

// limits is an admission block as the loader fills it in.
func limits(rejections, attempts, entries int64) config.Admission {
	return config.Admission{Window: config.Duration(time.Minute), MaxRcptRejections: rejections, MaxRcptAttempts: attempts, MaxClientEntries: entries, MaxSessionErrors: 10, MaxNonprogressCommands: 20}
}

// TestAdmissionHarvesting (M4.5f, ARCHITECTURE "Work before acceptance"):
// a client probing recipients is refused once its unknown and
// relay-denied recipients reach the limit, across reconnects, before any
// lookup and also for a valid recipient; a client from another network
// is not affected, and an authenticated session is never counted.
func TestAdmissionHarvesting(t *testing.T) {
	addrs, _ := pipelineWith(t, func(ic *config.Instance) { ic.Admission = limits(4, 0, 100) }, nil)
	addr := addrs["mx"]

	probe := func(rcpt string) string {
		c := dial(t, addr)
		defer func() { _ = c.c.Close() }()

		expect(t, c.cmd("EHLO client.example.test"), "250 ")
		expect(t, c.cmd("MAIL FROM:<sender@example.org>"), "250 ")

		return c.cmd("RCPT TO:<" + rcpt + ">")
	}

	// Four refusals, each in its own session.
	for i := range 4 {
		expect(t, probe(fmt.Sprintf("x%d@foreign.example", i)), "550 5.7.1")
	}

	// Now even a served recipient waits, and the refusal does not grow
	// the count: it is temporary.
	expect(t, probe("user@example.test"), "450 4.7.1")
	expect(t, probe("other@foreign.example"), "450 4.7.1")
}

// TestAdmissionRcptBeforeParse: every RCPT command is charged before the
// SMTP core parses it, a malformed or out-of-sequence one too; a client
// in smtpd.rcpt_exempt_client_ip_in is not counted at all.
func TestAdmissionRcptBeforeParse(t *testing.T) {
	addrs, _ := pipelineWith(t, func(ic *config.Instance) { ic.Admission = limits(30, 3, 100) }, nil)

	c := dial(t, addrs["mx"])
	expect(t, c.cmd("EHLO client.example.test"), "250 ")
	expect(t, c.cmd("RCPT TO:<user@example.test>"), "503 ")
	expect(t, c.cmd("MAIL FROM:<sender@example.org>"), "250 ")
	expect(t, c.cmd("RCPT TO:not-an-address"), "501 ")
	expect(t, c.cmd("RCPT TO:<user@example.test>"), "250 ")
	expect(t, c.cmd("RCPT TO:<user@example.test>"), "450 4.7.1")

	exempt, _ := pipelineWith(t, func(ic *config.Instance) {
		ic.Admission = limits(1, 1, 100)
		ic.Admission.RcptExemptClientIPs = []string{"127.0.0.0/8"}
	}, nil)

	d := dial(t, exempt["mx"])
	expect(t, d.cmd("EHLO client.example.test"), "250 ")
	expect(t, d.cmd("MAIL FROM:<sender@example.org>"), "250 ")

	for i := range 3 {
		expect(t, d.cmd(fmt.Sprintf("RCPT TO:<x%d@foreign.example>", i)), "550 5.7.1")
	}

	expect(t, d.cmd("RCPT TO:<user@example.test>"), "250 ")
}

// TestAdmissionWindow: the counts leave the window bucket by bucket, an
// IPv6 client counts by its /64, and a full table refuses a new client
// until an entry expires.
func TestAdmissionWindow(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	b := newAdmission()
	b.now = func() time.Time { return now }
	a := limits(2, 3, 2)

	if l := b.rcpt("192.0.2.1", a); l != "" {
		t.Fatalf("first rcpt: %q", l)
	}

	b.rejected("192.0.2.1", a)
	b.rejected("192.0.2.1", a)

	if l := b.rcpt("192.0.2.1", a); l != limitRcptRejections {
		t.Fatalf("after two rejections: %q", l)
	}

	// Same /64, another address: the same client.
	if l := b.rcpt("2001:db8::1", a); l != "" {
		t.Fatalf("v6 first: %q", l)
	}

	b.rejected("2001:db8::2", a)
	b.rejected("2001:db8::3", a)

	if l := b.rcpt("2001:db8::ffff", a); l != limitRcptRejections {
		t.Fatalf("v6 same /64: %q", l)
	}

	// The table holds two clients: a third is refused.
	if l := b.rcpt("198.51.100.7", a); l != limitClientEntries {
		t.Fatalf("full table: %q", l)
	}

	// A window later the counts and the entries are gone.
	now = now.Add(time.Minute + 6*time.Second)

	if l := b.rcpt("198.51.100.7", a); l != "" {
		t.Fatalf("after expiry, new client: %q", l)
	}

	// Attempts count too.
	for i := range 2 {
		if l := b.rcpt("198.51.100.7", a); l != "" {
			t.Fatalf("attempt %d: %q", i+2, l)
		}
	}

	if l := b.rcpt("198.51.100.7", a); l != limitRcptAttempts {
		t.Fatalf("fourth attempt: %q", l)
	}

	// Half a window later the earliest buckets are still inside.
	now = now.Add(30 * time.Second)

	if l := b.rcpt("198.51.100.7", a); l != limitRcptAttempts {
		t.Fatalf("half a window later: %q", l)
	}

	// A Unix socket client is not counted.
	if l := b.rcpt("", a); l != "" {
		t.Fatalf("socket client: %q", l)
	}
}

// TestAdmissionAuthenticated: an authenticated session is not counted:
// with one attempt allowed per window, it sends three recipients.
func TestAdmissionAuthenticated(t *testing.T) {
	addrs, ca, _, _ := authPipeline(t, "none", func(ic *config.Instance) { ic.Admission = limits(1, 1, 100) })

	c := dial(t, addrs["s587"])
	c.ehlo()
	c.startTLS(ca, nil)
	c.ehlo()

	expect(t, c.cmd("AUTH PLAIN "+plain("anna@example.test", marker)), "235 2.7.0")
	expect(t, c.cmd("MAIL FROM:<anna@example.test>"), "250")

	for range 3 {
		expect(t, c.cmd("RCPT TO:<rcpt@example.test>"), "250")
	}

	expect(t, c.cmd("QUIT"), "221")
}

// TestAdmissionSlide: a count leaves the window when its bucket does,
// while later buckets stay.
func TestAdmissionSlide(t *testing.T) {
	now := time.Unix(1_000_000, 0).Truncate(6 * time.Second)
	b := newAdmission()
	b.now = func() time.Time { return now }
	a := limits(0, 2, 100)

	step := func(buckets int, want string) {
		t.Helper()

		now = now.Add(time.Duration(buckets) * 6 * time.Second)
		if l := b.rcpt("192.0.2.9", a); l != want {
			t.Fatalf("after %d buckets: %q, want %q", buckets, l, want)
		}
	}

	step(0, "")
	step(9, "")
	step(0, limitRcptAttempts) // two in the window
	step(1, limitRcptAttempts) // the first slot ends one width late
	step(1, "")                // and then leaves
	step(0, limitRcptAttempts)
}

// TestAdmissionEarlyBoundary: an event just before a slot boundary
// still counts a full window after it (late, never early).
func TestAdmissionEarlyBoundary(t *testing.T) {
	start := time.Unix(1_000_000, 0).Truncate(6 * time.Second)
	now := start.Add(5900 * time.Millisecond)
	b := newAdmission()
	b.now = func() time.Time { return now }
	a := limits(0, 1, 100)

	if l := b.rcpt("192.0.2.9", a); l != "" {
		t.Fatalf("first: %q", l)
	}

	// 59.9 s later, the event is 59.9 s old: still in the window.
	now = start.Add(65800 * time.Millisecond)

	if l := b.rcpt("192.0.2.9", a); l != limitRcptAttempts {
		t.Fatalf("within the window: %q", l)
	}

	now = start.Add(66 * time.Second)

	if l := b.rcpt("192.0.2.9", a); l != "" {
		t.Fatalf("after the window: %q", l)
	}
}

// TestAdmissionReload: generations with different windows share the
// counts; each reads them with its own window, and a full set of slots
// merges instead of dropping a count that is still in a window.
func TestAdmissionReload(t *testing.T) {
	now := time.Unix(1_000_000, 0).Truncate(time.Minute)
	b := newAdmission()
	b.now = func() time.Time { return now }
	short, long := limits(0, 3, 100), limits(0, 3, 100)
	long.Window = config.Duration(10 * time.Minute)

	for range 2 {
		if l := b.rcpt("192.0.2.9", short); l != "" {
			t.Fatalf("short: %q", l)
		}
	}

	// Five minutes on: gone for the one-minute window, still counted by
	// the ten-minute one.
	now = now.Add(5 * time.Minute)

	if l := b.rcpt("192.0.2.9", long); l != "" {
		t.Fatalf("long, third: %q", l)
	}

	if l := b.rcpt("192.0.2.9", long); l != limitRcptAttempts {
		t.Fatalf("long kept the old counts: %q", l)
	}

	if l := b.rcpt("192.0.2.9", short); l != "" {
		t.Fatalf("short after five minutes: %q", l)
	}

	// More slots than the ring holds under one window: a slot still in
	// the window is merged, never dropped.
	c := limits(0, 1000, 100)

	c.Window = config.Duration(10 * time.Minute)
	for i := range 30 {
		now = now.Add(time.Minute)

		b.rcpt("192.0.2.9", c)

		// One event a minute: the last ten are in the window, plus the
		// slot that ends late, never fewer and never piling up.
		got := b.clients[mustKey(t, "192.0.2.9")].rcpts.sum(now.UnixNano(), spanOf(c))
		if i >= 10 && (got < 10 || got > 11) {
			t.Fatalf("after %d slots: %d counted", i+1, got)
		}
	}
}

// TestAdmissionMerge: after a reload to a longer window, the first write
// finds every slot taken by the short window's still-counted events and
// merges the oldest instead of dropping it.
func TestAdmissionMerge(t *testing.T) {
	now := time.Unix(1_000_000, 0).Truncate(time.Minute)
	b := newAdmission()
	b.now = func() time.Time { return now }
	short, long := limits(0, 1000, 100), limits(0, 1000, 100)
	long.Window = config.Duration(10 * time.Minute)

	for range admissionBuckets + 1 {
		b.rcpt("192.0.2.9", short)

		now = now.Add(6 * time.Second)
	}

	now = now.Add(time.Minute)

	b.rcpt("192.0.2.9", long)

	if got := b.clients[mustKey(t, "192.0.2.9")].rcpts.sum(now.UnixNano(), spanOf(long)); got != admissionBuckets+2 {
		t.Fatalf("%d counted, want %d", got, admissionBuckets+2)
	}
}

// TestAdmissionMixedGenerations: while a ten-minute generation is in
// use, a one-minute session's writes never drop a slot the longer window
// still counts; and after a one-hour window, a one-minute session's new
// events do not join the long slot, so they leave at most one slot of
// the hour window's minimum width late.
func TestAdmissionMixedGenerations(t *testing.T) {
	now := time.Unix(1_000_000, 0).Truncate(time.Hour)
	b := newAdmission()
	b.now = func() time.Time { return now }
	short, long := limits(0, 1000, 100), limits(0, 1000, 100)
	long.Window = config.Duration(10 * time.Minute)

	b.rcpt("192.0.2.9", long) // the ten-minute generation is in use

	for range 30 {
		now = now.Add(6 * time.Second)

		b.rcpt("192.0.2.9", short)
	}

	w := &b.clients[mustKey(t, "192.0.2.9")].rcpts
	if got := w.sum(now.UnixNano(), spanOf(long)); got != 31 {
		t.Fatalf("ten-minute window after short writes: %d, want 31", got)
	}

	if got := w.sum(now.UnixNano(), spanOf(short)); got > 11 {
		t.Fatalf("one-minute window: %d", got)
	}

	hour := limits(0, 1000, 100)
	hour.Window = config.Duration(time.Hour)
	c := newAdmission()
	c.now = func() time.Time { return now }
	c.rcpt("192.0.2.9", hour)
	c.rcpt("192.0.2.9", short)

	// While the hour window is in use, slots are at least 3600 s / 62
	// wide, so the short event may stay that much late, no more.
	now = now.Add(time.Minute + 59*time.Second)
	if got := c.clients[mustKey(t, "192.0.2.9")].rcpts.sum(now.UnixNano(), spanOf(short)); got != 1 {
		// Only the hour slot's own event may stay late for the short
		// window; the short event has left.
		t.Fatalf("one-minute window after 119 s: %d, want 1", got)
	}
}

// TestAdmissionSlotBound: under a long window in use, many short slots
// stay bounded and merge without losing a count.
func TestAdmissionSlotBound(t *testing.T) {
	now := time.Unix(1_000_000, 0).Truncate(time.Hour)
	b := newAdmission()
	b.now = func() time.Time { return now }
	tiny, hour := limits(0, 100000, 100), limits(0, 100000, 100)
	tiny.Window, hour.Window = config.Duration(time.Second), config.Duration(time.Hour)

	b.rcpt("192.0.2.9", hour)

	for range 200 {
		now = now.Add(200 * time.Millisecond)

		b.rcpt("192.0.2.9", tiny)
	}

	w := &b.clients[mustKey(t, "192.0.2.9")].rcpts
	if len(w.slots) > admissionMaxSlots {
		t.Fatalf("%d slots", len(w.slots))
	}

	if got := w.sum(now.UnixNano(), spanOf(hour)); got != 201 {
		t.Fatalf("hour window: %d, want 201", got)
	}
}

// TestAdmissionSustained: steady one-minute traffic beside a ten-minute
// generation in use never piles counts up: over several retention
// windows the ten-minute sum stays at the traffic within it, up to one
// slot late.
func TestAdmissionSustained(t *testing.T) {
	now := time.Unix(1_000_000, 0).Truncate(time.Hour)
	b := newAdmission()
	b.now = func() time.Time { return now }
	short, long := limits(0, 1000000, 100), limits(0, 1000000, 100)
	long.Window = config.Duration(10 * time.Minute)

	b.rcpt("192.0.2.9", long)

	for i := range 300 { // 30 minutes, one event every 6 s
		now = now.Add(6 * time.Second)

		b.rcpt("192.0.2.9", short)

		if i%50 == 0 {
			b.rcpt("192.0.2.8", long) // keeps the long generation in use
		}

		if i < 120 {
			continue
		}

		w := &b.clients[mustKey(t, "192.0.2.9")].rcpts
		// 100 events in ten minutes, plus at most one slot of
		// 600 s / 62 at one event per 6 s.
		if got := w.sum(now.UnixNano(), spanOf(long)); got < 100 || got > 102 {
			t.Fatalf("after %d events: ten-minute sum %d", i+1, got)
		}

		if got := w.sum(now.UnixNano(), spanOf(short)); got < 10 || got > 12 {
			t.Fatalf("after %d events: one-minute sum %d", i+1, got)
		}
	}
}

func mustKey(t *testing.T, client string) netip.Prefix {
	t.Helper()

	k, ok := clientKey(client)
	if !ok {
		t.Fatal(client)
	}

	return k
}

// TestAdmissionSaturation: a full table refuses a new client after a
// bounded probe and admits one once an idle entry is found.
func TestAdmissionSaturation(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	b := newAdmission()
	b.now = func() time.Time { return now }
	a := limits(0, 10, 100)

	for i := range 100 {
		if l := b.rcpt(fmt.Sprintf("10.0.%d.%d", i/256, i%256), a); l != "" {
			t.Fatalf("client %d: %q", i, l)
		}
	}

	if l := b.rcpt("192.0.2.1", a); l != limitClientEntries {
		t.Fatalf("full table: %q", l)
	}

	// Existing clients still make progress.
	if l := b.rcpt("10.0.0.5", a); l != "" {
		t.Fatalf("existing client: %q", l)
	}

	now = now.Add(2 * time.Minute)

	if l := b.rcpt("192.0.2.1", a); l != "" {
		t.Fatalf("after expiry: %q", l)
	}
}

// TestAdmissionConnections: a client over its open connections or its
// connection starts gets a 421 greeting; closing a connection frees its
// place, but not its start.
func TestAdmissionConnections(t *testing.T) {
	addrs, _ := pipelineWith(t, func(ic *config.Instance) {
		ic.Admission = limits(30, 0, 100)
		ic.Admission.MaxConnectionsPerIP, ic.Admission.MaxConnectionStarts = 2, 3
	}, nil)

	a, b := dial(t, addrs["mx"]), dial(t, addrs["mx"])
	expect(t, a.cmd("NOOP"), "250")
	expect(t, b.cmd("NOOP"), "250")

	c := dialRaw(t, addrs["mx"])
	expect(t, c.reply(), "421 Too many connections")

	_ = a.c.Close()

	// The server frees the place once it sees the end, and counts no start of a
	// connection it refuses for the open ones: the third start.
	d := dialRaw(t, addrs["mx"])
	for deadline := time.Now().Add(5 * time.Second); ; d = dialRaw(t, addrs["mx"]) {
		if r := d.reply(); strings.HasPrefix(r, "220") {
			break
		} else if time.Now().After(deadline) {
			t.Fatalf("no free place: %q", r)
		}

		time.Sleep(5 * time.Millisecond)
	}

	expect(t, d.cmd("NOOP"), "250")
	_ = d.c.Close()

	// A fourth start is over the window's limit.
	e := dialRaw(t, addrs["mx"])
	expect(t, e.reply(), "421 Too many connections")
}

// TestAdmissionTLSAndAuth: STARTTLS over the client's limit is deferred
// with 454 before the handshake, an implicit TLS connection over it is
// closed before the handshake, and an AUTH exchange over the limit is
// answered 454 without asking Nauthilus.
func TestAdmissionTLSAndAuth(t *testing.T) {
	addrs, ca, f, _ := authPipeline(t, "none", func(ic *config.Instance) {
		ic.Admission = limits(30, 0, 100)
		ic.Admission.MaxTLSStarts, ic.Admission.MaxAuthAttempts = 2, 2
	})

	c := dial(t, addrs["s587"])
	c.ehlo()
	c.startTLS(ca, nil)
	c.ehlo()

	expect(t, c.cmd("AUTH PLAIN "+plain("nobody@example.test", marker)), "535 5.7.8")

	// A cancelled exchange is charged before it starts: the client's
	// second attempt, on the same connection.
	expect(t, c.cmd("AUTH LOGIN"), "334 ")
	expect(t, c.cmd("*"), "501 5.0.0")

	checks := f.count()

	expect(t, c.cmd("AUTH PLAIN "+plain("anna@example.test", marker)), "454 4.7.0")

	if f.count() != checks {
		t.Fatal("Nauthilus was asked over the AUTH limit")
	}

	// The implicit TLS port's handshake is the second TLS start.
	d := dialTLS(t, addrs["s465"], ca)
	d.ehlo()

	// The third start is refused: STARTTLS waits, an implicit TLS
	// connection is closed.
	e := dial(t, addrs["s587"])
	e.ehlo()
	expect(t, e.cmd("STARTTLS"), "454 4.7.0")

	conn, err := tls.Dial("tcp", addrs["s465"], &tls.Config{RootCAs: ca.Pool(), ServerName: "mx.example.test", MinVersion: tls.VersionTLS12})
	if err == nil {
		_ = conn.Close()

		t.Fatal("implicit TLS completed over the limit")
	}
}

// dialRaw connects without reading the greeting.
func dialRaw(t *testing.T, addr string) *smtpClient {
	t.Helper()

	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = c.Close() })

	_ = c.SetDeadline(time.Now().Add(20 * time.Second))

	return &smtpClient{t: t, c: c, r: bufio.NewReader(c)}
}
