package receive

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/metrics"
)

// proxyV2 builds a version 2 header: command 1 (PROXY) or 0 (LOCAL),
// family 0x11, 0x21 or 0x00, with tail appended to the address block.
func proxyV2(cmd, fam byte, src netip.AddrPort, tail []byte) []byte {
	var addr []byte

	switch fam {
	case 0x11:
		s, d := src.Addr().As4(), [4]byte{192, 0, 2, 1}
		addr = append(append(addr, s[:]...), d[:]...)
		addr = binary.BigEndian.AppendUint16(addr, src.Port())
		addr = binary.BigEndian.AppendUint16(addr, 25)
	case 0x21:
		s, d := src.Addr().As16(), netip.MustParseAddr("2001:db8::1").As16()
		addr = append(append(addr, s[:]...), d[:]...)
		addr = binary.BigEndian.AppendUint16(addr, src.Port())
		addr = binary.BigEndian.AppendUint16(addr, 25)
	}

	addr = append(addr, tail...)

	h := append([]byte{}, proxySigV2...)
	h = append(h, 0x20|cmd, fam)
	h = binary.BigEndian.AppendUint16(h, uint16(len(addr)))

	return append(h, addr...)
}

// readFrom runs readProxy on the server side of a pipe fed with in.
func readFrom(t *testing.T, version string, in []byte) (*proxiedConn, error) {
	t.Helper()

	a, b := net.Pipe()

	t.Cleanup(func() { _ = a.Close(); _ = b.Close() })

	go func() { _, _ = b.Write(in) }()

	return readProxy(context.Background(), a, version, time.Second)
}

// TestProxyHeaders (HAProxy PROXY protocol 2.1 and 2.2): valid headers
// name the client; LOCAL, UNSPEC and UNKNOWN name none; a malformed,
// truncated, oversized or wrong-version header is refused; bytes after
// the header reach the session unchanged.
func TestProxyHeaders(t *testing.T) {
	v4 := netip.MustParseAddrPort("198.51.100.7:40000")
	v6 := netip.MustParseAddrPort("[2001:db8::7]:40001")

	ok := []struct {
		name, version string
		in            []byte
		want          netip.AddrPort
	}{
		{"v1 tcp4", "v1", []byte("PROXY TCP4 198.51.100.7 192.0.2.1 40000 25\r\n"), v4},
		{"v1 tcp6", "v1", []byte("PROXY TCP6 2001:db8::7 2001:db8::1 40001 25\r\n"), v6},
		{"v1 unknown", "v1", []byte("PROXY UNKNOWN ffff::1 ffff::2 1 2\r\n"), netip.AddrPort{}},
		{"v2 tcp4", "v2", proxyV2(1, 0x11, v4, nil), v4},
		{"v2 tcp6", "v2", proxyV2(1, 0x21, v6, nil), v6},
		{"v2 tlv", "v2", proxyV2(1, 0x11, v4, []byte{0x20, 0x00, 0x01, 0x01}), v4},
		{"v2 local", "v2", proxyV2(0, 0x11, v4, nil), netip.AddrPort{}},
		{"v2 unspec", "v2", proxyV2(1, 0x00, v4, nil), netip.AddrPort{}},
	}

	for _, c := range ok {
		pc, err := readFrom(t, c.version, append(c.in, "EHLO x\r\n"...))
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}

		if pc.client != c.want {
			t.Errorf("%s: client %v, want %v", c.name, pc.client, c.want)
		}

		if line, _ := bufio.NewReader(pc).ReadString('\n'); line != "EHLO x\r\n" {
			t.Errorf("%s: session read %q", c.name, line)
		}

		if !c.want.IsValid() && pc.RemoteAddr().String() != (&net.TCPAddr{}).String() {
			t.Errorf("%s: remote %v", c.name, pc.RemoteAddr())
		}
	}

	long := append([]byte{}, proxySigV2...)
	long = append(long, 0x21, 0x11, 0x04, 0x01)
	long = append(long, make([]byte, 0x0401)...)

	short := append([]byte{}, proxySigV2...)
	short = append(short, 0x21, 0x11, 0x00, 0x04, 1, 2, 3, 4)

	bad := []struct {
		name, version string
		in            []byte
	}{
		{"v1 missing", "v1", []byte("EHLO client.example\r\n")},
		{"v1 family", "v1", []byte("PROXY UDP4 198.51.100.7 192.0.2.1 1 2\r\n")},
		{"v1 mixed", "v1", []byte("PROXY TCP4 2001:db8::7 192.0.2.1 1 2\r\n")},
		{"v1 family mismatch", "v1", []byte("PROXY TCP4 2001:db8::7 2001:db8::1 1 2\r\n")},
		{"v1 zone", "v1", []byte("PROXY TCP6 2001:db8::7 2001:db8::1%eth0 40000 25\r\n")},
		{"v1 source zone", "v1", []byte("PROXY TCP6 fe80::7%eth0 2001:db8::1 40000 25\r\n")},
		{"v1 port", "v1", []byte("PROXY TCP4 198.51.100.7 192.0.2.1 70000 25\r\n")},
		{"v1 fields", "v1", []byte("PROXY TCP4 198.51.100.7 192.0.2.1 1\r\n")},
		{"v1 too long", "v1", []byte("PROXY UNKNOWN " + strings.Repeat("1", 100) + "\r\n")},
		{"v2 to v1", "v1", proxyV2(1, 0x11, v4, nil)},
		{"v1 to v2", "v2", []byte("PROXY TCP4 198.51.100.7 192.0.2.1 40000 25\r\n")},
		{"v2 version", "v2", append(append([]byte{}, proxySigV2...), 0x11, 0x11, 0, 12, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12)},
		{"v2 tcp4 short", "v2", short},
		{"v2 tcp6 short", "v2", append(append([]byte{}, proxySigV2...), 0x21, 0x21, 0x00, 0x0c, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12)},
		{"v2 command", "v2", proxyV2(2, 0x11, v4, nil)},
		{"v2 udp", "v2", proxyV2(1, 0x12, v4, make([]byte, 12))},
		{"v2 short", "v2", proxyV2(1, 0x11, v4, nil)[:20]},
		{"v2 oversized", "v2", long},
	}

	for _, c := range bad {
		if _, err := readFrom(t, c.version, c.in); err == nil {
			t.Errorf("%s: accepted", c.name)
		}
	}
}

// TestProxyTimeout: a peer that sends no header in time is dropped.
func TestProxyTimeout(t *testing.T) {
	a, b := net.Pipe()
	defer func() { _ = a.Close(); _ = b.Close() }()

	start := time.Now()
	if _, err := readProxy(context.Background(), a, "v2", 100*time.Millisecond); err == nil || time.Since(start) > 2*time.Second {
		t.Fatalf("err %v after %v", err, time.Since(start))
	}
}

// proxyListener makes the test listener expect a PROXY v2 header from
// trusted.
func proxyListener(trusted string) func(*config.Instance) {
	return func(ic *config.Instance) {
		l := ic.Listeners["mx"]
		l.ProxyProtocol = config.ProxyProtocol{Version: "v2", TrustedPeers: []string{trusted}, HeaderTimeout: config.Duration(time.Second)}
		ic.Listeners["mx"] = l
	}
}

// greeting connects, sends pre and returns the first line, or "" when the
// server closed without one.
func greeting(t *testing.T, addr string, pre []byte) string {
	t.Helper()

	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}

	defer func() { _ = c.Close() }()

	_ = c.SetDeadline(time.Now().Add(10 * time.Second))

	if len(pre) > 0 {
		if _, err := c.Write(pre); err != nil {
			t.Fatal(err)
		}
	}

	line, err := bufio.NewReader(c).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) && !isReset(err) {
		t.Fatal(err)
	}

	return line
}

func isReset(err error) bool {
	return strings.Contains(err.Error(), "connection reset")
}

// TestProxyListener (ARCHITECTURE "Optional PROXY protocol per
// listener"): a trusted proxy's header names the client, which
// client_ip_in rules see while peer_ip_in still sees the proxy; a
// missing header or an untrusted peer closes the connection before any
// SMTP reply, and a LOCAL header carries no client identity.
func TestProxyListener(t *testing.T) {
	client := netip.MustParseAddrPort("198.51.100.7:40000")

	addrs, _ := pipelineWith(t, func(ic *config.Instance) {
		proxyListener("127.0.0.0/8")(ic)
		ic.ConnectRules = []config.StageRule{
			{ID: "client", When: config.StageCondition{ClientIPs: []string{"198.51.100.0/24"}, PeerIPs: []string{"127.0.0.0/8"}, AcceptedRcptGT: -1}, Action: "reject"},
			{ID: "noclient", When: config.StageCondition{ClientIPs: []string{"127.0.0.0/8"}, AcceptedRcptGT: -1}, Action: "defer"},
		}
	}, nil)

	if got := greeting(t, addrs["mx"], proxyV2(1, 0x11, client, nil)); !strings.HasPrefix(got, "554 ") {
		t.Fatalf("proxied client: %q", got)
	}

	// Another client of the same proxy is not refused, and the proxy's
	// own address is not the client.
	other := netip.MustParseAddrPort("203.0.113.9:1")
	if got := greeting(t, addrs["mx"], proxyV2(1, 0x11, other, nil)); !strings.HasPrefix(got, "220 ") {
		t.Fatalf("other client: %q", got)
	}

	// LOCAL names no client: neither the proxy's network nor any client
	// rule applies.
	if got := greeting(t, addrs["mx"], proxyV2(0, 0x00, client, nil)); !strings.HasPrefix(got, "220 ") {
		t.Fatalf("local: %q", got)
	}

	if got := greeting(t, addrs["mx"], []byte("EHLO client.example\r\n")); got != "" {
		t.Fatalf("missing header answered %q", got)
	}

	untrusted, _ := pipelineWith(t, proxyListener("10.0.0.0/8"), nil)
	if got := greeting(t, untrusted["mx"], proxyV2(1, 0x11, client, nil)); got != "" {
		t.Fatalf("untrusted peer answered %q", got)
	}
}

// TestProxySession: a full transaction through a proxied session.
func TestProxySession(t *testing.T) {
	addrs, st := pipelineWith(t, proxyListener("127.0.0.1/32"), nil)

	c, err := net.Dial("tcp", addrs["mx"])
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = c.Close() })

	_ = c.SetDeadline(time.Now().Add(20 * time.Second))

	// The header and the first command arrive in one segment.
	if _, err := c.Write(append(proxyV2(1, 0x21, netip.MustParseAddrPort("[2001:db8::7]:1"), nil), "NOOP\r\n"...)); err != nil {
		t.Fatal(err)
	}

	s := &smtpClient{t: t, c: c, r: bufio.NewReader(c)}
	expect(t, s.reply(), "220 ")
	expect(t, s.reply(), "250 ")
	expect(t, s.cmd("EHLO client.example.test"), "250 ")
	expect(t, s.cmd("MAIL FROM:<sender@example.org>"), "250 ")
	expect(t, s.cmd("RCPT TO:<user@example.test>"), "250 ")
	expect(t, s.cmd("DATA"), "354 ")

	got := s.cmd(content + ".")
	expect(t, got, "250 2.0.0 Queued as ")

	qid := strings.TrimPrefix(got, "250 2.0.0 Queued as ")
	if b := readStored(t, st, qid); !strings.HasPrefix(b, "Received: from client.example.test ([IPv6:2001:db8::7])") {
		t.Fatalf("trace field: %q", strings.SplitN(b, "\r\n", 2)[0])
	}
}

// TestProxyLuaEndpoints (ARCHITECTURE "Common fields and types"): Lua
// sees the socket peer as peer and the header's client as client with
// provenance proxy; a LOCAL header leaves only the peer.
func TestProxyLuaEndpoints(t *testing.T) {
	proxy, client := netip.MustParseAddr("10.20.0.5"), netip.MustParseAddr("198.51.100.7")

	f := stageFacts{sessionFacts: sessionFacts{client: client, peer: proxy, proxied: true}}
	if p := luaSessionField("peer", f).(map[string]any); p["ip"] != "10.20.0.5" || p["provenance"] != "socket" {
		t.Fatalf("peer %v", p)
	}

	if c := luaSessionField("client", f).(map[string]any); c["ip"] != "198.51.100.7" || c["provenance"] != "proxy" {
		t.Fatalf("client %v", c)
	}

	local := stageFacts{sessionFacts: sessionFacts{peer: proxy, proxied: true}}
	if luaSessionField("client", local) != nil || luaSessionField("peer", local).(map[string]any)["ip"] != "10.20.0.5" {
		t.Fatal("LOCAL session endpoints")
	}

	delegated := stageFacts{sessionFacts: sessionFacts{client: client, peer: proxy, delegated: true}}
	if luaSessionField("client", delegated).(map[string]any)["provenance"] != "xclient" || luaSessionField("peer", delegated).(map[string]any)["ip"] != "10.20.0.5" {
		t.Fatal("XCLIENT session endpoints")
	}

	direct := stageFacts{sessionFacts: sessionFacts{client: client}}
	if luaSessionField("peer", direct).(map[string]any)["ip"] != "198.51.100.7" || luaSessionField("client", direct).(map[string]any)["provenance"] != "socket" {
		t.Fatal("direct session endpoints")
	}
}

// TestProxyBusy: a PROXY listener over its limit closes the connection
// without a 421, which would precede a validated header.
func TestProxyBusy(t *testing.T) {
	addrs, _ := pipelineWith(t, func(ic *config.Instance) {
		proxyListener("127.0.0.0/8")(ic)

		l := ic.Listeners["mx"]
		l.MaxConnections = 1
		ic.Listeners["mx"] = l
	}, nil)

	held, err := net.Dial("tcp", addrs["mx"])
	if err != nil {
		t.Fatal(err)
	}

	defer func() { _ = held.Close() }()

	_ = held.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := held.Write(proxyV2(1, 0x11, netip.MustParseAddrPort("198.51.100.7:1"), nil)); err != nil {
		t.Fatal(err)
	}

	if line, _ := bufio.NewReader(held).ReadString('\n'); !strings.HasPrefix(line, "220 ") {
		t.Fatalf("held: %q", line)
	}

	if got := greeting(t, addrs["mx"], nil); got != "" {
		t.Fatalf("over the limit answered %q", got)
	}
}

// TestProxyRefusalReasons: refusals count by reason.
func TestProxyRefusalReasons(t *testing.T) {
	reg := metrics.New(0)
	tel := NewTelemetry(reg)

	tel.proxyRefused("In", proxyReason(errUntrustedProxy))
	tel.proxyRefused("In", proxyReason(errProxyHeader))
	tel.proxyRefused("In", "busy")

	var b bytes.Buffer
	if err := reg.WriteText(&b); err != nil {
		t.Fatal(err)
	}

	for _, r := range []string{"untrusted", "header", "busy"} {
		if l := `switchpost_proxy_refusals_total{listener="in",reason="` + r + `"} 1`; !strings.Contains(b.String(), l+"\n") {
			t.Errorf("missing %s", l)
		}
	}
}

// TestProxyShutdown: a pending header read ends when the role stops,
// not at its header timeout.
func TestProxyShutdown(t *testing.T) {
	a, b := net.Pipe()
	defer func() { _ = b.Close() }()

	ctx, cancel := context.WithCancel(context.Background())
	r := &role{o: RoleOptions{Log: slog.New(slog.DiscardHandler)}}
	l := &listener{name: "mx", cfg: config.Listener{ProxyProtocol: config.ProxyProtocol{Version: "v2", TrustedPeers: []string{"0.0.0.0/0", "::/0"}, HeaderTimeout: config.Duration(30 * time.Second)}}}

	done := make(chan bool, 1)

	go func() {
		_, _, ok := r.unwrap(ctx, l, tcpLike{a}, "s")
		done <- ok
	}()

	time.Sleep(50 * time.Millisecond)
	cancel()

	// A context already done when the read starts also ends it.
	c, d := net.Pipe()
	defer func() { _ = c.Close(); _ = d.Close() }()

	start := time.Now()
	if _, err := readProxy(ctx, c, "v2", 30*time.Second); err == nil || time.Since(start) > 5*time.Second {
		t.Fatalf("cancelled read: %v after %v", err, time.Since(start))
	}

	select {
	case ok := <-done:
		if ok {
			t.Fatal("header read succeeded")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("header read outlived shutdown")
	}
}

// tcpLike is a pipe end with a TCP remote address.
type tcpLike struct{ net.Conn }

func (tcpLike) RemoteAddr() net.Addr { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1} }

const luaProxyPolicy = `
local p = { inbound = {} }

function p.inbound.connect(ctx, params)
  if ctx.client and ctx.client.provenance == "proxy" and ctx.peer.ip == "127.0.0.1" and ctx.client.ip == "198.51.100.7" then
    return { action = "reject", reply_key = "connect.denied", reason = "blocked" }
  end
  return { action = "continue", reason = "ok" }
end

return p
`

// TestProxyLuaSession: a Lua connect entry on a PROXY listener sees the
// proxy as peer and the header's client with provenance proxy.
func TestProxyLuaSession(t *testing.T) {
	mutate := luaInstance(t, luaProxyPolicy)
	addrs, _ := pipelineWith(t, func(ic *config.Instance) {
		mutate(ic)
		proxyListener("127.0.0.0/8")(ic)

		ic.LuaBindings = map[string]config.LuaBinding{"connect": {
			APIVersion: 1, Language: "lua51", File: "policy.lua", Stage: "inbound.connect", Mode: "enforce", OnError: "defer",
			Read: []string{"peer", "client"}, Actions: []string{"reject"}, ReplyKeys: []string{"connect.denied"}, ReasonKeys: []string{"blocked", "ok"},
			Budget: config.LuaBindingBudget{MaxLookups: -1},
		}}
		ic.RcptRules = slices.DeleteFunc(ic.RcptRules, func(r config.RcptRule) bool { return r.LuaRef != "" })
		ic.EndOfMessageRules = nil
		ic.ConnectRules = []config.StageRule{{ID: "lua", Mode: "enforce", When: config.StageCondition{AcceptedRcptGT: -1}, LuaRef: "connect"}}
	}, nil)

	if got := greeting(t, addrs["mx"], proxyV2(1, 0x11, netip.MustParseAddrPort("198.51.100.7:1"), nil)); !strings.HasPrefix(got, "554 ") {
		t.Fatalf("proxied client: %q", got)
	}

	if got := greeting(t, addrs["mx"], proxyV2(1, 0x11, netip.MustParseAddrPort("203.0.113.9:1"), nil)); !strings.HasPrefix(got, "220 ") {
		t.Fatalf("other client: %q", got)
	}
}
