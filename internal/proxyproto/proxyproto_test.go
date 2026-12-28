package proxyproto

import (
	"bufio"
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// headerV2 builds a version 2 header: command 1 (PROXY) or 0 (LOCAL),
// family 0x11, 0x21 or 0x00, with tail appended to the address block.
func headerV2(cmd, fam byte, src netip.AddrPort, tail []byte) []byte {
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

	h := append([]byte{}, SigV2...)
	h = append(h, 0x20|cmd, fam)
	h = binary.BigEndian.AppendUint16(h, uint16(len(addr)))

	return append(h, addr...)
}

// readFrom runs Read on the server side of a pipe fed with in.
func readFrom(t *testing.T, version string, in []byte) (*Conn, error) {
	t.Helper()

	a, b := net.Pipe()

	t.Cleanup(func() { _ = a.Close(); _ = b.Close() })

	go func() { _, _ = b.Write(in) }()

	return Read(context.Background(), a, version, time.Second)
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
		{"v2 tcp4", "v2", headerV2(1, 0x11, v4, nil), v4},
		{"v2 tcp6", "v2", headerV2(1, 0x21, v6, nil), v6},
		{"v2 tlv", "v2", headerV2(1, 0x11, v4, []byte{0x20, 0x00, 0x01, 0x01}), v4},
		{"v2 local", "v2", headerV2(0, 0x11, v4, nil), netip.AddrPort{}},
		{"v2 unspec", "v2", headerV2(1, 0x00, v4, nil), netip.AddrPort{}},
	}

	for _, c := range ok {
		pc, err := readFrom(t, c.version, append(c.in, "EHLO x\r\n"...))
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}

		if pc.Client != c.want {
			t.Errorf("%s: client %v, want %v", c.name, pc.Client, c.want)
		}

		if line, _ := bufio.NewReader(pc).ReadString('\n'); line != "EHLO x\r\n" {
			t.Errorf("%s: session read %q", c.name, line)
		}

		if !c.want.IsValid() && pc.RemoteAddr().String() != (&net.TCPAddr{}).String() {
			t.Errorf("%s: remote %v", c.name, pc.RemoteAddr())
		}
	}

	long := append([]byte{}, SigV2...)
	long = append(long, 0x21, 0x11, 0x04, 0x01)
	long = append(long, make([]byte, 0x0401)...)

	short := append([]byte{}, SigV2...)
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
		{"v2 to v1", "v1", headerV2(1, 0x11, v4, nil)},
		{"v1 to v2", "v2", []byte("PROXY TCP4 198.51.100.7 192.0.2.1 40000 25\r\n")},
		{"v2 version", "v2", append(append([]byte{}, SigV2...), 0x11, 0x11, 0, 12, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12)},
		{"v2 tcp4 short", "v2", short},
		{"v2 tcp6 short", "v2", append(append([]byte{}, SigV2...), 0x21, 0x21, 0x00, 0x0c, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12)},
		{"v2 command", "v2", headerV2(2, 0x11, v4, nil)},
		{"v2 udp", "v2", headerV2(1, 0x12, v4, make([]byte, 12))},
		{"v2 short", "v2", headerV2(1, 0x11, v4, nil)[:20]},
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
	if _, err := Read(context.Background(), a, "v2", 100*time.Millisecond); err == nil || time.Since(start) > 2*time.Second {
		t.Fatalf("err %v after %v", err, time.Since(start))
	}
}
