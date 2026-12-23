package receive

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// The PROXY protocol, versions 1 and 2 (HAProxy, "The PROXY protocol",
// sections 2.1 and 2.2). A listener expects exactly one header of its
// configured version from a trusted peer before anything else; a
// missing, invalid or untrusted header closes the connection without an
// SMTP reply and never falls back to direct operation.

// proxySigV2 starts every version 2 header (section 2.2).
var proxySigV2 = []byte{0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A}

const (
	// proxyMaxV1 is the longest version 1 line, CRLF included (2.1).
	proxyMaxV1 = 107
	// proxyMaxV2 bounds the address and TLV part of a version 2 header;
	// TLVs are read and ignored.
	proxyMaxV2 = 1024
)

var errProxyHeader = errors.New("invalid PROXY header")

// proxyHeader is what a header says: the client's address, or none for
// a version 2 LOCAL command or a version 1 UNKNOWN line, which carry no
// client identity.
type proxyHeader struct {
	client netip.AddrPort
}

// proxiedConn is a connection after its PROXY header: RemoteAddr is the
// client the header names, Peer the proxy that connected. Bytes the
// header's reader buffered beyond the header are read first.
type proxiedConn struct {
	net.Conn

	r      io.Reader
	client netip.AddrPort
}

func (c *proxiedConn) Read(b []byte) (int, error) { return c.r.Read(b) }

// hookProxy describes the header to MTA hooks. One without a client conveyed
// nothing.
func (c *proxiedConn) hookProxy(version string) hookProxy {
	p := hookProxy{protocol: "proxy-" + version}

	if ap, err := netip.ParseAddrPort(c.Conn.RemoteAddr().String()); err == nil {
		p.port = ap.Port()
	}

	if c.client.IsValid() {
		p.overridden = []string{"/session/client/ip", "/session/client/port"}
	}

	return p
}

// RemoteAddr is the client the header names; without one an empty
// address that matches no prefix, so relay rights of the proxy network
// never apply to it.
func (c *proxiedConn) RemoteAddr() net.Addr { return net.TCPAddrFromAddrPort(c.client) }

// readProxy reads the PROXY header of version (v1 or v2) from c within
// timeout and returns the connection to serve. The peer must already be
// trusted.
func readProxy(ctx context.Context, c net.Conn, version string, timeout time.Duration) (*proxiedConn, error) {
	if err := c.SetReadDeadline(time.Now().Add(timeout)); err != nil {
		return nil, err
	}

	// Shutdown ends the read at once; installed after the deadline, so
	// the deadline cannot overwrite it.
	stop := context.AfterFunc(ctx, func() { _ = c.SetReadDeadline(time.Now()) })
	defer stop()

	// What the reader buffers beyond the header is the client's first
	// data: the connection reads it first.
	br := bufio.NewReaderSize(c, proxyMaxV1+16)

	var (
		h   proxyHeader
		err error
	)

	switch version {
	case "v1":
		h, err = readProxyV1(br)
	case "v2":
		h, err = readProxyV2(br)
	default:
		err = fmt.Errorf("PROXY version %q", version)
	}

	if err != nil {
		return nil, err
	}

	if err := c.SetReadDeadline(time.Time{}); err != nil {
		return nil, err
	}

	return &proxiedConn{Conn: c, r: br, client: h.client}, nil
}

func readProxyV1(br *bufio.Reader) (proxyHeader, error) {
	var line []byte

	for len(line) < proxyMaxV1 {
		b, err := br.ReadByte()
		if err != nil {
			return proxyHeader{}, err
		}

		line = append(line, b)
		if bytes.HasSuffix(line, []byte("\r\n")) {
			return parseProxyV1(string(line[:len(line)-2]))
		}
	}

	return proxyHeader{}, errProxyHeader
}

// parseProxyV1 parses "PROXY TCP4|TCP6 src dst sport dport" or
// "PROXY UNKNOWN ..." (2.1).
func parseProxyV1(line string) (proxyHeader, error) {
	f := strings.Split(line, " ")
	if len(f) < 2 || f[0] != "PROXY" {
		return proxyHeader{}, errProxyHeader
	}

	if f[1] == "UNKNOWN" {
		return proxyHeader{}, nil
	}

	if len(f) != 6 || (f[1] != "TCP4" && f[1] != "TCP6") {
		return proxyHeader{}, errProxyHeader
	}

	src, err1 := netip.ParseAddr(f[2])
	dst, err2 := netip.ParseAddr(f[3])
	sport, err3 := strconv.ParseUint(f[4], 10, 16)
	_, err4 := strconv.ParseUint(f[5], 10, 16)

	if err := errors.Join(err1, err2, err3, err4); err != nil || src.Is4() != (f[1] == "TCP4") || dst.Is4() != src.Is4() || src.Zone() != "" || dst.Zone() != "" {
		return proxyHeader{}, errProxyHeader
	}

	return proxyHeader{client: netip.AddrPortFrom(src, uint16(sport))}, nil
}

func readProxyV2(br *bufio.Reader) (proxyHeader, error) {
	var fixed [16]byte
	if _, err := io.ReadFull(br, fixed[:]); err != nil {
		return proxyHeader{}, err
	}

	if !bytes.Equal(fixed[:12], proxySigV2) || fixed[12]>>4 != 2 {
		return proxyHeader{}, errProxyHeader
	}

	n := int(binary.BigEndian.Uint16(fixed[14:16]))
	if n > proxyMaxV2 {
		return proxyHeader{}, errProxyHeader
	}

	body := make([]byte, n)
	if _, err := io.ReadFull(br, body); err != nil {
		return proxyHeader{}, err
	}

	switch fixed[12] & 0x0F {
	case 0x0: // LOCAL: the proxy's own connection, no client
		return proxyHeader{}, nil
	case 0x1: // PROXY
	default:
		return proxyHeader{}, errProxyHeader
	}

	switch fixed[13] {
	case 0x11: // TCP over IPv4
		if n < 12 {
			return proxyHeader{}, errProxyHeader
		}

		src := netip.AddrFrom4([4]byte(body[0:4]))

		return proxyHeader{client: netip.AddrPortFrom(src, binary.BigEndian.Uint16(body[8:10]))}, nil
	case 0x21: // TCP over IPv6
		if n < 36 {
			return proxyHeader{}, errProxyHeader
		}

		src := netip.AddrFrom16([16]byte(body[0:16])).Unmap()

		return proxyHeader{client: netip.AddrPortFrom(src, binary.BigEndian.Uint16(body[32:34]))}, nil
	case 0x00: // UNSPEC: no address information
		return proxyHeader{}, nil
	}

	// UDP and Unix sockets name no SMTP client.
	return proxyHeader{}, errProxyHeader
}
