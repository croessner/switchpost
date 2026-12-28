// Package proxyproto reads the PROXY protocol, versions 1 and 2 (HAProxy, "The
// PROXY protocol", sections 2.1 and 2.2). A listener expects exactly one header
// of its configured version from a trusted peer before anything else; a
// missing, invalid or untrusted header closes the connection without a reply
// and never falls back to direct operation.
package proxyproto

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

// SigV2 starts every version 2 header (section 2.2).
var SigV2 = []byte{0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A}

const (
	// maxV1 is the longest version 1 line, CRLF included (2.1).
	maxV1 = 107
	// maxV2 bounds the address and TLV part of a version 2 header;
	// TLVs are read and ignored.
	maxV2 = 1024
)

// ErrHeader is a missing or invalid header.
var ErrHeader = errors.New("invalid PROXY header")

// Conn is a connection after its PROXY header: RemoteAddr is the client the
// header names, the embedded Conn's the proxy that connected. Bytes the
// header's reader buffered beyond the header are read first.
type Conn struct {
	net.Conn

	r io.Reader
	// Client is the client's address: none for a version 2 LOCAL command or a
	// version 1 UNKNOWN line, which carry no client identity.
	Client netip.AddrPort
}

// Read implements net.Conn.
func (c *Conn) Read(b []byte) (int, error) { return c.r.Read(b) }

// RemoteAddr is the client the header names; without one an empty
// address that matches no prefix, so relay rights of the proxy network
// never apply to it.
func (c *Conn) RemoteAddr() net.Addr { return net.TCPAddrFromAddrPort(c.Client) }

// Read reads the PROXY header of version (v1 or v2) from c within
// timeout and returns the connection to serve. The peer must already be
// trusted.
func Read(ctx context.Context, c net.Conn, version string, timeout time.Duration) (*Conn, error) {
	if err := c.SetReadDeadline(time.Now().Add(timeout)); err != nil {
		return nil, err
	}

	// Shutdown ends the read at once; installed after the deadline, so
	// the deadline cannot overwrite it.
	stop := context.AfterFunc(ctx, func() { _ = c.SetReadDeadline(time.Now()) })
	defer stop()

	// What the reader buffers beyond the header is the client's first
	// data: the connection reads it first.
	br := bufio.NewReaderSize(c, maxV1+16)

	var (
		h   netip.AddrPort
		err error
	)

	switch version {
	case "v1":
		h, err = readV1(br)
	case "v2":
		h, err = readV2(br)
	default:
		err = fmt.Errorf("PROXY version %q", version)
	}

	if err != nil {
		return nil, err
	}

	if err := c.SetReadDeadline(time.Time{}); err != nil {
		return nil, err
	}

	return &Conn{Conn: c, r: br, Client: h}, nil
}

func readV1(br *bufio.Reader) (netip.AddrPort, error) {
	var line []byte

	for len(line) < maxV1 {
		b, err := br.ReadByte()
		if err != nil {
			return netip.AddrPort{}, err
		}

		line = append(line, b)
		if bytes.HasSuffix(line, []byte("\r\n")) {
			return parseV1(string(line[:len(line)-2]))
		}
	}

	return netip.AddrPort{}, ErrHeader
}

// parseV1 parses "PROXY TCP4|TCP6 src dst sport dport" or
// "PROXY UNKNOWN ..." (2.1).
func parseV1(line string) (netip.AddrPort, error) {
	f := strings.Split(line, " ")
	if len(f) < 2 || f[0] != "PROXY" {
		return netip.AddrPort{}, ErrHeader
	}

	if f[1] == "UNKNOWN" {
		return netip.AddrPort{}, nil
	}

	if len(f) != 6 || (f[1] != "TCP4" && f[1] != "TCP6") {
		return netip.AddrPort{}, ErrHeader
	}

	src, err1 := netip.ParseAddr(f[2])
	dst, err2 := netip.ParseAddr(f[3])
	sport, err3 := strconv.ParseUint(f[4], 10, 16)
	_, err4 := strconv.ParseUint(f[5], 10, 16)

	if err := errors.Join(err1, err2, err3, err4); err != nil || src.Is4() != (f[1] == "TCP4") || dst.Is4() != src.Is4() || src.Zone() != "" || dst.Zone() != "" {
		return netip.AddrPort{}, ErrHeader
	}

	return netip.AddrPortFrom(src, uint16(sport)), nil
}

func readV2(br *bufio.Reader) (netip.AddrPort, error) {
	var fixed [16]byte
	if _, err := io.ReadFull(br, fixed[:]); err != nil {
		return netip.AddrPort{}, err
	}

	if !bytes.Equal(fixed[:12], SigV2) || fixed[12]>>4 != 2 {
		return netip.AddrPort{}, ErrHeader
	}

	n := int(binary.BigEndian.Uint16(fixed[14:16]))
	if n > maxV2 {
		return netip.AddrPort{}, ErrHeader
	}

	body := make([]byte, n)
	if _, err := io.ReadFull(br, body); err != nil {
		return netip.AddrPort{}, err
	}

	switch fixed[12] & 0x0F {
	case 0x0: // LOCAL: the proxy's own connection, no client
		return netip.AddrPort{}, nil
	case 0x1: // PROXY
	default:
		return netip.AddrPort{}, ErrHeader
	}

	switch fixed[13] {
	case 0x11: // TCP over IPv4
		if n < 12 {
			return netip.AddrPort{}, ErrHeader
		}

		src := netip.AddrFrom4([4]byte(body[0:4]))

		return netip.AddrPortFrom(src, binary.BigEndian.Uint16(body[8:10])), nil
	case 0x21: // TCP over IPv6
		if n < 36 {
			return netip.AddrPort{}, ErrHeader
		}

		src := netip.AddrFrom16([16]byte(body[0:16])).Unmap()

		return netip.AddrPortFrom(src, binary.BigEndian.Uint16(body[32:34])), nil
	case 0x00: // UNSPEC: no address information
		return netip.AddrPort{}, nil
	}

	// UDP and Unix sockets name no SMTP client.
	return netip.AddrPort{}, ErrHeader
}
