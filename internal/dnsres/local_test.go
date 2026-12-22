package dnsres

import (
	"errors"
	"net"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/croessner/switchpost/internal/dnssec"
)

// TestLocalValidator (M12.3): with trust anchors the resolver asks for
// signatures (DO, CD) and takes nobody's word: an unsigned answer with the AD
// bit is bogus, and a server without an answer leaves the finding open.
func TestLocalValidator(t *testing.T) {
	c, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	defer func() { _ = c.Close() }()

	rcode := make(chan dnsmessage.RCode, 10)

	go serveUnsigned(c, rcode)

	r, err := New(Profile{Servers: []string{c.LocalAddr().String()}, Transport: TransportUDP, Attempts: 1, Timeout: 2 * time.Second, Anchors: dnssec.RootAnchors(), CacheEntries: 10, CacheTTL: time.Hour})
	if err != nil {
		t.Fatal(err)
	}

	for range 2 {
		if a, err := r.Query(t.Context(), "www.example.test", dnsmessage.TypeA); err != nil || a.Status != Bogus || len(a.Answers) != 0 {
			t.Errorf("an unsigned answer: %+v %v", a, err)
		}
	}

	rcode <- dnsmessage.RCodeRefused

	if a, err := r.Query(t.Context(), "www.example.test", dnsmessage.TypeA); !errors.Is(err, ErrIndeterminate) || a.Status != Indeterminate {
		t.Errorf("a refusal: %+v %v", a, err)
	}
}

// serveUnsigned answers questions with DO and CD without a signature.
func serveUnsigned(c net.PacketConn, rcode <-chan dnsmessage.RCode) {
	buf := make([]byte, 2048)

	for {
		n, from, err := c.ReadFrom(buf)
		if err != nil {
			return
		}

		var m dnsmessage.Message
		if m.Unpack(buf[:n]) != nil || !m.CheckingDisabled || len(m.Additionals) != 1 || !m.Additionals[0].Header.DNSSECAllowed() {
			continue // no answer: the test fails by its time
		}

		m.Response, m.RecursionAvailable, m.AuthenticData, m.Additionals = true, true, true, nil

		select {
		case m.RCode = <-rcode:
		default:
		}

		if m.Questions[0].Type == dnsmessage.TypeA {
			m.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: m.Questions[0].Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60}, Body: &dnsmessage.AResource{A: [4]byte{192, 0, 2, 1}}}}
		}

		if out, err := m.Pack(); err == nil {
			_, _ = c.WriteTo(out, from)
		}
	}
}
