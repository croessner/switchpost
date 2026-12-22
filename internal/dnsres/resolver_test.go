package dnsres

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/croessner/switchpost/internal/testpki"
)

// reply describes what the test server answers to one question.
type answerSpec struct {
	rcode    dnsmessage.RCode
	ad       bool
	ede      uint16 // Extended DNS Error code, 0 for none
	answers  []dnsmessage.Resource
	truncate bool // over UDP: an empty answer with TC set
	silent   bool // no answer at all
	spoof    bool // over UDP: a datagram with a wrong ID first
	noRA     bool // a referral from a server that does not recurse
	ext      int  // an extended RCODE in the OPT record
	tcStream bool // TC set also over TCP
}

// dnsServer is a controlled resolver on loopback that serves UDP and TCP
// on one port, and TLS on another.
type dnsServer struct {
	addr, tlsAddr string
	handle        func(q dnsmessage.Question, overTCP bool) answerSpec
	queries       atomic.Int64
}

func startDNS(t *testing.T, handle func(q dnsmessage.Question, overTCP bool) answerSpec, leaf *testpki.Leaf) *dnsServer {
	t.Helper()

	s := &dnsServer{handle: handle}

	var (
		pc net.PacketConn
		ln net.Listener
	)

	for range 20 {
		var err error

		pc, err = net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}

		ln, err = net.Listen("tcp", pc.LocalAddr().String())
		if err == nil {
			break
		}

		_ = pc.Close()
		pc = nil
	}

	if pc == nil {
		t.Fatal("no common UDP and TCP port")
	}

	s.addr = pc.LocalAddr().String()

	t.Cleanup(func() { _ = pc.Close(); _ = ln.Close() })

	go s.serveUDP(pc)
	go s.serveTCP(ln)

	if leaf != nil {
		tl, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{leaf.Cert}, MinVersion: tls.VersionTLS12})
		if err != nil {
			t.Fatal(err)
		}

		s.tlsAddr = tl.Addr().String()

		t.Cleanup(func() { _ = tl.Close() })

		go s.serveTCP(tl)
	}

	return s
}

func (s *dnsServer) serveUDP(pc net.PacketConn) {
	buf := make([]byte, 65535)

	for {
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}

		var m dnsmessage.Message
		if m.Unpack(buf[:n]) != nil || len(m.Questions) != 1 {
			continue
		}

		s.queries.Add(1)

		spec := s.handle(m.Questions[0], false)
		if spec.silent {
			continue
		}

		if spec.spoof {
			bad := m
			bad.ID++
			_, _ = pc.WriteTo(build(bad, answerSpec{rcode: dnsmessage.RCodeNameError, ad: true}), from)
		}

		if spec.truncate {
			spec = answerSpec{truncate: true}
		}

		_, _ = pc.WriteTo(build(m, spec), from)
	}
}

func (s *dnsServer) serveTCP(ln net.Listener) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}

		go func() {
			defer c.Close()

			var size [2]byte
			if _, err := io.ReadFull(c, size[:]); err != nil {
				return
			}

			buf := make([]byte, binary.BigEndian.Uint16(size[:]))
			if _, err := io.ReadFull(c, buf); err != nil {
				return
			}

			var m dnsmessage.Message
			if m.Unpack(buf) != nil || len(m.Questions) != 1 {
				return
			}

			s.queries.Add(1)

			spec := s.handle(m.Questions[0], true)

			spec.truncate = false // over a stream only tcStream truncates
			if spec.silent {
				time.Sleep(2 * time.Second)

				return
			}

			out := build(m, spec)
			_, _ = c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(out))), out...))
		}()
	}
}

func build(q dnsmessage.Message, spec answerSpec) []byte {
	m := dnsmessage.Message{
		Header: dnsmessage.Header{
			ID: q.ID, Response: true, RecursionDesired: true,
			RCode: spec.rcode, AuthenticData: spec.ad, Truncated: spec.truncate || spec.tcStream, RecursionAvailable: !spec.noRA,
		},
		Questions: q.Questions,
		Answers:   spec.answers,
	}

	if spec.ext != 0 {
		var rh dnsmessage.ResourceHeader

		_ = rh.SetEDNS0(1232, dnsmessage.RCode(spec.ext), false)
		m.RCode = dnsmessage.RCode(spec.ext & 0xF)
		m.Additionals = []dnsmessage.Resource{{Header: rh, Body: &dnsmessage.OPTResource{}}}
	}

	if spec.ede != 0 {
		var rh dnsmessage.ResourceHeader

		_ = rh.SetEDNS0(1232, dnsmessage.RCodeSuccess, false)
		m.Additionals = []dnsmessage.Resource{{Header: rh, Body: &dnsmessage.OPTResource{Options: []dnsmessage.Option{{Code: 15, Data: binary.BigEndian.AppendUint16(nil, spec.ede)}}}}}
	}

	out, err := m.Pack()
	if err != nil {
		panic(err)
	}

	return out
}

func name(s string) dnsmessage.Name { return dnsmessage.MustNewName(s) }

func rr(owner string, body dnsmessage.ResourceBody) dnsmessage.Resource {
	return dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: name(owner), Class: dnsmessage.ClassINET, TTL: 300}, Body: body}
}

func mxrr(owner string, pref uint16, host string) dnsmessage.Resource {
	return rr(owner, &dnsmessage.MXResource{Pref: pref, MX: name(host)})
}

func udpResolver(t *testing.T, s *dnsServer, attempts int, timeout time.Duration) *Resolver {
	t.Helper()

	r, err := New(Profile{Servers: []string{s.addr}, Transport: TransportUDP, Attempts: attempts, Timeout: timeout})
	if err != nil {
		t.Fatal(err)
	}

	return r
}

// zone is the controlled test zone, keyed by name and type ("*" for any).
var zoneData = map[string]answerSpec{
	"badvers.test. *":   {ext: 16},
	"referral.test. *":  {noRA: true, ad: true},
	"cut.test. *":       {tcStream: true, ad: true},
	"badsix.test. AAAA": {rcode: dnsmessage.RCodeServerFailure, ede: 6},
	"badsix.test. A":    {ad: true, answers: []dnsmessage.Resource{rr("badsix.test.", &dnsmessage.AResource{A: [4]byte{192, 0, 2, 27}})}},
	"secure.test. MX": {ad: true, answers: []dnsmessage.Resource{
		mxrr("secure.test.", 20, "MX2.secure.test."), mxrr("secure.test.", 10, "mx1.secure.test."), mxrr("secure.test.", 20, "mx3.secure.test."),
	}},
	"plain.test. MX": {answers: []dnsmessage.Resource{mxrr("plain.test.", 10, "mx.plain.test.")}},
	"nomx.test. MX":  {ad: true},
	"null.test. MX":  {ad: true, answers: []dnsmessage.Resource{mxrr("null.test.", 0, ".")}},
	"mixed.test. MX": {answers: []dnsmessage.Resource{mxrr("mixed.test.", 0, "."), mxrr("mixed.test.", 10, "mx.mixed.test.")}},
	"alias.test. MX": {ad: true, answers: []dnsmessage.Resource{
		rr("alias.test.", &dnsmessage.CNAMEResource{CNAME: name("real.test.")}),
		mxrr("real.test.", 5, "mx.real.test."),
		mxrr("other.test.", 1, "mx.other.test."),
	}},
	"bogus.test. *":   {rcode: dnsmessage.RCodeServerFailure, ede: 6},
	"fail.test. *":    {rcode: dnsmessage.RCodeServerFailure},
	"slow.test. *":    {silent: true},
	"big.test. *":     {truncate: true, ad: true, answers: []dnsmessage.Resource{mxrr("big.test.", 10, "mx.big.test.")}},
	"spoof.test. *":   {spoof: true, ad: true, answers: []dnsmessage.Resource{mxrr("spoof.test.", 10, "mx.spoof.test.")}},
	"dual.test. AAAA": {ad: true, answers: []dnsmessage.Resource{rr("dual.test.", &dnsmessage.AAAAResource{AAAA: netip.MustParseAddr("2001:db8::25").As16()})}},
	"dual.test. A":    {ad: true, answers: []dnsmessage.Resource{rr("dual.test.", &dnsmessage.AResource{A: [4]byte{192, 0, 2, 25}})}},
	"half.test. AAAA": {rcode: dnsmessage.RCodeServerFailure},
	"_25._tcp.dane.test. *": {ad: true, answers: []dnsmessage.Resource{
		rr("_25._tcp.dane.test.", &dnsmessage.UnknownResource{Type: 52, Data: []byte{3, 1, 1, 0xaa, 0xbb}}),
		rr("_25._tcp.dane.test.", &dnsmessage.UnknownResource{Type: 52, Data: []byte{2}}),
	}},
	"_25._tcp.open.test. *":  {answers: []dnsmessage.Resource{rr("_25._tcp.open.test.", &dnsmessage.UnknownResource{Type: 52, Data: []byte{3, 1, 1, 1}})}},
	"_25._tcp.empty.test. *": {ad: true},
	"_mta-sts.sts.test. *": {answers: []dnsmessage.Resource{
		rr("_mta-sts.sts.test.", &dnsmessage.TXTResource{TXT: []string{"v=STSv1; ", "id=20261219;"}}),
		rr("_mta-sts.sts.test.", &dnsmessage.TXTResource{TXT: []string{"other"}}),
	}},
	"cn.test. AAAA": {ad: true, answers: []dnsmessage.Resource{rr("cn.test.", &dnsmessage.CNAMEResource{CNAME: name("Target.test.")})}},
	"cn.test. A": {ad: true, answers: []dnsmessage.Resource{
		rr("cn.test.", &dnsmessage.CNAMEResource{CNAME: name("Target.test.")}),
		rr("Target.test.", &dnsmessage.AResource{A: [4]byte{192, 0, 2, 28}}),
	}},
	"half.test. A": {ad: true, answers: []dnsmessage.Resource{rr("half.test.", &dnsmessage.AResource{A: [4]byte{192, 0, 2, 26}})}},
}

func zone(q dnsmessage.Question, _ bool) answerSpec {
	n := q.Name.String()
	if spec, ok := zoneData[n+" "+strings.TrimPrefix(q.Type.String(), "Type")]; ok {
		return spec
	}

	if spec, ok := zoneData[n+" *"]; ok {
		return spec
	}

	return answerSpec{rcode: dnsmessage.RCodeNameError, ad: true}
}

// TestTXT (M3.4 WP-4): each record's strings are joined.
func TestTXT(t *testing.T) {
	s := startDNS(t, zone, nil)
	r := udpResolver(t, s, 2, time.Second)

	if txt, err := r.TXT(t.Context(), "_mta-sts.sts.test"); err != nil || txt.Status != Insecure || !slices.Equal(txt.Records, []string{"v=STSv1; id=20261219;", "other"}) {
		t.Errorf("txt: %+v %v", txt, err)
	}
}

func sameRecord(a, b TLSARecord) bool {
	return a.Usage == b.Usage && a.Selector == b.Selector && a.MatchingType == b.MatchingType && slices.Equal(a.Data, b.Data)
}

// TestTLSA (M3.4 WP-3): records with their fields, a secure denial,
// an insecure answer, a malformed record kept as unusable, bogus and
// failure as errors; Addrs reports the CNAME-expanded name.
func TestTLSA(t *testing.T) {
	s := startDNS(t, zone, nil)
	r := udpResolver(t, s, 2, time.Second)

	got, err := r.TLSA(t.Context(), "_25._tcp.dane.test")
	want := []TLSARecord{{Usage: 3, Selector: 1, MatchingType: 1, Data: []byte{0xaa, 0xbb}}, {Usage: 255}}

	if err != nil || got.Status != Secure || !slices.EqualFunc(got.Records, want, sameRecord) {
		t.Fatalf("records: %+v %v", got, err)
	}

	for name, want := range map[string]Status{"_25._tcp.open.test": Insecure, "_25._tcp.empty.test": Secure, "_25._tcp.none.test": Secure} {
		got, err := r.TLSA(t.Context(), name)
		if err != nil || got.Status != want || (want == Secure && len(got.Records) != 0) {
			t.Errorf("%s: %+v %v", name, got, err)
		}
	}

	for name, want := range map[string]error{"bogus.test": ErrBogus, "fail.test": ErrIndeterminate} {
		if _, err := r.TLSA(t.Context(), name); !errors.Is(err, want) {
			t.Errorf("%s: %v", name, err)
		}
	}

	if a, err := r.Addrs(t.Context(), "cn.test"); err != nil || a.Name != "target.test" {
		t.Errorf("expanded name: %+v %v", a, err)
	}
}

// TestMX (M3.4 WP-1): the MX outcomes are kept apart, and only the
// resolver's AD bit makes an answer secure.
func TestMX(t *testing.T) {
	s := startDNS(t, zone, nil)
	r := udpResolver(t, s, 2, 2*time.Second)
	ctx := t.Context()

	for _, tc := range []struct {
		domain string
		kind   MXKind
		status Status
		hosts  string
	}{
		{"secure.test", MXHosts, Secure, "10 mx1.secure.test,20 mx2.secure.test,20 mx3.secure.test"},
		{"plain.test", MXHosts, Insecure, "10 mx.plain.test"},
		{"nomx.test", MXImplicit, Secure, "0 nomx.test"},
		{"null.test", MXNull, Secure, ""},
		{"mixed.test", MXHosts, Insecure, "10 mx.mixed.test"},
		{"alias.test", MXHosts, Secure, "5 mx.real.test"},
		{"missing.test", MXNoDomain, Secure, ""},
		{"big.test", MXHosts, Secure, "10 mx.big.test"},
		{"spoof.test", MXHosts, Secure, "10 mx.spoof.test"},
	} {
		mx, err := r.MX(ctx, tc.domain)
		if err != nil {
			t.Errorf("%s: %v", tc.domain, err)

			continue
		}

		var hosts []string
		for _, h := range mx.Hosts {
			hosts = append(hosts, strconv.Itoa(int(h.Pref))+" "+h.Host)
		}

		if mx.Kind != tc.kind || mx.Status != tc.status || strings.Join(hosts, ",") != tc.hosts {
			t.Errorf("%s: kind %d status %s hosts %v", tc.domain, mx.Kind, mx.Status, hosts)
		}
	}
}

// TestFailures (M3.4 WP-1): a DNSSEC failure is bogus, a server failure
// without a DNSSEC reason and silence are indeterminate after the
// attempts of the budget, and neither becomes a negative answer.
func TestFailures(t *testing.T) {
	s := startDNS(t, zone, nil)
	r := udpResolver(t, s, 2, 600*time.Millisecond)
	ctx := t.Context()

	if _, err := r.MX(ctx, "bogus.test"); !errors.Is(err, ErrBogus) {
		t.Errorf("bogus: %v", err)
	}

	// Non-answers never read as "no records" (WW2): an
	// extended RCODE, a referral without RA, even with AD, and TC over
	// TCP after a truncated UDP answer.
	for _, d := range []string{"badvers.test", "referral.test", "cut.test"} {
		if mx, err := r.MX(ctx, d); !errors.Is(err, ErrIndeterminate) {
			t.Errorf("%s: %+v %v", d, mx, err)
		}

		if a, err := r.Addrs(ctx, d); !errors.Is(err, ErrIndeterminate) {
			t.Errorf("%s addresses: %+v %v", d, a, err)
		}
	}

	before := s.queries.Load()

	if _, err := r.MX(ctx, "fail.test"); !errors.Is(err, ErrIndeterminate) {
		t.Errorf("servfail: %v", err)
	}

	if n := s.queries.Load() - before; n != 2 {
		t.Errorf("servfail: %d queries, want 2 attempts", n)
	}

	start := time.Now()

	if _, err := r.MX(ctx, "slow.test"); !errors.Is(err, ErrIndeterminate) {
		t.Errorf("timeout: %v", err)
	}

	if d := time.Since(start); d > 900*time.Millisecond {
		t.Errorf("timeout took %v, beyond the 600ms budget", d)
	}

	// Cancelling the caller's context ends a silent attempt at once,
	// here with a budget of ten seconds.
	long := udpResolver(t, s, 2, 10*time.Second)
	cctx, ccancel := context.WithCancel(ctx)

	time.AfterFunc(100*time.Millisecond, ccancel)

	start = time.Now()

	if _, err := long.MX(cctx, "slow.test"); !errors.Is(err, ErrIndeterminate) || time.Since(start) > time.Second {
		t.Errorf("cancel: %v after %v", err, time.Since(start))
	}

	// The caller's deadline bounds both attempts together.
	short, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
	defer cancel()

	start = time.Now()

	if _, err := r.MX(short, "slow.test"); !errors.Is(err, ErrIndeterminate) || time.Since(start) > 400*time.Millisecond {
		t.Errorf("stage deadline: %v after %v", err, time.Since(start))
	}
}

// TestAddrs (M3.4 WP-1): IPv6 before IPv4; one failed family leaves the
// other usable but not secure.
func TestAddrs(t *testing.T) {
	s := startDNS(t, zone, nil)
	r := udpResolver(t, s, 2, time.Second)

	v6, v4 := netip.MustParseAddr("2001:db8::25"), netip.MustParseAddr("192.0.2.25")

	// A failed family does not make the host insecure: the answering
	// family keeps its finding and the failure kind is reported.
	for _, tc := range []struct {
		host    string
		want    Addrs
		wantIPs int
	}{
		{"dual.test", Addrs{IPs: []netip.Addr{v6, v4}, Status: Secure}, 2},
		{"half.test", Addrs{Status: Secure, Partial: true, Failed: Indeterminate}, 1},
		{"badsix.test", Addrs{Status: Secure, Partial: true, Failed: Bogus}, 1},
		{"nothing.test", Addrs{Status: Secure}, 0},
	} {
		a, err := r.Addrs(t.Context(), tc.host)
		ok := err == nil && a.Status == tc.want.Status && a.Partial == tc.want.Partial && a.Failed == tc.want.Failed && len(a.IPs) == tc.wantIPs

		if ok && tc.want.IPs != nil {
			ok = slices.Equal(a.IPs, tc.want.IPs)
		}

		if !ok {
			t.Errorf("%s: %+v %v", tc.host, a, err)
		}
	}

	if _, err := r.Addrs(t.Context(), "fail.test"); !errors.Is(err, ErrIndeterminate) {
		t.Errorf("fail: %v", err)
	}
}

// TestA: only the A records count; a failing AAAA lookup of the same name
// does not touch the answer.
func TestA(t *testing.T) {
	s := startDNS(t, zone, nil)
	r := udpResolver(t, s, 2, time.Second)

	for host, want := range map[string][]netip.Addr{
		"dual.test": {netip.MustParseAddr("192.0.2.25")}, "half.test": {netip.MustParseAddr("192.0.2.26")}, "nothing.test": nil,
	} {
		if got, err := r.A(t.Context(), host); err != nil || !slices.Equal(got, want) {
			t.Errorf("%s: %v %v", host, got, err)
		}
	}

	if _, err := r.A(t.Context(), "fail.test"); !errors.Is(err, ErrIndeterminate) {
		t.Errorf("fail: %v", err)
	}
}

// TestProfiles (M3.4 WP-1): the AD bit is trusted only over TLS or on
// loopback; DNS over TLS verifies the resolver and refuses a wrong one.
func TestProfiles(t *testing.T) {
	for _, p := range []Profile{
		{Servers: []string{"192.0.2.53:53"}, Transport: TransportUDP, Attempts: 2, Timeout: time.Second},
		{Servers: []string{"192.0.2.53:53"}, Transport: TransportTCP, Attempts: 2, Timeout: time.Second},
		{Servers: []string{"192.0.2.53:853"}, Transport: TransportTLS, Attempts: 2, Timeout: time.Second},
		{Servers: []string{"resolver.test:853"}, Transport: TransportTLS, TLS: &tls.Config{ServerName: "r"}, Attempts: 2, Timeout: time.Second},
		{Servers: []string{"127.0.0.1:53"}, Transport: TransportUDP, Attempts: 0, Timeout: time.Second},
		{Servers: []string{"127.0.0.1:53", "127.0.0.2:53"}, Transport: TransportUDP, Attempts: 1, Timeout: time.Second},
		{Servers: []string{"127.0.0.1:853"}, Transport: TransportTLS, TLS: &tls.Config{ServerName: "r", InsecureSkipVerify: true}, Attempts: 2, Timeout: time.Second},
	} {
		if _, err := New(p); err == nil {
			t.Errorf("accepted %+v", p)
		}
	}

	ca := testpki.NewCA(t, "resolver CA")
	leaf := ca.Server(t, "resolver.test")
	s := startDNS(t, zone, &leaf)

	r, err := New(Profile{Servers: []string{s.tlsAddr}, Transport: TransportTLS, TLS: &tls.Config{ServerName: "resolver.test", RootCAs: ca.Pool(), MinVersion: tls.VersionTLS12}, Attempts: 2, Timeout: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}

	if mx, err := r.MX(t.Context(), "secure.test"); err != nil || mx.Status != Secure || len(mx.Hosts) != 3 {
		t.Errorf("tls: %+v %v", mx, err)
	}

	other := testpki.NewCA(t, "other CA")

	r, err = New(Profile{Servers: []string{s.tlsAddr}, Transport: TransportTLS, TLS: &tls.Config{ServerName: "resolver.test", RootCAs: other.Pool(), MinVersion: tls.VersionTLS12}, Attempts: 2, Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}

	if _, err := r.MX(t.Context(), "secure.test"); !errors.Is(err, ErrIndeterminate) {
		t.Errorf("wrong resolver identity: %v", err)
	}
}
