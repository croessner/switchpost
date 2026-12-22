// Package dnsres asks a trusted validating resolver and reports the
// response code and the DNSSEC finding separately (docs/status.md
// "Configurable DNS resolvers"). It does not validate signatures itself:
// the validation status is accepted only from a resolver reached over a
// protected channel (TLS) or on loopback, never from an arbitrary server
// (RFC 4035 §4.9; RFC 6840 §5.7). A timeout never switches to another,
// unverified source.
package dnsres

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/croessner/switchpost/internal/timing"
)

// Status is the DNSSEC finding of one answer.
type Status int

const (
	// Indeterminate means no answer could be obtained (timeout, network error,
	// malformed reply) or the resolver failed without a DNSSEC reason.
	Indeterminate Status = iota
	// Secure means the validating resolver set the AD bit.
	Secure
	// Insecure means a valid answer without the AD bit (an unsigned zone or an
	// insecure delegation).
	Insecure
	// Bogus means the resolver refused the answer for a DNSSEC reason
	// (SERVFAIL with an Extended DNS Error of RFC 8914 §4.7 to §4.13).
	Bogus
)

func (s Status) String() string {
	switch s {
	case Secure:
		return "secure"
	case Insecure:
		return "insecure"
	case Bogus:
		return "bogus"
	default:
		return "indeterminate"
	}
}

// Transports of a profile.
const (
	TransportUDP = "udp" // loopback only; truncated answers retry over TCP
	TransportTCP = "tcp" // loopback only
	TransportTLS = "tls" // RFC 7858
)

// Profile is one resolver profile: where to ask and within which budget.
type Profile struct {
	// Servers are host:port addresses, asked in order.
	Servers   []string
	Transport string
	// TLS verifies the resolver; ServerName must be set for TransportTLS.
	TLS *tls.Config
	// Attempts share Timeout: each attempt gets the remaining time
	// divided by the attempts left.
	Attempts int
	Timeout  time.Duration
	// CacheEntries and CacheTTL bound the answers kept in memory; without
	// either every question is asked.
	CacheEntries int
	CacheTTL     time.Duration
}

// Answer is the resolver's reply to one question.
type Answer struct {
	RCode     dnsmessage.RCode
	Status    Status
	Answers   []dnsmessage.Resource
	Authority []dnsmessage.Resource
	// Server is the resolver that answered.
	Server string
}

// ErrIndeterminate reports that no usable answer arrived in time.
var ErrIndeterminate = errors.New("dnsres: no answer")

// Resolver asks the servers of one profile.
type Resolver struct {
	p     Profile
	cache *cache
	dial  func(ctx context.Context, network, addr string) (net.Conn, error)
}

// New checks a profile and returns its resolver.
func New(p Profile) (*Resolver, error) {
	if len(p.Servers) == 0 || p.Attempts < 1 || p.Timeout <= 0 {
		return nil, errors.New("dnsres: a profile needs servers, attempts and a timeout")
	}

	for _, s := range p.Servers {
		host, _, err := net.SplitHostPort(s)
		if err != nil {
			return nil, fmt.Errorf("dnsres: server %q: %w", s, err)
		}

		ip, err := netip.ParseAddr(host)
		if err != nil {
			return nil, fmt.Errorf("dnsres: server %q is not an address", s)
		}

		switch p.Transport {
		case TransportTLS:
		case TransportUDP, TransportTCP:
			if !ip.Unmap().IsLoopback() {
				return nil, fmt.Errorf("dnsres: %s to %s: the AD bit is trusted over TLS or on loopback only", p.Transport, s)
			}
		default:
			return nil, fmt.Errorf("dnsres: unknown transport %q", p.Transport)
		}
	}

	if p.Transport == TransportTLS && (p.TLS == nil || p.TLS.ServerName == "" || p.TLS.InsecureSkipVerify) {
		return nil, errors.New("dnsres: tls needs a server name and verification")
	}

	// Every server is asked at least once before the profile gives up.
	if p.Attempts < len(p.Servers) {
		return nil, errors.New("dnsres: fewer attempts than servers")
	}

	d := &net.Dialer{}

	return &Resolver{p: p, cache: newCache(p.CacheEntries, p.CacheTTL), dial: d.DialContext}, nil
}

// Query asks one question. A response code other than NOERROR and
// NXDOMAIN, or no response, is not an error by itself: Status reports
// Bogus or Indeterminate and err is ErrIndeterminate for the latter.
func (r *Resolver) Query(ctx context.Context, name string, qtype dnsmessage.Type) (Answer, error) {
	if a, ok := r.cache.get(name, qtype); ok {
		return a, nil
	}

	ctx, op := timing.Start(ctx, timing.DNS, strings.TrimPrefix(qtype.String(), "Type"))
	a, err := r.ask(ctx, name, qtype)
	op.End(a.Status.String())

	if err == nil {
		r.cache.put(name, qtype, a)
	}

	return a, err
}

func (r *Resolver) ask(ctx context.Context, name string, qtype dnsmessage.Type) (Answer, error) {
	n, err := dnsmessage.NewName(fqdn(name))
	if err != nil {
		return Answer{}, fmt.Errorf("dnsres: name: %w", err)
	}

	q := dnsmessage.Question{Name: n, Type: qtype, Class: dnsmessage.ClassINET}

	deadline := time.Now().Add(r.p.Timeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}

	var last error

	for i := range r.p.Attempts {
		left := time.Until(deadline)
		if left <= 0 {
			break
		}

		server := r.p.Servers[i%len(r.p.Servers)]
		actx, cancel := context.WithTimeout(ctx, left/time.Duration(r.p.Attempts-i))
		a, err := r.exchange(actx, server, q)

		cancel()

		if err == nil {
			a.Server = server

			return a, nil
		}

		last = err

		if ctx.Err() != nil {
			break
		}
	}

	if last == nil {
		last = context.DeadlineExceeded
	}

	return Answer{Status: Indeterminate}, fmt.Errorf("%w: %s: %w", ErrIndeterminate, q.Name, last)
}

// exchange asks one server once; a truncated UDP answer is asked again
// over TCP within the same attempt.
func (r *Resolver) exchange(ctx context.Context, server string, q dnsmessage.Question) (Answer, error) {
	switch r.p.Transport {
	case TransportUDP:
		m, err := r.udp(ctx, server, q)
		if err != nil {
			return Answer{}, err
		}

		if !m.Truncated {
			return answer(m)
		}

		fallthrough
	case TransportTCP:
		m, err := r.stream(ctx, server, q, false)
		if err != nil {
			return Answer{}, err
		}

		return answer(m)
	default:
		m, err := r.stream(ctx, server, q, true)
		if err != nil {
			return Answer{}, err
		}

		return answer(m)
	}
}

func (r *Resolver) udp(ctx context.Context, server string, q dnsmessage.Question) (*dnsmessage.Message, error) {
	conn, err := r.dial(ctx, "udp", server)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	defer context.AfterFunc(ctx, func() { _ = conn.Close() })()

	if d, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(d)
	}

	id, pkt, err := query(q)
	if err != nil {
		return nil, err
	}

	if _, err := conn.Write(pkt); err != nil {
		return nil, err
	}

	buf := make([]byte, 65535)

	// Datagrams that do not answer this question are dropped until the
	// attempt ends (RFC 5452 §9.1).
	for {
		n, err := conn.Read(buf)
		if err != nil {
			return nil, err
		}

		if m, ok := reply(buf[:n], id, q); ok {
			return m, nil
		}
	}
}

func (r *Resolver) stream(ctx context.Context, server string, q dnsmessage.Question, secure bool) (*dnsmessage.Message, error) {
	conn, err := r.dial(ctx, "tcp", server)
	if err != nil {
		return nil, err
	}

	if secure {
		cfg := r.p.TLS.Clone()
		if cfg.MinVersion < tls.VersionTLS12 {
			cfg.MinVersion = tls.VersionTLS12
		}

		tc := tls.Client(conn, cfg)
		if err := tc.HandshakeContext(ctx); err != nil {
			_ = conn.Close()

			return nil, err
		}

		conn = tc
	}

	defer conn.Close()
	defer context.AfterFunc(ctx, func() { _ = conn.Close() })()

	if d, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(d)
	}

	id, pkt, err := query(q)
	if err != nil {
		return nil, err
	}

	framed := binary.BigEndian.AppendUint16(make([]byte, 0, len(pkt)+2), uint16(len(pkt))) //nolint:gosec // a query is far below 64 KiB
	if _, err := conn.Write(append(framed, pkt...)); err != nil {
		return nil, err
	}

	var size [2]byte
	if _, err := io.ReadFull(conn, size[:]); err != nil {
		return nil, err
	}

	buf := make([]byte, binary.BigEndian.Uint16(size[:]))
	if _, err := io.ReadFull(conn, buf); err != nil {
		return nil, err
	}

	m, ok := reply(buf, id, q)
	if !ok {
		return nil, errors.New("dnsres: the reply does not answer the question")
	}

	return m, nil
}

// query builds a recursive question with the AD bit set, which asks a
// validating resolver to report its finding (RFC 6840 §5.7), and an
// EDNS(0) buffer of 1232 octets.
func query(q dnsmessage.Question) (uint16, []byte, error) {
	var idb [2]byte
	if _, err := rand.Read(idb[:]); err != nil {
		return 0, nil, err
	}

	id := binary.BigEndian.Uint16(idb[:])
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: id, RecursionDesired: true, AuthenticData: true})
	b.EnableCompression()

	if err := b.StartQuestions(); err != nil {
		return 0, nil, err
	}

	if err := b.Question(q); err != nil {
		return 0, nil, err
	}

	if err := b.StartAdditionals(); err != nil {
		return 0, nil, err
	}

	var rh dnsmessage.ResourceHeader
	if err := rh.SetEDNS0(1232, dnsmessage.RCodeSuccess, false); err != nil {
		return 0, nil, err
	}

	if err := b.OPTResource(rh, dnsmessage.OPTResource{}); err != nil {
		return 0, nil, err
	}

	pkt, err := b.Finish()

	return id, pkt, err
}

// reply parses a response and checks that it answers q.
func reply(pkt []byte, id uint16, q dnsmessage.Question) (*dnsmessage.Message, bool) {
	var m dnsmessage.Message
	if err := m.Unpack(pkt); err != nil {
		return nil, false
	}

	if m.ID != id || !m.Response || len(m.Questions) != 1 {
		return nil, false
	}

	got := m.Questions[0]
	if got.Type != q.Type || got.Class != q.Class || !strings.EqualFold(got.Name.String(), q.Name.String()) {
		return nil, false
	}

	return &m, true
}

// answer classifies a response.
//
// Only a complete recursive answer counts: a reply without RA (a
// referral from a non-recursing server), a truncated reply that cannot be
// retried (over TCP or TLS), and an extended response code from the OPT
// record (RFC 6891 §6.1.3, such as BADVERS) fail the attempt, so that no
// non-answer reads as "no records".
func answer(m *dnsmessage.Message) (Answer, error) {
	if !m.RecursionAvailable || m.Truncated {
		return Answer{}, fmt.Errorf("dnsres: not a complete recursive answer (RA %t, TC %t)", m.RecursionAvailable, m.Truncated)
	}

	rcode := m.RCode

	for _, r := range m.Additionals {
		if r.Header.Type == dnsmessage.TypeOPT {
			rcode = r.Header.ExtendedRCode(m.RCode)
		}
	}

	a := Answer{RCode: rcode, Answers: m.Answers, Authority: m.Authorities}

	switch rcode {
	case dnsmessage.RCodeSuccess, dnsmessage.RCodeNameError:
		a.Status = Insecure
		if m.AuthenticData {
			a.Status = Secure
		}

		return a, nil
	case dnsmessage.RCodeServerFailure:
		if dnssecFailure(m) {
			a.Status = Bogus

			return a, nil
		}
	}

	return Answer{}, fmt.Errorf("dnsres: rcode %s", rcode)
}

// dnssecFailure reports an Extended DNS Error (RFC 8914) that names a
// DNSSEC validation failure: codes 6 (DNSSEC Bogus) to 12 (NSEC Missing).
func dnssecFailure(m *dnsmessage.Message) bool {
	for _, r := range m.Additionals {
		opt, ok := r.Body.(*dnsmessage.OPTResource)
		if !ok {
			continue
		}

		for _, o := range opt.Options {
			if o.Code == 15 && len(o.Data) >= 2 {
				if c := binary.BigEndian.Uint16(o.Data); c >= 6 && c <= 12 {
					return true
				}
			}
		}
	}

	return false
}

func fqdn(name string) string {
	if strings.HasSuffix(name, ".") {
		return name
	}

	return name + "."
}
