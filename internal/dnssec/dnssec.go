// Package dnssec validates DNS answers itself (RFC 4033 to 4035, 5155, 6840)
// instead of trusting a resolver's AD bit: it follows the chain of DS and
// DNSKEY records from the root's trust anchors to the zone that signed an
// answer, and wants a signed proof for every answer that something does not
// exist. Where a delegation is provably unsigned, or signed only with
// algorithms nobody should rely on (RFC 9905), the answer is insecure;
// where a proof is missing or wrong, it is bogus.
package dnssec

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
)

// Status is the finding for one answer.
type Status int

// Statuses, the weakest last: a chain of aliases is as good as its weakest
// link.
const (
	Secure Status = iota
	Insecure
	Bogus
)

// Ask sends one question with the DO and CD bits to a recursive resolver and
// returns its complete reply in wire form.
type Ask func(ctx context.Context, name string, qtype uint16) ([]byte, error)

// Anchor is a DS record of the root zone.
type Anchor = dns.DS

// RootAnchors are the root zone's key signing keys (IANA root-anchors.xml,
// KSK-2017 and KSK-2024).
func RootAnchors() []*Anchor {
	return []*Anchor{
		anchor(20326, "E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D"),
		anchor(38696, "683D2D0ACB8C9B712A1948B27F741219298D0A450D612C483AF444A4C0FB2B16"),
	}
}

func anchor(tag uint16, digest string) *dns.DS {
	return &dns.DS{Hdr: dns.RR_Header{Name: ".", Rrtype: dns.TypeDS, Class: dns.ClassINET}, KeyTag: tag, Algorithm: dns.RSASHA256, DigestType: dns.SHA256, Digest: digest}
}

// ParseAnchors reads DS records of the root zone in zone file form, one per
// line, for a trust anchor file.
func ParseAnchors(text string) ([]*Anchor, error) {
	var out []*Anchor

	zp := dns.NewZoneParser(strings.NewReader(text), ".", "")
	for rr, ok := zp.Next(); ok; rr, ok = zp.Next() {
		ds, isDS := rr.(*dns.DS)
		if !isDS || ds.Hdr.Name != "." || !supported(ds) {
			return nil, fmt.Errorf("dnssec: trust anchor %s: want DS records of the root with a supported algorithm and digest", rr.Header().Name)
		}

		out = append(out, ds)
	}

	if err := zp.Err(); err != nil {
		return nil, fmt.Errorf("dnssec: trust anchors: %w", err)
	}

	if len(out) == 0 {
		return nil, errors.New("dnssec: no trust anchor")
	}

	return out, nil
}

// Bounds of the work one question may cause, whatever a zone publishes
// (CVE-2023-50387, CVE-2023-50868).
const (
	maxAsks       = 64
	maxSignatures = 64
	maxKeys       = 32 // of one zone, and DS records of one delegation
	maxHashes     = 256
	maxIterations = 100 // NSEC3; more is insecure (RFC 9276 §3.2)
	maxAliases    = 12
	maxZones      = 10000
	maxZoneAge    = time.Hour
)

// ErrTooMuchWork reports an answer whose validation exceeds the bounds.
var ErrTooMuchWork = errors.New("dnssec: validation takes too much work")

// errBogus reports a missing or wrong proof.
var errBogus = errors.New("dnssec: bogus")

// Validator checks the answers of one recursive resolver.
type Validator struct {
	ask     Ask
	anchors []*dns.DS
	now     func() time.Time

	mu    sync.Mutex
	zones map[string]zoneEntry
}

// New returns a validator that trusts anchors.
func New(ask Ask, anchors []*Anchor) *Validator {
	return &Validator{ask: ask, anchors: anchors, now: time.Now, zones: map[string]zoneEntry{}}
}

// cut says what the parent zone proves about a name.
type cut int

const (
	cutNone   cut = iota // no zone starts here
	cutZone              // a signed zone starts here
	cutOpen              // an unsigned one may start here
	cutNoName            // the name does not exist, nor anything below it
)

// zone is a signed zone with its validated keys; without keys it is the
// unsigned space below an insecure delegation.
type zone struct {
	name string
	keys []*dns.DNSKEY
}

func (z *zone) secure() bool { return len(z.keys) > 0 }

type zoneEntry struct {
	cut   cut
	zone  *zone
	until time.Time
}

// job is the validation of one answer with the work it has done.
type job struct {
	*Validator

	asks, signatures, hashes int
	hashed                   map[hashKey]string
}

func (j *job) query(ctx context.Context, name string, qtype uint16) (*dns.Msg, error) {
	if j.asks++; j.asks > maxAsks {
		return nil, ErrTooMuchWork
	}

	raw, err := j.ask(ctx, name, qtype)
	if err != nil {
		return nil, err
	}

	m := new(dns.Msg)
	if err := m.Unpack(raw); err != nil {
		return nil, fmt.Errorf("dnssec: %s %s: the reply cannot be read", name, dns.TypeToString[qtype])
	}

	if m.Rcode != dns.RcodeSuccess && m.Rcode != dns.RcodeNameError {
		return nil, fmt.Errorf("dnssec: %s %s: rcode %s", name, dns.TypeToString[qtype], dns.RcodeToString[m.Rcode])
	}

	return m, nil
}

// Resolve asks a question and validates the answer. The returned message
// holds only what the finding covers: the aliases and records of the answer,
// or the SOA record of a missing one. An error means that no finding was
// possible; a bogus answer has no error and no records.
func (v *Validator) Resolve(ctx context.Context, name string, qtype uint16) ([]byte, Status, error) {
	m, st, err := v.resolve(ctx, name, qtype)
	if err != nil {
		return nil, st, err
	}

	raw, err := m.Pack()
	if err != nil {
		return nil, Bogus, fmt.Errorf("dnssec: %w", err)
	}

	return raw, st, nil
}

func (v *Validator) resolve(ctx context.Context, name string, qtype uint16) (*dns.Msg, Status, error) {
	j := &job{Validator: v, hashed: map[hashKey]string{}}
	name = dns.CanonicalName(name)

	m, err := j.query(ctx, name, qtype)
	if err != nil {
		return nil, Bogus, err
	}

	out := &dns.Msg{MsgHdr: m.MsgHdr, Question: m.Question}

	st, err := j.answer(ctx, m, out, name, qtype)
	if errors.Is(err, errBogus) {
		return &dns.Msg{MsgHdr: m.MsgHdr, Question: m.Question}, Bogus, nil
	}

	if err != nil {
		return nil, Bogus, err
	}

	return out, st, nil
}

// answer follows the aliases of an answer to its records or to the proof
// that there are none.
func (j *job) answer(ctx context.Context, m, out *dns.Msg, name string, qtype uint16) (Status, error) {
	st := Secure

	for range maxAliases {
		set := rrset(m.Answer, name, qtype)
		if len(set) > 0 {
			s, err := j.checkSet(ctx, m, set, name, qtype)
			out.Answer = append(out.Answer, set...)
			// The return code is not signed: a record in hand outweighs it.
			out.Rcode = dns.RcodeSuccess

			return max(st, s), err
		}

		target, s, alias, err := j.alias(ctx, m, out, name)
		if err != nil {
			return Bogus, err
		}

		if !alias {
			s, err := j.missing(ctx, m, out, name, qtype)

			return max(st, s), err
		}

		st, name = max(st, s), target
	}

	return Bogus, fmt.Errorf("%w: too many aliases", errBogus)
}

// alias follows a CNAME record at name, one a DNAME record above it implies
// included (RFC 6672 §5.3.1).
func (j *job) alias(ctx context.Context, m, out *dns.Msg, name string) (target string, st Status, found bool, err error) {
	set := rrset(m.Answer, name, dns.TypeCNAME)
	if len(set) == 0 {
		return "", Secure, false, nil
	}

	if len(set) != 1 {
		return "", Bogus, false, fmt.Errorf("%w: several CNAME records", errBogus)
	}

	target = dns.CanonicalName(set[0].(*dns.CNAME).Target)

	if len(signatures(m.Answer, name, dns.TypeCNAME)) == 0 {
		for up := parent(name); up != ""; up = parent(up) {
			from := rrset(m.Answer, up, dns.TypeDNAME)
			if len(from) != 1 {
				continue
			}

			if synthesized(name, up, from[0].(*dns.DNAME).Target) != target {
				return "", Bogus, false, fmt.Errorf("%w: a CNAME record its DNAME does not imply", errBogus)
			}

			st, err = j.checkSet(ctx, m, from, up, dns.TypeDNAME)
			out.Answer = append(append(out.Answer, from...), set...)

			return target, st, err == nil, err
		}
	}

	st, err = j.checkSet(ctx, m, set, name, dns.TypeCNAME)
	out.Answer = append(out.Answer, set...)

	return target, st, err == nil, err
}

// synthesized is name with its ancestor owner replaced by target.
func synthesized(name, owner, target string) string {
	return dns.CanonicalName(strings.TrimSuffix(name, owner) + target)
}

// checkSet validates an answer's records of one name and type.
func (j *job) checkSet(ctx context.Context, m *dns.Msg, set []dns.RR, name string, qtype uint16) (Status, error) {
	z, err := j.zoneOf(ctx, name, qtype == dns.TypeDS)
	if err != nil {
		return Bogus, err
	}

	if !z.secure() {
		return Insecure, nil
	}

	sig, err := j.verify(z, set, signatures(m.Answer, name, qtype))
	if err != nil {
		return Bogus, err
	}

	// A record made from a wildcard needs the proof that the name itself
	// does not exist (RFC 4035 §5.3.4).
	if int(sig.Labels) < labels(name) {
		switch j.proofs(z, m).noCloser(j, z, name, int(sig.Labels)) {
		case notProven:
			return Bogus, fmt.Errorf("%w: a wildcard without its proof", errBogus)
		case provenOptOut:
			return Insecure, nil
		}
	}

	return Secure, nil
}

// missing validates that name has no records of the type.
func (j *job) missing(ctx context.Context, m, out *dns.Msg, name string, qtype uint16) (Status, error) {
	z, err := j.zoneOf(ctx, name, qtype == dns.TypeDS)
	if err != nil {
		return Bogus, err
	}

	soa := soaOf(m, name)

	if !z.secure() {
		out.Ns = append(out.Ns, soa...)

		return Insecure, nil
	}

	p := j.proofs(z, m)

	var res denial
	if m.Rcode == dns.RcodeNameError {
		res = p.noName(j, z, name)
	} else {
		res = p.noData(j, z, name, qtype)
	}

	switch {
	case j.hashes > maxHashes:
		return Bogus, ErrTooMuchWork
	case res == notProven:
		return Bogus, fmt.Errorf("%w: no proof that %s is missing", errBogus, dns.TypeToString[qtype])
	}

	// The SOA record only bounds how long the answer may be kept; an
	// unsigned one is dropped.
	if len(soa) > 0 && dns.CanonicalName(soa[0].Header().Name) == z.name {
		if _, err := j.verify(z, soa, signatures(m.Ns, z.name, dns.TypeSOA)); err == nil {
			for _, rr := range soa {
				rr.Header().Ttl = min(rr.Header().Ttl, p.ttl)
			}

			out.Ns = append(out.Ns, soa...)
		}
	}

	if res == provenOptOut {
		return Insecure, nil
	}

	return Secure, nil
}

// verify finds a signature of the zone over the set. It lowers the records'
// TTL to what the signature allows (RFC 4035 §5.3.3).
func (j *job) verify(z *zone, set []dns.RR, sigs []*dns.RRSIG) (*dns.RRSIG, error) {
	now := j.now()

	for _, sig := range sigs {
		if dns.CanonicalName(sig.SignerName) != z.name || !algorithm(sig.Algorithm) || !sig.ValidityPeriod(now) ||
			int(sig.Labels) > labels(set[0].Header().Name) {
			continue
		}

		for _, key := range z.keys {
			if key.Algorithm != sig.Algorithm || key.KeyTag() != sig.KeyTag {
				continue
			}

			if j.signatures++; j.signatures > maxSignatures {
				return nil, ErrTooMuchWork
			}

			if sig.Verify(key, set) == nil || verifyLarge(key, sig, set) {
				bound(set, sig, now)

				return sig, nil
			}
		}
	}

	return nil, fmt.Errorf("%w: no valid signature of %s", errBogus, z.name)
}

func bound(set []dns.RR, sig *dns.RRSIG, now time.Time) {
	// Serial arithmetic (RFC 4034 §3.1.5); the signature is valid now.
	left := sig.Expiration - uint32(now.Unix()) //nolint:gosec // modulo 2^32 by definition

	for _, rr := range set {
		h := rr.Header()
		h.Ttl = min(h.Ttl, sig.OrigTtl, left)
	}
}

func algorithm(a uint8) bool {
	switch a {
	case dns.RSASHA256, dns.RSASHA512, dns.ECDSAP256SHA256, dns.ECDSAP384SHA384, dns.ED25519:
		return true
	}

	return false
}

// supported reports a DS record this validator can use; without one the zone
// counts as unsigned (RFC 4035 §5.2, RFC 9905).
func supported(ds *dns.DS) bool {
	return algorithm(ds.Algorithm) && (ds.DigestType == dns.SHA256 || ds.DigestType == dns.SHA384)
}

// rrset lists the records of one name and type.
func rrset(section []dns.RR, name string, qtype uint16) []dns.RR {
	var out []dns.RR

	for _, rr := range section {
		h := rr.Header()
		if h.Rrtype == qtype && h.Class == dns.ClassINET && dns.CanonicalName(h.Name) == name {
			out = append(out, rr)
		}
	}

	return out
}

func signatures(section []dns.RR, name string, covered uint16) []*dns.RRSIG {
	var out []*dns.RRSIG

	for _, rr := range rrset(section, name, dns.TypeRRSIG) {
		if sig := rr.(*dns.RRSIG); sig.TypeCovered == covered {
			out = append(out, sig)
		}
	}

	return out
}

// soaOf is the SOA record of a negative answer.
func soaOf(m *dns.Msg, name string) []dns.RR {
	for _, rr := range m.Ns {
		if rr.Header().Rrtype == dns.TypeSOA && dns.IsSubDomain(dns.CanonicalName(rr.Header().Name), name) {
			return rrset(m.Ns, dns.CanonicalName(rr.Header().Name), dns.TypeSOA)
		}
	}

	return nil
}

// labels counts the labels of a name as RRSIG does: neither the root nor a
// leading asterisk (RFC 4034 §3.1.3).
func labels(name string) int {
	n := dns.CountLabel(name)
	if strings.HasPrefix(name, "*.") {
		n--
	}

	return n
}

// parent is the name one label up, "" above the root.
func parent(name string) string {
	if name == "." {
		return ""
	}

	i, end := dns.NextLabel(name, 0)
	if end {
		return "."
	}

	return name[i:]
}

// ancestor is the part of name with n labels.
func ancestor(name string, n int) string {
	for dns.CountLabel(name) > n {
		name = parent(name)
	}

	return name
}
