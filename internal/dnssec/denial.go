package dnssec

import (
	"bytes"
	"slices"
	"strings"

	"github.com/miekg/dns"
)

// denial is the result of a proof of non-existence.
type denial int

const (
	notProven denial = iota
	proven
	// provenOptOut: an unsigned delegation may exist there (RFC 5155 §6), so
	// the answer is insecure.
	provenOptOut
)

// proofSet holds the NSEC or NSEC3 records of an answer that the zone signed.
type proofSet struct {
	nsec  []*dns.NSEC
	nsec3 []*dns.NSEC3
	ttl   uint32
	// costly marks NSEC3 records with more iterations than anybody needs.
	costly bool
}

// signedOnce reports one signed record at name, not made from a wildcard. A
// server may repeat a record that proves two things.
func (j *job) signedOnce(z *zone, m *dns.Msg, name string, typ uint16) bool {
	set := rrset(m.Ns, name, typ)
	if len(set) > maxProofs || slices.ContainsFunc(set[1:], func(o dns.RR) bool { return !dns.IsDuplicate(set[0], o) }) {
		return false
	}

	sig, err := j.verify(z, set[:1], signatures(m.Ns, name, typ))

	return err == nil && int(sig.Labels) == labels(name)
}

// maxProofs bounds the repetitions of one record in a reply.
const maxProofs = 8

func (j *job) proofs(z *zone, m *dns.Msg) proofSet {
	p := proofSet{ttl: uint32(maxZoneAge.Seconds())}
	seen := map[string]bool{}

	for _, rr := range m.Ns {
		h := rr.Header()
		name := dns.CanonicalName(h.Name)

		if h.Rrtype != dns.TypeNSEC && h.Rrtype != dns.TypeNSEC3 || !dns.IsSubDomain(z.name, name) || seen[name] {
			continue
		}

		seen[name] = true

		if !j.signedOnce(z, m, name, h.Rrtype) {
			continue
		}

		p.ttl = min(p.ttl, h.Ttl)

		switch r := rr.(type) {
		case *dns.NSEC:
			p.nsec = append(p.nsec, r)
		case *dns.NSEC3:
			// Other hashes and flags are ignored (RFC 5155 §8.1, §8.2).
			if r.Hash == dns.SHA1 && r.Flags <= 1 && parent(name) == z.name {
				p.nsec3 = append(p.nsec3, r)
				p.costly = p.costly || r.Iterations > maxIterations
			}
		}
	}

	return p
}

func has(types []uint16, t uint16) bool {
	for _, x := range types {
		if x == t {
			return true
		}
	}

	return false
}

// lacks reports that the types at a name show no record of the type and no
// alias, from the side of a zone cut that would know (RFC 4035 §5.4, RFC 6840
// §4.1, §4.3).
func lacks(types []uint16, qtype uint16) bool {
	if has(types, qtype) || has(types, dns.TypeCNAME) {
		return false
	}

	if qtype == dns.TypeDS {
		return !has(types, dns.TypeSOA)
	}

	return !has(types, dns.TypeNS) || has(types, dns.TypeSOA)
}

// delegates reports a name below which another zone, or none, decides: its
// record proves nothing about names below it (RFC 6840 §4.1).
func delegates(types []uint16) bool {
	return has(types, dns.TypeDNAME) || has(types, dns.TypeNS) && !has(types, dns.TypeSOA)
}

// noName proves that name does not exist and no wildcard stands for it.
func (p proofSet) noName(j *job, z *zone, name string) denial {
	if p.costly {
		return provenOptOut
	}

	if c := p.covering(z, name); c != nil {
		if p.covering(z, star(encloser(c, name))) != nil {
			return proven
		}

		return notProven
	}

	closest, next := p.closest(j, z, name)
	if next == nil {
		return notProven
	}

	if next.Flags&1 != 0 {
		return provenOptOut
	}

	if p.covering3(j, star(closest)) == nil {
		return notProven
	}

	return proven
}

// noData proves that name exists without a record of the type, or that the
// wildcard standing for it has none.
func (p proofSet) noData(j *job, z *zone, name string, qtype uint16) denial {
	if p.costly {
		return provenOptOut
	}

	if types, ok := p.typesAt(j, name); ok {
		if lacks(types, qtype) {
			return proven
		}

		return notProven
	}

	if c := p.covering(z, name); c != nil {
		// A name that only has names below it.
		if dns.IsSubDomain(name, dns.CanonicalName(c.NextDomain)) {
			return proven
		}

		if types, ok := p.typesAt(j, star(encloser(c, name))); ok && lacks(types, qtype) {
			return proven
		}

		return notProven
	}

	closest, next := p.closest(j, z, name)
	if next == nil {
		return notProven
	}

	if types, ok := p.typesAt(j, star(closest)); ok && lacks(types, qtype) {
		return covered(next)
	}

	if qtype == dns.TypeDS && next.Flags&1 != 0 {
		return provenOptOut
	}

	return notProven
}

// noCloser proves that no name closer than the wildcard with n labels exists.
func (p proofSet) noCloser(j *job, z *zone, name string, n int) denial {
	switch {
	case p.costly:
		return provenOptOut
	case p.covering(z, name) != nil:
		return proven
	}

	return covered(p.covering3(j, ancestor(name, n+1)))
}

// covered is what a record that covers the next closer name proves: with its
// opt-out bit set an unsigned delegation may exist there, and the answer is
// not authenticated (RFC 5155 §9.2).
func covered(r *dns.NSEC3) denial {
	switch {
	case r == nil:
		return notProven
	case r.Flags&1 != 0:
		return provenOptOut
	}

	return proven
}

func star(name string) string {
	if name == "." {
		return "*."
	}

	return "*." + name
}

// typesAt are the record types at a name that a record matches.
func (p proofSet) typesAt(j *job, name string) ([]uint16, bool) {
	for _, r := range p.nsec {
		if dns.CanonicalName(r.Hdr.Name) == name {
			return r.TypeBitMap, true
		}
	}

	if r := p.matching3(j, name); r != nil {
		return r.TypeBitMap, true
	}

	return nil, false
}

// covering is an NSEC record whose span holds name.
func (p proofSet) covering(z *zone, name string) *dns.NSEC {
	for _, r := range p.nsec {
		owner, next := dns.CanonicalName(r.Hdr.Name), dns.CanonicalName(r.NextDomain)
		if !dns.IsSubDomain(z.name, name) || compare(owner, name) >= 0 {
			continue
		}

		// The last record points back to the start of the zone.
		if compare(name, next) >= 0 && next != z.name {
			continue
		}

		if dns.IsSubDomain(owner, name) && delegates(r.TypeBitMap) {
			continue
		}

		return r
	}

	return nil
}

// encloser is the longest existing ancestor of a name that an NSEC record
// covers: both ends of the span exist.
func encloser(r *dns.NSEC, name string) string {
	n := max(dns.CompareDomainName(name, r.Hdr.Name), dns.CompareDomainName(name, r.NextDomain))

	return ancestor(name, n)
}

// closest finds the longest existing ancestor of name and the record that
// covers the name one label longer (RFC 5155 §8.3).
func (p proofSet) closest(j *job, z *zone, name string) (string, *dns.NSEC3) {
	if len(p.nsec3) == 0 {
		return "", nil
	}

	next := name

	for up := parent(name); up != "" && dns.IsSubDomain(z.name, up); next, up = up, parent(up) {
		r := p.matching3(j, up)

		switch {
		case r == nil && up != z.name:
			continue
		case r != nil && delegates(r.TypeBitMap):
			return "", nil
		}

		// The zone itself exists without a record that says so, which some
		// servers leave out.

		return up, p.covering3(j, next)
	}

	return "", nil
}

func (p proofSet) matching3(j *job, name string) *dns.NSEC3 {
	for _, r := range p.nsec3 {
		if h, ok := j.hash(r, name); ok && h == ownerHash(r) {
			return r
		}
	}

	return nil
}

func (p proofSet) covering3(j *job, name string) *dns.NSEC3 {
	for _, r := range p.nsec3 {
		h, ok := j.hash(r, name)
		if !ok {
			return nil
		}

		owner, next := ownerHash(r), strings.ToUpper(r.NextDomain)

		if owner < next && owner < h && h < next || owner >= next && (h > owner || h < next) {
			return r
		}
	}

	return nil
}

func ownerHash(r *dns.NSEC3) string {
	first, _, _ := strings.Cut(r.Hdr.Name, ".")

	return strings.ToUpper(first)
}

func (j *job) hash(r *dns.NSEC3, name string) (string, bool) {
	k := hashKey{name, r.Iterations, r.Salt}
	if h, ok := j.hashed[k]; ok {
		return h, h != ""
	}

	if j.hashes++; j.hashes > maxHashes {
		return "", false
	}

	h := strings.ToUpper(dns.HashName(name, r.Hash, r.Iterations, r.Salt))
	j.hashed[k] = h

	return h, h != ""
}

type hashKey struct {
	name       string
	iterations uint16
	salt       string
}

// compare orders names canonically (RFC 4034 §6.1): label by label from the
// root, as lower-case octets.
func compare(a, b string) int {
	la, lb := wire(a), wire(b)

	for i := 1; i <= min(len(la), len(lb)); i++ {
		if c := bytes.Compare(la[len(la)-i], lb[len(lb)-i]); c != 0 {
			return c
		}
	}

	return len(la) - len(lb)
}

// wire splits a name into its labels without escapes.
func wire(name string) [][]byte {
	buf := make([]byte, 256)

	n, err := dns.PackDomainName(name, buf, 0, nil, false)
	if err != nil {
		return nil
	}

	var out [][]byte

	for i := 0; i < n && buf[i] > 0; i += int(buf[i]) + 1 {
		out = append(out, buf[i+1:i+1+int(buf[i])])
	}

	return out
}
