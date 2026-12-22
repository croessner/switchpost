package dnssec

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"errors"
	"math/big"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

var testNow = time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)

// testZone is a zone of the test world: its records in zone file form, how
// it denies names, and whether it is signed at all.
type testZone struct {
	name     string
	records  string
	alg      uint8
	digest   uint8
	nsec3    bool
	optOut   bool
	iterates uint16
	unsigned bool
	expired  bool

	key    *dns.DNSKEY
	signer crypto.Signer
	sets   map[string]map[uint16][]dns.RR
	names  []string // that exist, in canonical order
	hashes []string
	owner  map[string]string // a hash's name
}

type world struct {
	t     *testing.T
	zones map[string]*testZone
}

func newWorld(t *testing.T, zones ...*testZone) *world {
	t.Helper()

	w := &world{t: t, zones: map[string]*testZone{}}
	for _, z := range zones {
		w.zones[z.name] = z
	}

	// Children first: the parent holds their DS records.
	slices.SortFunc(zones, func(a, b *testZone) int { return dns.CountLabel(b.name) - dns.CountLabel(a.name) })

	for _, z := range zones {
		w.build(z)
	}

	return w
}

func (w *world) build(z *testZone) {
	w.t.Helper()

	if z.alg == 0 {
		z.alg = dns.ECDSAP256SHA256
	}

	if z.digest == 0 {
		z.digest = dns.SHA256
	}

	z.sets = map[string]map[uint16][]dns.RR{}

	w.add(z, z.name+" 3600 IN SOA ns.invalid. host.invalid. 1 3600 900 604800 300")
	w.add(z, z.name+" 3600 IN NS ns.invalid.")

	for line := range strings.Lines(z.records) {
		w.add(z, strings.TrimSpace(line))
	}

	for name, child := range w.zones {
		if name == z.name || w.above(name) != z {
			continue
		}

		w.add(z, name+" 3600 IN NS ns."+name)

		if !child.unsigned {
			w.addRR(z, child.key.ToDS(child.digest))
		}
	}

	if z.unsigned {
		return
	}

	bits := map[uint8]int{dns.RSASHA256: 2048, dns.RSASHA1: 1024, dns.RSASHA512: 2048, dns.ECDSAP384SHA384: 384}[z.alg]
	if bits == 0 {
		bits = 256
	}

	z.key = &dns.DNSKEY{Hdr: dns.RR_Header{Name: z.name, Rrtype: dns.TypeDNSKEY, Class: dns.ClassINET, Ttl: 3600}, Flags: 257, Protocol: 3, Algorithm: z.alg}

	k, err := z.key.Generate(bits)
	if err != nil {
		w.t.Fatal(err)
	}

	z.signer = k.(crypto.Signer)
	w.addRR(z, z.key)
	w.deny(z)

	for name, sets := range z.sets {
		for typ, set := range sets {
			// A delegation's own NS records are not the parent's to sign.
			if typ == dns.TypeNS && name != z.name {
				continue
			}

			sets[typ] = append(set, w.sign(z, set))
		}
	}
}

func (w *world) sign(z *testZone, set []dns.RR) dns.RR {
	w.t.Helper()

	from, to := testNow.Add(-time.Hour), testNow.Add(24*time.Hour)
	if z.expired {
		to = testNow.Add(-time.Minute)
	}

	sig := &dns.RRSIG{
		Hdr: dns.RR_Header{Ttl: set[0].Header().Ttl}, Algorithm: z.alg, KeyTag: z.key.KeyTag(), SignerName: z.name,
		Inception: uint32(from.Unix()), Expiration: uint32(to.Unix()), OrigTtl: set[0].Header().Ttl,
	}
	if err := sig.Sign(z.signer, set); err != nil {
		w.t.Fatal(err)
	}

	return sig
}

func (w *world) add(z *testZone, line string) {
	w.t.Helper()

	if line == "" {
		return
	}

	rr, err := dns.NewRR(line)
	if err != nil {
		w.t.Fatal(err)
	}

	w.addRR(z, rr)
}

func (w *world) addRR(z *testZone, rr dns.RR) {
	name := dns.CanonicalName(rr.Header().Name)
	if z.sets[name] == nil {
		z.sets[name] = map[uint16][]dns.RR{}
	}

	z.sets[name][rr.Header().Rrtype] = append(z.sets[name][rr.Header().Rrtype], rr)
}

// existing lists the types at every name a chain has a record for.
func (z *testZone) existing() map[string][]uint16 {
	exist := map[string][]uint16{}

	for name, sets := range z.sets {
		var types []uint16
		for t := range sets {
			types = append(types, t)
		}

		if len(sets[dns.TypeNS]) == 0 || name == z.name || len(sets[dns.TypeDS]) > 0 {
			types = append(types, dns.TypeRRSIG)
		}

		if !z.nsec3 {
			types = append(types, dns.TypeNSEC)
		}

		slices.Sort(types)
		exist[name] = types

		// Names between here and the zone exist without records.
		for up := parent(name); z.nsec3 && up != z.name && up != "" && dns.IsSubDomain(z.name, up); up = parent(up) {
			if _, ok := exist[up]; !ok {
				exist[up] = nil
			}
		}
	}

	return exist
}

// deny makes the NSEC or NSEC3 chain.
func (w *world) deny(z *testZone) {
	exist := z.existing()

	for name, types := range exist {
		if z.optOut && has(types, dns.TypeNS) && !has(types, dns.TypeSOA) && !has(types, dns.TypeDS) {
			continue
		}

		z.names = append(z.names, name)
	}

	slices.SortFunc(z.names, compare)

	if !z.nsec3 {
		for i, name := range z.names {
			w.addRR(z, &dns.NSEC{Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeNSEC, Class: dns.ClassINET, Ttl: 300}, NextDomain: z.names[(i+1)%len(z.names)], TypeBitMap: exist[name]})
		}

		return
	}

	w.deny3(z, exist)
}

func (w *world) deny3(z *testZone, exist map[string][]uint16) {
	z.owner = map[string]string{}

	for _, name := range z.names {
		h := dns.HashName(name, dns.SHA1, z.iterates, "ab")
		z.owner[h] = name
		z.hashes = append(z.hashes, h)
	}

	slices.Sort(z.hashes)

	for i, h := range z.hashes {
		flags := uint8(0)
		if z.optOut {
			flags = 1
		}

		up := z.name
		if up == "." {
			up = ""
		}

		w.addRR(z, &dns.NSEC3{
			Hdr:  dns.RR_Header{Name: strings.ToLower(h) + "." + up, Rrtype: dns.TypeNSEC3, Class: dns.ClassINET, Ttl: 300},
			Hash: dns.SHA1, Flags: flags, Iterations: z.iterates, SaltLength: 1, Salt: "ab", HashLength: 20,
			NextDomain: z.hashes[(i+1)%len(z.hashes)], TypeBitMap: exist[z.owner[h]],
		})
	}
}

// above is the zone that delegates name.
func (w *world) above(name string) *testZone {
	for up := parent(name); up != ""; up = parent(up) {
		if z := w.zones[up]; z != nil {
			return z
		}
	}

	return nil
}

func (w *world) zoneFor(name string, qtype uint16) *testZone {
	if z := w.zones[name]; z != nil && (qtype != dns.TypeDS || name == ".") {
		return z
	}

	return w.above(name)
}

// answer is what a recursive resolver returns with the CD bit.
func (w *world) answer(name string, qtype uint16) *dns.Msg {
	m := new(dns.Msg)
	m.SetQuestion(name, qtype)
	m.Response = true

	for range 5 {
		z := w.zoneFor(name, qtype)
		sets := z.sets[name]

		if set := sets[qtype]; len(set) > 0 {
			m.Answer = append(m.Answer, copies(set)...)

			return m
		}

		if set := sets[dns.TypeCNAME]; len(set) > 0 {
			m.Answer = append(m.Answer, copies(set)...)
			name = set[0].(*dns.CNAME).Target

			continue
		}

		if target := w.dname(z, m, name); target != "" {
			name = target

			continue
		}

		exists := sets != nil || slices.ContainsFunc(z.known(), func(n string) bool { return dns.IsSubDomain(name, n) })
		ce := name

		for !exists && !slices.ContainsFunc(z.known(), func(n string) bool { return dns.IsSubDomain(ce, n) }) {
			ce = parent(ce)
		}

		if wild := z.sets[star(ce)][qtype]; !exists && len(wild) > 0 {
			for _, rr := range copies(wild) {
				rr.Header().Name = name
				m.Answer = append(m.Answer, rr)
			}

			m.Ns = append(m.Ns, z.proof(name, ce, true)...)

			return m
		}

		m.Ns = append(m.Ns, copies(z.sets[z.name][dns.TypeSOA])...)

		if exists {
			m.Ns = append(m.Ns, z.matching(name)...)
		} else {
			m.Ns = append(m.Ns, z.proof(name, ce, false)...)

			if z.sets[star(ce)] == nil {
				m.Rcode = dns.RcodeNameError
			}
		}

		return m
	}

	return m
}

func (z *testZone) known() []string {
	var out []string

	for name := range z.sets {
		if len(z.sets[name][dns.TypeNSEC3]) == 0 {
			out = append(out, name)
		}
	}

	return out
}

func (w *world) dname(z *testZone, m *dns.Msg, name string) string {
	for up := parent(name); up != "" && dns.IsSubDomain(z.name, up); up = parent(up) {
		if set := z.sets[up][dns.TypeDNAME]; len(set) > 0 {
			target := synthesized(name, up, set[0].(*dns.DNAME).Target)
			m.Answer = append(append(m.Answer, copies(set)...), &dns.CNAME{Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 300}, Target: target})

			return target
		}
	}

	return ""
}

// matching is the record at name, or the one that covers it when it has only
// names below it.
func (z *testZone) matching(name string) []dns.RR {
	if z.unsigned {
		return nil
	}

	if z.nsec3 {
		if set := z.hashed(name, true); set != nil {
			return set
		}

		// An unsigned delegation under opt-out has no record of its own.
		return z.proof(name, parent(name), true)
	}

	if set := z.sets[name][dns.TypeNSEC]; len(set) > 0 {
		return copies(set)
	}

	return z.covers(name)
}

// proof shows that name does not exist below ce.
func (z *testZone) proof(name, ce string, wildcard bool) []dns.RR {
	switch {
	case z.unsigned:
		return nil
	case !z.nsec3:
		out := z.covers(name)
		if !wildcard {
			out = append(out, z.matching(star(ce))...)
		}

		return out
	}

	out := append(z.hashed(ce, true), z.hashed(ancestor(name, dns.CountLabel(ce)+1), false)...)

	if !wildcard {
		if set := z.hashed(star(ce), true); set != nil {
			return append(out, set...)
		}

		out = append(out, z.hashed(star(ce), false)...)
	}

	return out
}

func (z *testZone) covers(name string) []dns.RR {
	at := len(z.names) - 1
	for i, n := range z.names {
		if compare(n, name) < 0 {
			at = i
		}
	}

	return copies(z.sets[z.names[at]][dns.TypeNSEC])
}

func (z *testZone) hashed(name string, match bool) []dns.RR {
	h := dns.HashName(name, dns.SHA1, z.iterates, "ab")
	at := len(z.hashes) - 1

	for i, n := range z.hashes {
		if n == h && match {
			at = i

			break
		}

		if match {
			at = -1
		} else if n < h {
			at = i
		}
	}

	if at < 0 {
		return nil
	}

	up := z.name
	if up == "." {
		up = ""
	}

	return copies(z.sets[strings.ToLower(z.hashes[at])+"."+up][dns.TypeNSEC3])
}

func copies(set []dns.RR) []dns.RR {
	out := make([]dns.RR, len(set))
	for i, rr := range set {
		out[i] = dns.Copy(rr)
	}

	return out
}

// validator asks the world; tamper changes each reply on its way.
func (w *world) validator(tamper func(*dns.Msg)) *Validator {
	root := w.zones["."]

	v := New(func(_ context.Context, name string, qtype uint16) ([]byte, error) {
		m := w.answer(name, qtype)
		if tamper != nil {
			tamper(m)
		}

		return m.Pack()
	}, []*Anchor{root.key.ToDS(dns.SHA256)})
	v.now = func() time.Time { return testNow }

	return v
}

func (w *world) resolve(tamper func(*dns.Msg), name string, qtype uint16) (*dns.Msg, Status, error) {
	return w.validator(tamper).resolve(context.Background(), name, qtype)
}

const records = `
www.%Z 600 IN A 192.0.2.1
%Z 600 IN MX 10 mx.%Z
mx.%Z 600 IN A 192.0.2.2
deep.empty.%Z 600 IN A 192.0.2.3
*.wild.%Z 600 IN A 192.0.2.4
alias.%Z 600 IN CNAME www.%Z
away.%Z 600 IN CNAME www.plain.test.
tree.%Z 600 IN DNAME %Z
`

func in(zone string) string { return strings.ReplaceAll(records, "%Z", zone) }

func testWorld(t *testing.T) *world {
	t.Helper()

	return newWorld(t,
		&testZone{name: ".", alg: dns.RSASHA256}, &testZone{name: "test."},
		&testZone{name: "a.test.", records: in("a.test.")},
		&testZone{name: "b.test.", records: in("b.test."), nsec3: true, alg: dns.ED25519},
		&testZone{name: "sub.a.test.", records: in("sub.a.test."), alg: dns.ECDSAP384SHA384, digest: dns.SHA384},
		&testZone{name: "plain.test.", records: in("plain.test."), unsigned: true},
		&testZone{name: "plain.b.test.", records: in("plain.b.test."), unsigned: true},
		&testZone{name: "opt.", nsec3: true, optOut: true, records: "www.opt. 600 IN A 192.0.2.9\n*.w.opt. 600 IN A 192.0.2.9"},
		&testZone{name: "plain.opt.", records: in("plain.opt."), unsigned: true},
		&testZone{name: "signed.opt.", records: in("signed.opt.")},
		&testZone{name: "old.test.", records: in("old.test."), alg: dns.RSASHA1},
		&testZone{name: "sha1ds.test.", records: in("sha1ds.test."), digest: dns.SHA1},
		&testZone{name: "costly.test.", records: in("costly.test."), nsec3: true, iterates: 500},
		&testZone{name: "expired.test.", records: in("expired.test."), expired: true},
	)
}

// TestResolve: every kind of answer of signed and unsigned zones gets its
// finding.
func TestResolve(t *testing.T) {
	w := testWorld(t)

	for _, tc := range []struct {
		name   string
		qtype  uint16
		status Status
		rcode  int
		n      int // answer records without signatures
	}{
		{"www.%Z", dns.TypeA, Secure, 0, 1},
		{"WWW.%Z", dns.TypeA, Secure, 0, 1},
		{"%Z", dns.TypeMX, Secure, 0, 1},
		{"www.%Z", dns.TypeAAAA, Secure, 0, 0},
		{"%Z", dns.TypeAAAA, Secure, 0, 0},
		{"no.%Z", dns.TypeA, Secure, dns.RcodeNameError, 0},
		{"no.www.%Z", dns.TypeA, Secure, dns.RcodeNameError, 0},
		{"zz.no.such.%Z", dns.TypeA, Secure, dns.RcodeNameError, 0},
		{"empty.%Z", dns.TypeA, Secure, 0, 0},
		{"x.wild.%Z", dns.TypeA, Secure, 0, 1},
		{"x.y.wild.%Z", dns.TypeA, Secure, 0, 1},
		{"x.wild.%Z", dns.TypeAAAA, Secure, 0, 0},
		{"wild.%Z", dns.TypeA, Secure, 0, 0},
		{"alias.%Z", dns.TypeA, Secure, 0, 2},
		{"alias.%Z", dns.TypeAAAA, Secure, 0, 1},
		{"alias.%Z", dns.TypeCNAME, Secure, 0, 1},
		{"www.tree.%Z", dns.TypeA, Secure, 0, 3},
		{"away.%Z", dns.TypeA, Insecure, 0, 2},
		{"%Z", dns.TypeDS, Secure, 0, 1},
		{"www.%Z", dns.TypeDS, Secure, 0, 0},
	} {
		for _, zone := range []string{"a.test.", "b.test.", "sub.a.test.", "signed.opt."} {
			name := strings.ReplaceAll(tc.name, "%Z", zone)

			m, st, err := w.resolve(nil, name, tc.qtype)
			if err != nil || st != tc.status || m.Rcode != tc.rcode || len(m.Answer) != tc.n {
				t.Errorf("%s %s: status %v, %v, %v", name, dns.TypeToString[tc.qtype], st, err, m)
			}
		}
	}

	for _, tc := range []struct {
		name   string
		qtype  uint16
		status Status
	}{
		// Unsigned below a signed proof, in every form of that proof.
		{"www.plain.test.", dns.TypeA, Insecure}, {"no.plain.test.", dns.TypeA, Insecure},
		{"www.plain.b.test.", dns.TypeA, Insecure}, {"www.plain.opt.", dns.TypeA, Insecure},
		{"plain.test.", dns.TypeDS, Secure}, {"plain.opt.", dns.TypeDS, Insecure},
		// A span with opt-out leaves room for an unsigned zone.
		{"no.opt.", dns.TypeA, Insecure}, {"x.w.opt.", dns.TypeA, Insecure}, {"www.opt.", dns.TypeA, Secure},
		// Algorithms and digests nobody relies on, and proofs that cost too
		// much, are as good as none (RFC 9905, RFC 9276).
		{"www.old.test.", dns.TypeA, Insecure}, {"www.sha1ds.test.", dns.TypeA, Insecure},
		{"www.costly.test.", dns.TypeA, Insecure}, {"no.costly.test.", dns.TypeA, Insecure}, {"x.wild.costly.test.", dns.TypeA, Insecure},
		{"www.expired.test.", dns.TypeA, Bogus}, {"no.expired.test.", dns.TypeA, Bogus},
		{"nothing.", dns.TypeA, Secure}, {".", dns.TypeNS, Secure},
	} {
		m, st, err := w.resolve(nil, tc.name, tc.qtype)
		if err != nil || st != tc.status || st == Bogus && len(m.Answer) > 0 {
			t.Errorf("%s %s: status %v, %v", tc.name, dns.TypeToString[tc.qtype], st, err)
		}
	}
}

// drop removes records from a reply.
func drop(section []dns.RR, gone func(dns.RR) bool) []dns.RR {
	return slices.DeleteFunc(section, gone)
}

func isType(types ...uint16) func(dns.RR) bool {
	return func(rr dns.RR) bool { return has(types, rr.Header().Rrtype) }
}

// TestTampered: whatever a resolver or the path to it changes, a signed zone
// never gives a secure or insecure answer that its owner did not publish.
func TestTampered(t *testing.T) {
	w := testWorld(t)
	other := testWorld(t) // the same names under other keys

	forAnswer := func(fn func(*dns.Msg)) func(*dns.Msg) {
		return func(m *dns.Msg) {
			if q := m.Question[0].Qtype; q != dns.TypeDS && q != dns.TypeDNSKEY {
				fn(m)
			}
		}
	}

	forType := func(name string, qtype uint16, fn func(*dns.Msg)) func(*dns.Msg) {
		return func(m *dns.Msg) {
			if m.Question[0].Qtype == qtype && m.Question[0].Name == name {
				fn(m)
			}
		}
	}

	for what, tc := range map[string]struct {
		name   string
		qtype  uint16
		tamper func(*dns.Msg)
	}{
		"address changed": {"www.%Z", dns.TypeA, forAnswer(func(m *dns.Msg) {
			m.Answer[0].(*dns.A).A[3]++
		})},
		"record added": {"%Z", dns.TypeMX, forAnswer(func(m *dns.Msg) {
			rr, _ := dns.NewRR(m.Question[0].Name + " 600 IN MX 1 evil.test.")
			m.Answer = append(m.Answer, rr)
		})},
		"signature removed": {"www.%Z", dns.TypeA, forAnswer(func(m *dns.Msg) { m.Answer = drop(m.Answer, isType(dns.TypeRRSIG)) })},
		"answer withheld":   {"www.%Z", dns.TypeA, forAnswer(func(m *dns.Msg) { m.Answer = nil })},
		"name denied":       {"www.%Z", dns.TypeA, forAnswer(func(m *dns.Msg) { m.Answer, m.Rcode = nil, dns.RcodeNameError })},
		"proof removed":     {"no.%Z", dns.TypeA, forAnswer(func(m *dns.Msg) { m.Ns = drop(m.Ns, isType(dns.TypeNSEC, dns.TypeNSEC3)) })},
		"wildcard's proof":  {"x.wild.%Z", dns.TypeA, forAnswer(func(m *dns.Msg) { m.Ns = nil })},
		"alias changed": {"alias.%Z", dns.TypeA, forAnswer(func(m *dns.Msg) {
			m.Answer[0].(*dns.CNAME).Target = "www.plain.test."
			m.Answer = append(m.Answer[:2], w.answer("www.plain.test.", dns.TypeA).Answer...)
		})},
		"alias from nowhere": {"www.%Z", dns.TypeA, forAnswer(func(m *dns.Msg) {
			rr, _ := dns.NewRR(m.Question[0].Name + " 600 IN CNAME www.plain.test.")
			m.Answer = append([]dns.RR{rr}, w.answer("www.plain.test.", dns.TypeA).Answer...)
		})},
		"DNAME implies another alias": {"www.tree.%Z", dns.TypeA, forAnswer(func(m *dns.Msg) {
			at := slices.IndexFunc(m.Answer, isType(dns.TypeCNAME))
			m.Answer[at].(*dns.CNAME).Target = "www.plain.test."
		})},
		"DS withheld": {"www.%Z", dns.TypeA, forType("%Z", dns.TypeDS, func(m *dns.Msg) { m.Answer = nil })},
		"DS withheld with another name's proof": {"www.%Z", dns.TypeA, forType("%Z", dns.TypeDS, func(m *dns.Msg) {
			*m = *w.answer("plain.test.", dns.TypeDS)
		})},
		"DS signature removed": {"www.%Z", dns.TypeA, forType("%Z", dns.TypeDS, func(m *dns.Msg) { m.Answer = drop(m.Answer, isType(dns.TypeRRSIG)) })},
		"other keys": {"www.%Z", dns.TypeA, func(m *dns.Msg) {
			q := m.Question[0]
			if q.Qtype == dns.TypeDNSKEY && dns.CountLabel(q.Name) >= 2 || q.Qtype == dns.TypeA {
				*m = *other.answer(q.Name, q.Qtype)
			}
		}},
		"other root": {"www.%Z", dns.TypeA, func(m *dns.Msg) { *m = *other.answer(m.Question[0].Name, m.Question[0].Qtype) }},
		"signed by another zone": {"www.%Z", dns.TypeA, forAnswer(func(m *dns.Msg) {
			set := drop(m.Answer, isType(dns.TypeRRSIG))
			m.Answer = append(set, w.sign(w.zones["test."], set))
		})},
	} {
		for _, zone := range []string{"a.test.", "b.test."} {
			name := strings.ReplaceAll(tc.name, "%Z", zone)

			m, st, err := w.resolve(inZone(what, zone, tc.tamper), name, tc.qtype)
			if err != nil || st != Bogus || len(m.Answer) > 0 {
				t.Errorf("%s in %s: status %v, %v, %v", what, zone, st, err, m)
			}
		}
	}
}

// inZone lets a change that waits for a question about the zone itself
// recognize it, and keeps the question of the reply.
func inZone(what, zone string, tamper func(*dns.Msg)) func(*dns.Msg) {
	return func(m *dns.Msg) {
		q := m.Question[0]
		if strings.HasPrefix(what, "DS ") {
			m.Question[0].Name = strings.ReplaceAll(q.Name, zone, "%Z")
		}

		tamper(m)

		m.Question = []dns.Question{q}
	}
}

// TestParentSideProof: the parent's record at a zone cut proves nothing
// about the names below it (RFC 6840 §4.1).
func TestParentSideProof(t *testing.T) {
	w := testWorld(t)

	for _, name := range []string{"www.sub.a.test.", "sub.a.test."} {
		tamper := func(m *dns.Msg) {
			q := m.Question[0]
			if q.Qtype != dns.TypeMX {
				return
			}

			m.Answer, m.Ns = nil, copies(w.zones["a.test."].sets["sub.a.test."][dns.TypeNSEC])
		}

		if _, st, err := w.resolve(tamper, name, dns.TypeMX); err != nil || st != Bogus {
			t.Errorf("%s: status %v, %v", name, st, err)
		}
	}
}

// TestCompare is the example of RFC 4034 §6.1.
func TestCompare(t *testing.T) {
	names := []string{"example.", "a.example.", "yljkjljk.a.example.", "Z.a.example.", "zABC.a.EXAMPLE.", "z.example.", "\\001.z.example.", "*.z.example.", "\\200.z.example."}
	for i := 1; i < len(names); i++ {
		if compare(dns.CanonicalName(names[i-1]), dns.CanonicalName(names[i])) >= 0 || compare(dns.CanonicalName(names[i]), dns.CanonicalName(names[i-1])) <= 0 {
			t.Errorf("%s is not before %s", names[i-1], names[i])
		}
	}
}

// TestWorkIsBounded: a zone cannot make the validator work without end
// (CVE-2023-50387).
func TestWorkIsBounded(t *testing.T) {
	w := testWorld(t)
	z := w.zones["a.test."]

	tamper := func(m *dns.Msg) {
		if m.Question[0].Qtype != dns.TypeA {
			return
		}

		var many []dns.RR

		for i := range 200 {
			sig := dns.Copy(m.Answer[1]).(*dns.RRSIG)
			raw, _ := base64.StdEncoding.DecodeString(sig.Signature)
			raw[i%len(raw)] ^= byte(i + 1)
			sig.Signature = base64.StdEncoding.EncodeToString(raw)
			many = append(many, sig)
		}

		m.Answer = append([]dns.RR{m.Answer[0]}, many...)
	}

	if _, _, err := w.resolve(tamper, "www.a.test.", dns.TypeA); !errors.Is(err, ErrTooMuchWork) {
		t.Errorf("%v with key %d", err, z.key.KeyTag())
	}

	deep := strings.Repeat("a.", 100) + "a.test."
	if _, st, err := w.resolve(nil, deep, dns.TypeA); err != nil || st != Secure {
		t.Errorf("a deep name: %v %v", st, err)
	}
}

// TestZoneCache: the chain is walked once while its records live, and again
// afterwards; what a zone denies lives shorter than what it publishes.
func TestZoneCache(t *testing.T) {
	w := testWorld(t)
	asked, now := 0, testNow
	v := w.validator(func(*dns.Msg) { asked++ })
	v.now = func() time.Time { return now }

	for _, tc := range []struct {
		after time.Duration
		asks  int
	}{{0, 7}, {0, 1}, {maxZoneAge - time.Second, 2}, {time.Second, 6}} {
		now, asked = now.Add(tc.after), 0

		if _, st, err := v.Resolve(t.Context(), "www.a.test.", dns.TypeA); err != nil || st != Secure || asked != tc.asks {
			t.Errorf("after %v: %d questions, want %d (%v %v)", now.Sub(testNow), asked, tc.asks, st, err)
		}
	}
}

// TestLargeExponent: a signature by a key whose exponent crypto/rsa refuses
// is checked all the same, and a changed one refused.
func TestLargeExponent(t *testing.T) {
	const exponent = 1<<32 + 1

	var (
		key *rsa.PrivateKey
		d   *big.Int
	)

	for d == nil {
		var err error
		if key, err = rsa.GenerateKey(rand.Reader, 2048); err != nil {
			t.Fatal(err)
		}

		one := big.NewInt(1)
		phi := new(big.Int).Mul(new(big.Int).Sub(key.Primes[0], one), new(big.Int).Sub(key.Primes[1], one))
		d = new(big.Int).ModInverse(big.NewInt(exponent), phi)
	}

	pub := append([]byte{5, 1, 0, 0, 0, 1}, key.N.Bytes()...)
	k := &dns.DNSKEY{Hdr: dns.RR_Header{Name: "z.test.", Rrtype: dns.TypeDNSKEY, Class: dns.ClassINET, Ttl: 60}, Flags: 256, Protocol: 3, Algorithm: dns.RSASHA256, PublicKey: base64.StdEncoding.EncodeToString(pub)}

	mx, _ := dns.NewRR("x.W.z.test. 60 IN MX 10 Mail.Z.test.")
	set := []dns.RR{mx}
	sig := &dns.RRSIG{Hdr: dns.RR_Header{Name: "x.w.z.test."}, TypeCovered: dns.TypeMX, Algorithm: dns.RSASHA256, Labels: 3, OrigTtl: 60, KeyTag: k.KeyTag(), SignerName: "z.test.", Inception: 1, Expiration: 2}

	hash, digest, ok := signedDigest(sig, set)
	if !ok {
		t.Fatal("no digest")
	}

	em, _ := encoded(hash, digest, key.Size())
	sig.Signature = base64.StdEncoding.EncodeToString(new(big.Int).Exp(new(big.Int).SetBytes(em), d, key.N).FillBytes(make([]byte, key.Size())))

	if sig.Verify(k, set) == nil {
		t.Fatal("the library takes the key now: this path can go")
	}

	if !verifyLarge(k, sig, set) {
		t.Error("a valid signature was refused")
	}

	other, _ := dns.NewRR("y.w.z.test. 60 IN MX 10 mail.z.test.")
	if !verifyLarge(k, sig, []dns.RR{other}) {
		t.Error("another name of the same wildcard was refused")
	}

	changed, _ := dns.NewRR("x.w.z.test. 60 IN MX 10 evil.z.test.")
	if verifyLarge(k, sig, []dns.RR{changed}) {
		t.Error("a changed record was accepted")
	}

	small := dns.Copy(k).(*dns.DNSKEY)
	small.PublicKey = base64.StdEncoding.EncodeToString(append([]byte{3, 1, 0, 1}, key.N.Bytes()...))

	if _, _, ok := largeExponent(small); ok {
		t.Error("an ordinary exponent takes this path")
	}
}

// TestAnchors: the built-in anchors are the root's, and a file holds DS
// records of the root alone.
func TestAnchors(t *testing.T) {
	text := ""
	for _, ds := range RootAnchors() {
		text += ds.String() + "\n"
	}

	if got, err := ParseAnchors(text); err != nil || len(got) != 2 || got[1].KeyTag != 38696 {
		t.Errorf("%v %v", got, err)
	}

	for _, bad := range []string{"", "example. IN DS 1 8 2 " + strings.Repeat("ab", 32), ". IN DS 1 5 1 " + strings.Repeat("ab", 20), ". IN NS a.", "nonsense"} {
		if _, err := ParseAnchors(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

// TestDenialRules: which records prove an absence (RFC 4035 §5.4, RFC 5155
// §8.3, RFC 6840 §4.1, §4.3), whatever zone the caller found before.
func TestDenialRules(t *testing.T) {
	cutTypes, apex := []uint16{dns.TypeNS, dns.TypeRRSIG, dns.TypeNSEC}, []uint16{dns.TypeNS, dns.TypeSOA, dns.TypeRRSIG}

	for _, tc := range []struct {
		types []uint16
		qtype uint16
		want  bool
	}{
		{[]uint16{dns.TypeA}, dns.TypeMX, true}, {[]uint16{dns.TypeA}, dns.TypeA, false}, {[]uint16{dns.TypeCNAME}, dns.TypeA, false},
		{cutTypes, dns.TypeA, false}, {cutTypes, dns.TypeDS, true}, {apex, dns.TypeA, true}, {apex, dns.TypeDS, false},
	} {
		if lacks(tc.types, tc.qtype) != tc.want {
			t.Errorf("%v without %s: %v", tc.types, dns.TypeToString[tc.qtype], !tc.want)
		}
	}

	z := &zone{name: "test."}
	j := &job{Validator: New(nil, nil), hashed: map[hashKey]string{}}
	nsec := func(types ...uint16) proofSet {
		return proofSet{nsec: []*dns.NSEC{{Hdr: dns.RR_Header{Name: "b.test."}, NextDomain: "d.test.", TypeBitMap: types}}}
	}

	for _, types := range [][]uint16{cutTypes, {dns.TypeDNAME}} {
		if p := nsec(types...); p.covering(z, "x.b.test.") != nil || p.covering(z, "c.test.") == nil {
			t.Errorf("%v: a record above a cut speaks for the names below it", types)
		}
	}

	if p := nsec(dns.TypeA); p.covering(z, "x.b.test.") == nil || p.covering(z, "b.test.") != nil || p.covering(z, "d.test.") != nil || p.covering(z, "c.other.") != nil {
		t.Error("the span of a record")
	}

	hash := func(name string) string { return dns.HashName(name, dns.SHA1, 0, "") }
	nsec3 := func(name string, types ...uint16) proofSet {
		h := hash(name)

		return proofSet{nsec3: []*dns.NSEC3{{Hdr: dns.RR_Header{Name: h + ".test."}, Hash: dns.SHA1, NextDomain: h, TypeBitMap: types}}}
	}

	// One record whose span is the whole zone but its own name.
	if ce, next := nsec3("b.test.", dns.TypeA).closest(j, z, "x.b.test."); ce != "b.test." || next == nil {
		t.Errorf("closest encloser %q", ce)
	}

	if ce, next := nsec3("b.test.", cutTypes...).closest(j, z, "x.b.test."); next != nil {
		t.Errorf("a delegation is the closest encloser %q", ce)
	}

	if ce, next := nsec3("b.test.", dns.TypeA).closest(j, z, "x.test."); ce != "test." || next == nil {
		t.Errorf("the zone itself is no closest encloser: %q", ce)
	}
}

// question limits a change to the replies for one type, so the chain above
// stays whole.
func question(qtype uint16, fn func(*dns.Msg)) func(*dns.Msg) {
	return func(m *dns.Msg) {
		if m.Question[0].Qtype == qtype {
			fn(m)
		}
	}
}

// TestReturnCode: the return code is not signed. Beside a valid record it
// says nothing, so it cannot hide one (a TLSA record above all).
func TestReturnCode(t *testing.T) {
	w := testWorld(t)
	flip := question(dns.TypeA, func(m *dns.Msg) { m.Rcode = dns.RcodeNameError })

	for _, name := range []string{"www.a.test.", "www.b.test.", "x.wild.a.test.", "alias.a.test."} {
		m, st, err := w.resolve(flip, name, dns.TypeA)
		if err != nil || st != Secure || m.Rcode != dns.RcodeSuccess || len(m.Answer) == 0 {
			t.Errorf("%s: status %v, %v, %v", name, st, err, m)
		}
	}

	// A name that only has names below it exists.
	for _, name := range []string{"empty.a.test.", "empty.b.test."} {
		if _, st, err := w.resolve(flip, name, dns.TypeA); err != nil || st != Bogus {
			t.Errorf("%s denied: status %v, %v", name, st, err)
		}
	}
}

// TestWildcardReach: a wildcard's record does not answer for a name below
// another existing one, nor for a name that exists itself (RFC 4592 §3.3.1).
func TestWildcardReach(t *testing.T) {
	w := newWorld(t, &testZone{name: "."},
		&testZone{name: "n.", records: "*.n. 600 IN A 192.0.2.4\nb.n. 600 IN MX 10 b.n.\ndeep.ent.n. 600 IN A 192.0.2.5"},
		&testZone{name: "h.", nsec3: true, records: "*.h. 600 IN A 192.0.2.4\nb.h. 600 IN MX 10 b.h.\ndeep.ent.h. 600 IN A 192.0.2.5"})

	for _, zone := range []string{"n.", "h."} {
		z := w.zones[zone]

		if _, st, err := w.resolve(nil, "free."+zone, dns.TypeA); err != nil || st != Secure {
			t.Errorf("the wildcard of %s: status %v, %v", zone, st, err)
		}

		for _, name := range []string{"x.b." + zone, "ent." + zone, "x.ent." + zone} {
			replay := question(dns.TypeA, func(m *dns.Msg) {
				m.Rcode, m.Answer, m.Ns = dns.RcodeSuccess, nil, nil

				for _, rr := range copies(z.sets["*."+zone][dns.TypeA]) {
					rr.Header().Name = name
					m.Answer = append(m.Answer, rr)
				}

				// Every signed proof the zone has.
				for _, sets := range z.sets {
					m.Ns = append(append(m.Ns, copies(sets[dns.TypeNSEC])...), copies(sets[dns.TypeNSEC3])...)
				}
			})

			if _, st, err := w.resolve(replay, name, dns.TypeA); err != nil || st != Bogus {
				t.Errorf("%s from the wildcard: status %v, %v", name, st, err)
			}
		}
	}
}

// TestForeignClass: only records of the Internet class take part, and one of
// another class neither replaces a signed record nor stops the validator.
func TestForeignClass(t *testing.T) {
	w := testWorld(t)

	for _, zone := range []string{"a.test.", "b.test."} {
		for what, keep := range map[string]bool{"beside the signed one": true, "alone": false} {
			tamper := question(dns.TypeA, func(m *dns.Msg) {
				var forged []dns.RR

				for _, rr := range w.answer("www."+zone, dns.TypeMX).Ns {
					switch r := rr.(type) {
					case *dns.NSEC:
						r.TypeBitMap = []uint16{dns.TypeMX}
					case *dns.NSEC3:
						r.TypeBitMap = []uint16{dns.TypeMX}
					default:
						if !keep {
							continue
						}

						forged = append(forged, rr)

						continue
					}

					good := dns.Copy(rr)
					rr.Header().Class = dns.ClassCHAOS
					forged = append(forged, rr)

					if keep {
						for _, o := range w.answer("www."+zone, dns.TypeMX).Ns {
							if o.Header().Name == good.Header().Name && o.Header().Rrtype == good.Header().Rrtype {
								forged = append(forged, o)
							}
						}
					}
				}

				m.Answer, m.Ns = nil, forged
			})

			if _, st, err := w.resolve(tamper, "www."+zone, dns.TypeA); err != nil || st != Bogus {
				t.Errorf("%s in %s: status %v, %v", what, zone, st, err)
			}
		}
	}
}

// TestOptOutNeedsWildcardProof: a missing name under opt-out counts only once
// the zone shows that no wildcard stands for it (RFC 5155 §8.4).
func TestOptOutNeedsWildcardProof(t *testing.T) {
	z := &zone{name: "test."}
	j := &job{Validator: New(nil, nil), hashed: map[hashKey]string{}}

	// A span that holds one hash alone, or starts at it.
	record := func(name string, match bool) *dns.NSEC3 {
		h := dns.HashName(name, dns.SHA1, 0, "")

		owner := h[:len(h)-1]
		if match {
			owner = h
		}

		return &dns.NSEC3{Hdr: dns.RR_Header{Name: owner + ".test."}, Hash: dns.SHA1, Flags: 1, NextDomain: h + "0", TypeBitMap: []uint16{dns.TypeA}}
	}

	p := proofSet{nsec3: []*dns.NSEC3{record("b.test.", true), record("x.b.test.", false)}}
	if got := p.noName(j, z, "x.b.test."); got != notProven {
		t.Errorf("without the wildcard: %v", got)
	}

	p.nsec3 = append(p.nsec3, record("*.b.test.", false))
	if got := p.noName(j, z, "x.b.test."); got != provenOptOut {
		t.Errorf("with the wildcard: %v", got)
	}
}

// TestNegativeLifetime: a missing record is remembered no longer than its
// proof is valid.
func TestNegativeLifetime(t *testing.T) {
	w := testWorld(t)
	short := question(dns.TypeAAAA, func(m *dns.Msg) {
		for _, rr := range m.Ns {
			if h := rr.Header(); h.Rrtype == dns.TypeNSEC {
				h.Ttl = 7
			}
		}
	})

	m, st, err := w.resolve(short, "www.a.test.", dns.TypeAAAA)
	if err != nil || st != Secure || len(m.Ns) != 1 || m.Ns[0].Header().Ttl != 7 {
		t.Errorf("status %v, %v, %v", st, err, m)
	}
}

// TestManyProofs: a reply full of names to check is refused, not worked off.
func TestManyProofs(t *testing.T) {
	w := testWorld(t)
	flood := question(dns.TypeAAAA, func(m *dns.Msg) {
		var junk []dns.RR

		for i := range 400 {
			rr, _ := dns.NewRR("n" + strings.Repeat("x", i%40) + string(rune('a'+i%26)) + ".a.test. 60 IN NSEC a.test. A")
			junk = append(junk, rr)
		}

		m.Ns = append(junk, m.Ns...)
	})

	if _, st, err := w.resolve(flood, "www.a.test.", dns.TypeAAAA); st != Bogus {
		t.Errorf("status %v, %v", st, err)
	}
}
