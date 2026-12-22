package dnssec

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/miekg/dns"
)

// zoneOf walks from the root to the zone that holds name's records; the DS
// records of a name belong to the zone above it. Below a delegation that is
// provably unsigned the zone has no keys.
func (j *job) zoneOf(ctx context.Context, name string, above bool) (*zone, error) {
	z, err := j.root(ctx)
	if err != nil {
		return nil, err
	}

	n := dns.CountLabel(name)
	if above {
		n--
	}

	for i := 1; i <= n; i++ {
		child := ancestor(name, i)

		e, err := j.cutAt(ctx, z, child)
		if err != nil {
			return nil, err
		}

		switch e.cut {
		case cutZone:
			z = e.zone
		case cutOpen:
			return &zone{name: child}, nil
		case cutNoName:
			return z, nil
		}
	}

	return z, nil
}

func (j *job) root(ctx context.Context) (*zone, error) {
	if e, ok := j.cached("."); ok {
		return e.zone, nil
	}

	z, ttl, err := j.keys(ctx, ".", j.anchors)
	if err != nil {
		return nil, err
	}

	j.keep(".", zoneEntry{cut: cutZone, zone: z}, ttl)

	return z, nil
}

func (v *Validator) cached(name string) (zoneEntry, bool) {
	v.mu.Lock()
	defer v.mu.Unlock()

	e, ok := v.zones[name]

	return e, ok && v.now().Before(e.until)
}

func (v *Validator) keep(name string, e zoneEntry, ttl uint32) {
	v.mu.Lock()
	defer v.mu.Unlock()

	now := v.now()

	if len(v.zones) >= maxZones {
		for k, old := range v.zones {
			if !now.Before(old.until) || len(v.zones) >= maxZones {
				delete(v.zones, k)
			}
		}
	}

	e.until = now.Add(min(time.Duration(ttl)*time.Second, maxZoneAge))
	v.zones[name] = e
}

// cutAt finds out what zone z says about child, the next name on the way
// down: a signed zone, an unsigned one, or neither.
func (j *job) cutAt(ctx context.Context, z *zone, child string) (zoneEntry, error) {
	if e, ok := j.cached(child); ok {
		return e, nil
	}

	m, err := j.query(ctx, child, dns.TypeDS)
	if err != nil {
		return zoneEntry{}, err
	}

	e, ttl, err := j.delegation(ctx, z, m, child)
	if err != nil {
		return zoneEntry{}, err
	}

	j.keep(child, e, ttl)

	return e, nil
}

func (j *job) delegation(ctx context.Context, z *zone, m *dns.Msg, child string) (zoneEntry, uint32, error) {
	if set := rrset(m.Answer, child, dns.TypeDS); len(set) > 0 {
		return j.signedDelegation(ctx, z, m, set, child)
	}

	// An alias here, or a DNAME record above, leaves no room for a zone.
	for name, t := child, dns.TypeCNAME; name != ""; name, t = parent(name), dns.TypeDNAME {
		set := rrset(m.Answer, name, t)
		if len(set) == 0 {
			continue
		}

		if _, err := j.verify(z, set, signatures(m.Answer, name, t)); err != nil {
			if t == dns.TypeCNAME && errors.Is(err, errBogus) {
				continue // one a DNAME record implies has no signature
			}

			return zoneEntry{}, 0, err
		}

		if t == dns.TypeCNAME {
			return zoneEntry{cut: cutNone}, set[0].Header().Ttl, nil
		}

		return zoneEntry{cut: cutNoName}, set[0].Header().Ttl, nil
	}

	return j.unsignedDelegation(z, m, child)
}

func (j *job) signedDelegation(ctx context.Context, z *zone, m *dns.Msg, set []dns.RR, child string) (zoneEntry, uint32, error) {
	sig, err := j.verify(z, set, signatures(m.Answer, child, dns.TypeDS))
	if err != nil {
		return zoneEntry{}, 0, err
	}

	if int(sig.Labels) != labels(child) {
		return zoneEntry{}, 0, fmt.Errorf("%w: DS records from a wildcard", errBogus)
	}

	var usable []*dns.DS

	for _, rr := range set {
		if ds := rr.(*dns.DS); supported(ds) {
			usable = append(usable, ds)
		}
	}

	ttl := set[0].Header().Ttl

	if len(usable) == 0 {
		return zoneEntry{cut: cutOpen}, ttl, nil
	}

	next, kttl, err := j.keys(ctx, child, usable)
	if err != nil {
		return zoneEntry{}, 0, err
	}

	return zoneEntry{cut: cutZone, zone: next}, min(ttl, kttl), nil
}

// unsignedDelegation reads the proof that child has no DS records.
func (j *job) unsignedDelegation(z *zone, m *dns.Msg, child string) (zoneEntry, uint32, error) {
	p := j.proofs(z, m)

	if m.Rcode == dns.RcodeNameError {
		switch p.noName(j, z, child) {
		case proven:
			return zoneEntry{cut: cutNoName}, p.ttl, nil
		case provenOptOut:
			return zoneEntry{cut: cutOpen}, p.ttl, nil
		}

		return zoneEntry{}, 0, j.unproven(child)
	}

	switch p.noData(j, z, child, dns.TypeDS) {
	case provenOptOut:
		return zoneEntry{cut: cutOpen}, p.ttl, nil
	case proven:
		if types, ok := p.typesAt(j, child); ok && has(types, dns.TypeNS) {
			return zoneEntry{cut: cutOpen}, p.ttl, nil
		}

		return zoneEntry{cut: cutNone}, p.ttl, nil
	}

	return zoneEntry{}, 0, j.unproven(child)
}

func (j *job) unproven(child string) error {
	if j.hashes > maxHashes {
		return ErrTooMuchWork
	}

	return fmt.Errorf("%w: no proof about the delegation of %s", errBogus, child)
}

// keys fetches a zone's keys and checks that one of the DS records names a
// key that signed them (RFC 4035 §5.2).
func (j *job) keys(ctx context.Context, name string, trusted []*dns.DS) (*zone, uint32, error) {
	m, err := j.query(ctx, name, dns.TypeDNSKEY)
	if err != nil {
		return nil, 0, err
	}

	set := rrset(m.Answer, name, dns.TypeDNSKEY)
	if len(set) > maxKeys || len(trusted) > maxKeys {
		return nil, 0, ErrTooMuchWork
	}

	z := &zone{name: name}

	var entry []*dns.DNSKEY

	for _, rr := range set {
		key := rr.(*dns.DNSKEY)
		if key.Flags&dns.ZONE == 0 || key.Flags&dns.REVOKE != 0 || key.Protocol != 3 || !algorithm(key.Algorithm) {
			continue
		}

		z.keys = append(z.keys, key)

		if named(key, trusted) {
			entry = append(entry, key)
		}
	}

	if len(entry) == 0 {
		return nil, 0, fmt.Errorf("%w: no key of %s matches its DS records", errBogus, name)
	}

	if _, err := j.verify(&zone{name: name, keys: entry}, set, signatures(m.Answer, name, dns.TypeDNSKEY)); err != nil {
		return nil, 0, err
	}

	return z, set[0].Header().Ttl, nil
}

func named(key *dns.DNSKEY, trusted []*dns.DS) bool {
	tag := key.KeyTag()

	for _, ds := range trusted {
		if ds.KeyTag != tag || ds.Algorithm != key.Algorithm {
			continue
		}

		if got := key.ToDS(ds.DigestType); got != nil && strings.EqualFold(got.Digest, ds.Digest) {
			return true
		}
	}

	return false
}
