package dnssec

import (
	"bytes"
	"crypto"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"io"
	"math/big"
	"slices"

	"github.com/miekg/dns"
)

// Some zones, several top level domains among them, sign with RSA keys whose
// public exponent is 2^32+1. Go's crypto/rsa takes no exponent above 2^31-1,
// so such a signature is checked here, which needs the public operation only.

const (
	minModulus  = 1024 / 8 // RFC 5702 §2
	maxModulus  = 4096 / 8
	maxExponent = 8 // octets; a longer one only costs time
)

// largeExponent reads a key whose exponent is too large for crypto/rsa.
func largeExponent(key *dns.DNSKEY) (n, e *big.Int, ok bool) {
	if key.Algorithm != dns.RSASHA256 && key.Algorithm != dns.RSASHA512 {
		return nil, nil, false
	}

	b, err := base64.StdEncoding.DecodeString(key.PublicKey)
	// The one-octet length form holds every exponent of interest (RFC 3110
	// §2).
	if err != nil || len(b) < 1 || b[0] == 0 || len(b) <= 1+int(b[0]) {
		return nil, nil, false
	}

	exp, mod := b[1:1+int(b[0])], b[1+int(b[0]):]

	e, n = new(big.Int).SetBytes(exp), new(big.Int).SetBytes(mod)
	if len(exp) > maxExponent || e.IsInt64() && e.Int64() <= 1<<31-1 || e.Bit(0) == 0 || n.Bit(0) == 0 || n.BitLen() < minModulus*8 || n.BitLen() > maxModulus*8 {
		return nil, nil, false
	}

	return n, e, true
}

// verifyLarge checks a signature by a key with a large exponent (RFC 5702,
// RFC 8017 §8.2.2).
func verifyLarge(key *dns.DNSKEY, sig *dns.RRSIG, set []dns.RR) bool {
	n, e, ok := largeExponent(key)
	if !ok {
		return false
	}

	s, err := base64.StdEncoding.DecodeString(sig.Signature)
	if err != nil {
		return false
	}

	hash, digest, ok := signedDigest(sig, set)
	if !ok {
		return false
	}

	size := (n.BitLen() + 7) / 8
	v := new(big.Int).SetBytes(s)

	if len(s) != size || v.Cmp(n) >= 0 {
		return false
	}

	want, ok := encoded(hash, digest, size)
	got := new(big.Int).Exp(v, e, n).FillBytes(make([]byte, size))

	return ok && subtle.ConstantTimeCompare(got, want) == 1
}

// signedDigest is the digest a signature covers (RFC 4034 §3.1.8.1). The DNS
// library builds the canonical data only while it signs, so this takes the
// digest from a signer that signs nothing.
func signedDigest(sig *dns.RRSIG, set []dns.RR) (crypto.Hash, []byte, bool) {
	name := dns.CanonicalName(set[0].Header().Name)
	if int(sig.Labels) < labels(name) {
		name = star(ancestor(name, int(sig.Labels)))
	}

	records := make([]dns.RR, len(set))

	for i, rr := range set {
		records[i] = dns.Copy(rr)
		records[i].Header().Name = name
	}

	var t taker

	like := &dns.RRSIG{Algorithm: sig.Algorithm, KeyTag: sig.KeyTag, SignerName: sig.SignerName, OrigTtl: sig.OrigTtl, Expiration: sig.Expiration, Inception: sig.Inception}
	if err := like.Sign(&t, records); !errors.Is(err, errTaken) || like.Labels != sig.Labels || like.OrigTtl != sig.OrigTtl {
		return 0, nil, false
	}

	return t.hash, t.digest, true
}

var errTaken = errors.New("dnssec: digest taken")

// taker keeps the digest it is asked to sign.
type taker struct {
	hash   crypto.Hash
	digest []byte
}

func (*taker) Public() crypto.PublicKey { return nil }

// Sign implements crypto.Signer.
func (t *taker) Sign(_ io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	t.hash, t.digest = opts.HashFunc(), slices.Clone(digest)

	return nil, errTaken
}

// encoded is the EMSA-PKCS1-v1_5 encoding of a digest (RFC 8017 §9.2).
func encoded(h crypto.Hash, digest []byte, size int) ([]byte, bool) {
	prefix := map[crypto.Hash][]byte{
		crypto.SHA256: {0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20},
		crypto.SHA512: {0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03, 0x05, 0x00, 0x04, 0x40},
	}[h]
	t := append(slices.Clone(prefix), digest...)

	if len(prefix) == 0 || size < len(t)+11 {
		return nil, false
	}

	out := append([]byte{0, 1}, bytes.Repeat([]byte{0xff}, size-len(t)-3)...)

	return append(append(out, 0), t...), true
}
