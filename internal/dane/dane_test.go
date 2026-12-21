package dane

import (
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/testpki"
)

func parse(t *testing.T, der []byte) *x509.Certificate {
	t.Helper()

	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}

	return c
}

func sum256(b []byte) []byte { s := sha256.Sum256(b); return s[:] }
func sum512(b []byte) []byte { s := sha512.Sum512(b); return s[:] }

// TestVerifier (M3.4 WP-3): DANE-EE matches the leaf without name or
// validity checks; DANE-TA needs the anchor in the presented chain, a
// valid chain and a reference identifier; a mismatch is a MismatchError
// that names the "dane" kind (RFC 7672 §3).
func TestVerifier(t *testing.T) {
	ca := testpki.NewCA(t, "dane test CA")
	other := testpki.NewCA(t, "other CA")
	leaf := ca.Server(t, "mx.example.test")
	l := parse(t, leaf.Cert.Certificate[0])

	withCA := tls.ConnectionState{PeerCertificates: []*x509.Certificate{l, ca.Cert}}
	bare := tls.ConnectionState{PeerCertificates: []*x509.Certificate{l}}
	later := func() time.Time { return time.Now().Add(48 * time.Hour) }

	ee := Record{Usage: UsageDANEEE, Selector: SelectorSPKI, MatchingType: MatchSHA256, Data: sum256(l.RawSubjectPublicKeyInfo)}
	eeFull := Record{Usage: UsageDANEEE, Selector: SelectorCert, MatchingType: MatchFull, Data: l.Raw}
	ta := Record{Usage: UsageDANETA, Selector: SelectorCert, MatchingType: MatchSHA512, Data: sum512(ca.Cert.Raw)}
	taOther := Record{Usage: UsageDANETA, Selector: SelectorSPKI, MatchingType: MatchSHA256, Data: sum256(other.Cert.RawSubjectPublicKeyInfo)}

	for _, tc := range []struct {
		name  string
		rs    []Record
		names []string
		cs    tls.ConnectionState
		now   func() time.Time
		ok    bool
	}{
		{"EE by key", []Record{ee}, []string{"other.test"}, bare, nil, true},
		{"EE full certificate, expired", []Record{eeFull}, nil, bare, later, true},
		{"TA with name", []Record{ta}, []string{"mx.example.test"}, withCA, nil, true},
		{"TA second name", []Record{ta}, []string{"cname.test", "mx.example.test"}, withCA, nil, true},
		{"TA wrong name", []Record{ta}, []string{"mx.other.test"}, withCA, nil, false},
		{"TA expired", []Record{ta}, []string{"mx.example.test"}, withCA, later, false},
		{"TA not presented", []Record{ta}, []string{"mx.example.test"}, bare, nil, false},
		{"other TA", []Record{taOther}, []string{"mx.example.test"}, withCA, nil, false},
		{"no certificate", []Record{ee}, nil, tls.ConnectionState{}, nil, false},
	} {
		err := Verifier(tc.rs, tc.names, tc.now)(tc.cs)
		if (err == nil) != tc.ok {
			t.Errorf("%s: %v", tc.name, err)
		}

		var kinded interface{ TLSFailureKind() string }
		if err != nil && (!errors.Is(err, ErrMismatch) || !errors.As(err, &kinded) || kinded.TLSFailureKind() != "dane") {
			t.Errorf("%s: error class %v", tc.name, err)
		}
	}
}

// TestUsable (M3.4 WP-3): PKIX usages, unknown selectors or matching
// types and digests of the wrong length are unusable.
func TestUsable(t *testing.T) {
	good := make([]byte, 32)
	rs := []Record{
		{Usage: 3, Selector: 1, MatchingType: 1, Data: good},
		{Usage: 2, Selector: 0, MatchingType: 0, Data: []byte{1}},
		{Usage: 1, Selector: 1, MatchingType: 1, Data: good},
		{Usage: 0, Selector: 1, MatchingType: 1, Data: good},
		{Usage: 3, Selector: 2, MatchingType: 1, Data: good},
		{Usage: 3, Selector: 1, MatchingType: 3, Data: good},
		{Usage: 3, Selector: 1, MatchingType: 1, Data: good[:20]},
		{Usage: 3, Selector: 1, MatchingType: 0},
		{Usage: 255},
	}

	if got := Usable(rs); len(got) != 2 || got[0].Usage != 3 || got[1].Usage != 2 {
		t.Fatalf("%+v", got)
	}
}
