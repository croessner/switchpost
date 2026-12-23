package queuewire

import (
	"strings"
	"testing"
)

// TestProvenance: the stored form keeps the facts of the acceptance here and at the
// source, drops a value it cannot hold rather than the record, and always fits.
func TestProvenance(t *testing.T) {
	at := &Accepted{Session: "S1", Listener: "mx 1", Ingress: "smtp", Origin: "external", Kind: "mail", Revision: "abc"}
	from := &Accepted{Instance: "submission", QueueID: "Q9", Session: "S0", AtMs: 5, Account: strings.Repeat("a", 97)}

	p, ok := DecodeProvenance(Provenance{Accepted: at, Source: from}.Encode())
	if !ok || *p.Accepted != (Accepted{Session: "S1", Ingress: "smtp", Origin: "external", Kind: "mail", Revision: "abc"}) || *p.Source != (Accepted{Instance: "submission", QueueID: "Q9", Session: "S0", AtMs: 5}) {
		t.Errorf("%+v %+v", p.Accepted, p.Source)
	}

	if at.Listener != "mx 1" {
		t.Error("encoding changed the record")
	}

	if got := (Provenance{Accepted: &Accepted{}}).Encode(); got != "" {
		t.Errorf("an empty record: %q", got)
	}

	v, w := strings.Repeat(`"`, 255), strings.Repeat("x", 96)
	o := &Origin{v, v, v, v, v, v, v}
	a := &Accepted{Instance: w, QueueID: w, Session: w, Listener: w, Ingress: w, Origin: w, Kind: w, Account: w, Revision: w, AtMs: 1 << 62}

	if s := (Provenance{Client: &Origin{Name: strings.Repeat("x", 255)}, Accepted: a, Source: a}).Encode(); s == "" {
		t.Error("two full acceptances do not fit")
	}

	if s := (Provenance{Client: o, Forwarded: o, Accepted: a, Source: a}).Encode(); len(s) > MaxProvenance {
		t.Errorf("%d octets", len(s))
	}

	for _, bad := range []string{`{"accepted":{"session":"a b"}}`, `{"source":{"at_ms":-1}}`, `{"accepted":{"other":"x"}}`} {
		if _, ok := DecodeProvenance(bad); ok {
			t.Errorf("%s is accepted", bad)
		}
	}
}
