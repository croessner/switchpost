package dnsres

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// TestHasPTR: a PTR record, also behind a classless CNAME, is a yes;
// NXDOMAIN and an empty answer are a no; a failure and a bogus answer
// are errors.
func TestHasPTR(t *testing.T) {
	ptrZone := map[string]answerSpec{
		"25.2.0.192.in-addr.arpa.": {answers: []dnsmessage.Resource{rr("25.2.0.192.in-addr.arpa.", &dnsmessage.PTRResource{PTR: name("mx.example.")})}},
		"26.2.0.192.in-addr.arpa.": {answers: []dnsmessage.Resource{
			rr("26.2.0.192.in-addr.arpa.", &dnsmessage.CNAMEResource{CNAME: name("26.0-63.2.0.192.in-addr.arpa.")}),
			rr("26.0-63.2.0.192.in-addr.arpa.", &dnsmessage.PTRResource{PTR: name("host.example.")}),
		}},
		"27.2.0.192.in-addr.arpa.": {},
		"28.2.0.192.in-addr.arpa.": {rcode: dnsmessage.RCodeServerFailure},
		"29.2.0.192.in-addr.arpa.": {rcode: dnsmessage.RCodeServerFailure, ede: 6},
		"30.2.0.192.in-addr.arpa.": {answers: []dnsmessage.Resource{rr("other.in-addr.arpa.", &dnsmessage.PTRResource{PTR: name("x.example.")})}},
		"b.a.9.8.7.6.5.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa.": {answers: []dnsmessage.Resource{
			rr("b.a.9.8.7.6.5.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa.", &dnsmessage.PTRResource{PTR: name("v6.example.")}),
		}},
	}
	s := startDNS(t, func(q dnsmessage.Question, _ bool) answerSpec {
		if spec, ok := ptrZone[q.Name.String()]; ok {
			return spec
		}

		return answerSpec{rcode: dnsmessage.RCodeNameError}
	}, nil)
	r := udpResolver(t, s, 1, time.Second)

	for in, want := range map[string]string{
		"192.0.2.25": "yes", "::ffff:192.0.2.26": "yes", "2001:db8::567:89ab": "yes",
		"192.0.2.27": "no", "192.0.2.30": "no", "192.0.2.99": "no",
		"192.0.2.28": "error", "192.0.2.29": "error",
	} {
		ok, err := r.HasPTR(context.Background(), netip.MustParseAddr(in))

		got := "no"

		switch {
		case err != nil:
			got = "error"
		case ok:
			got = "yes"
		}

		if got != want {
			t.Errorf("%s: %s (%v), want %s", in, got, err, want)
		}
	}
}
