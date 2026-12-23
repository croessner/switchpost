package queuewire

import "testing"

// TestRouteOverride: the stored form is canonical, bounded and names only what
// a route can be told.
func TestRouteOverride(t *testing.T) {
	yes := true

	for _, o := range []RouteOverride{{}, {NextHop: "mx.example.org", Port: 2525, MXLookup: &yes, SourceIP: "192.0.2.1", TLS: "verified"}, {NextHop: "2001:db8::1"}, {TLS: "none", Relaxed: true}} {
		got, ok := DecodeRouteOverride(o.Encode())
		if !ok || got.Encode() != o.Encode() {
			t.Errorf("%+v: %+v %t", o, got, ok)
		}
	}

	for _, s := range []string{`{"nextHop":"a b"}`, `{"nextHop":"-a.test"}`, `{"nextHop":"a..b"}`, `{"nextHop":"fe80::1%en0"}`, `{"nextHop":"300.1.1.1"}`, `{"port":70000}`, `{"tls":"maybe"}`, `{"sourceIp":"host"}`, `{"sourceIp":"0.0.0.0"}`, `{"more":1}`, `{} {}`} {
		if o, ok := DecodeRouteOverride(s); ok {
			t.Errorf("%s: %+v", s, o)
		}
	}
}
