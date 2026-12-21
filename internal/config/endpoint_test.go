package config

import "testing"

// TestPrivateEndpoints: an unauthenticated protocol's TCP endpoint is on
// loopback, and with network private also on a private address or a
// host name; a public address is never allowed.
func TestPrivateEndpoints(t *testing.T) {
	for _, tc := range []struct {
		endpoint, network string
		ok                bool
	}{
		{"unix:/run/pfxhttp/map.sock", "", true},
		{"127.0.0.1:23450", "", true},
		{"[::1]:23450", "loopback", true},
		{"10.20.0.5:23450", "", false},
		{"10.20.0.5:23450", NetworkPrivate, true},
		{"[fd00::5]:23450", NetworkPrivate, true},
		{"[::ffff:192.168.1.5]:23450", NetworkPrivate, true},
		{"pfxhttp:23450", "", false},
		{"pfxhttp:23450", NetworkPrivate, true},
		{"policy.internal.example:23450", NetworkPrivate, true},
		{"192.0.2.1:23450", NetworkPrivate, false},
		{"[2001:db8::1]:23450", NetworkPrivate, false},
		{"-bad:23450", NetworkPrivate, false},
		{"bad_name:23450", NetworkPrivate, false},
		{"pfxhttp:0", NetworkPrivate, false},
		{"unix:map.sock", NetworkPrivate, false},
	} {
		if got := validLookupEndpoint(tc.endpoint, tc.network); got != tc.ok {
			t.Errorf("%s (%q): %v, want %v", tc.endpoint, tc.network, got, tc.ok)
		}
	}
}
