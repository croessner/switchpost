package queuewire

import (
	"encoding/json"
	"net/netip"
	"strings"
)

// RouteOverride are the properties an MTA hook scanner set beside the name of a
// recipient's route (draft-degennaro-mta-hooks-03 §6.6, M14.3). A zero field
// takes its value from the named route. The queue stores it opaquely, binds the
// recipient to it as to the route and never sends recipients with different ones
// in one transaction.
type RouteOverride struct {
	NextHop string `json:"nextHop,omitempty"`
	Port    uint16 `json:"port,omitempty"`
	// MXLookup says whether NextHop is a domain whose exchangers are looked up.
	MXLookup *bool  `json:"mxLookup,omitempty"`
	SourceIP string `json:"sourceIp,omitempty"`
	// TLS is none, opportunistic, required or verified. Relaxed: the grant let
	// the scanner go below the route's and the destination's policy.
	TLS     string `json:"tls,omitempty"`
	Relaxed bool   `json:"relaxed,omitempty"`
}

// MaxRouteOverride bounds a stored form.
const MaxRouteOverride = 512

// TLSRank orders the values of RouteOverride.TLS from permissive to strict
// (§6.3), -1 for another one.
func TLSRank(v string) int {
	for i, x := range []string{"none", "opportunistic", "required", "verified"} {
		if v == x {
			return i
		}
	}

	return -1
}

// Hop reports an override of where the message goes.
func (o RouteOverride) Hop() bool { return o.NextHop != "" || o.Port != 0 || o.MXLookup != nil }

// Encode returns the stored form, empty without an override.
func (o RouteOverride) Encode() string {
	if o == (RouteOverride{}) {
		return ""
	}

	b, _ := json.Marshal(o)

	return string(b)
}

// DecodeRouteOverride reads and checks a stored form.
func DecodeRouteOverride(s string) (RouteOverride, bool) {
	var o RouteOverride

	if s == "" {
		return o, true
	}

	dec := json.NewDecoder(strings.NewReader(s))
	dec.DisallowUnknownFields()

	if len(s) > MaxRouteOverride || dec.Decode(&o) != nil || dec.More() || !o.valid() {
		return RouteOverride{}, false
	}

	return o, true
}

func (o RouteOverride) valid() bool {
	if o.NextHop != "" && !ValidHop(o.NextHop) || o.TLS != "" && TLSRank(o.TLS) < 0 {
		return false
	}

	if o.SourceIP != "" {
		if a, err := netip.ParseAddr(o.SourceIP); err != nil || a.Zone() != "" || a.IsUnspecified() {
			return false
		}
	}

	return true
}

const labelChars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_"

// ValidHop reports a host name or an IP address without a zone.
func ValidHop(s string) bool {
	if a, err := netip.ParseAddr(s); err == nil {
		return a.Zone() == ""
	}

	if len(s) > 253 || strings.Trim(s, "0123456789.") == "" {
		return false
	}

	for l := range strings.SplitSeq(s, ".") {
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' || strings.Trim(l, labelChars) != "" {
			return false
		}
	}

	return true
}
