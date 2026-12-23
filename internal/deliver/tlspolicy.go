package deliver

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"slices"
	"strings"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/lookup"
	"github.com/croessner/switchpost/smtp"
)

// Reasons of a TLS policy map (M12.2). The recipient waits: no weaker policy
// takes the place of the one the map should have named.
const (
	reasonPolicyLookup  = "route.tls_policy_lookup"  // the map did not answer
	reasonPolicyUnknown = "route.tls_policy_unknown" // it names no profile
	reasonPolicyMissing = "route.tls_policy_missing" // a fixed next hop is not in it
)

// tlsProfile is a compiled smtp.tls_profiles entry.
type tlsProfile struct {
	tls      *smtp.ClientTLS
	daneOnly bool
	version  string
}

// tlsVersion names a policy by its content.
func tlsVersion(policy string, profile config.Ref, pins []string) string {
	sum := sha256.Sum256([]byte(policy + "\x00" + string(profile) + "\x00" + strings.Join(pins, "\x00")))

	return hex.EncodeToString(sum[:8])
}

func tlsProfiles(ic config.Instance, profiles map[string]config.TLSProfile) (map[string]tlsProfile, error) {
	out := map[string]tlsProfile{}

	for name, o := range ic.OutboundTLS {
		// The name to verify comes with the next hop.
		ct, err := routeTLS(config.Route{NextHop: "mx", TLSPolicy: o.TLSPolicy, TLSProfile: o.TLSProfile, SPKI: o.SPKI}, profiles)
		if err != nil {
			return nil, err
		}

		out[name] = tlsProfile{tls: ct, daneOnly: o.TLSPolicy == "dane_only", version: tlsVersion(o.TLSPolicy, o.TLSProfile, o.SPKI)}
	}

	return out, nil
}

// withPolicy gives the route the TLS policy its map names for hop, a fixed
// next hop with its port or an exchanger's domain. A miss keeps the policy
// of an mx route; a fixed next hop has none beside its map. The reason tells
// why the recipients wait instead.
func (a *run) withPolicy(ctx context.Context, route Route, hop string) (Route, string) {
	if route.PolicyMap == "" {
		return route, ""
	}

	m := a.g.policies[route.PolicyMap]
	if m == nil {
		return route, reasonPolicyLookup
	}

	res := m.Lookup(ctx, config.PolicyKey(hop))

	switch {
	case res.Kind == lookup.Miss && route.MX && (route.Hop == nil || !route.Hop.fixed):
		return route, ""
	case res.Failed():
		a.s.cfg.Log.Error("TLS policy lookup failed", "queue_id", a.l.QueueID, "route", a.l.Route, "map", route.PolicyMap, "result", res.Kind.String())

		return route, reasonPolicyLookup
	}

	if res.Kind == lookup.Miss {
		a.s.cfg.Log.Error("the TLS policy map does not know the next hop", "queue_id", a.l.QueueID, "route", a.l.Route, "map", route.PolicyMap, "next_hop", hop)

		return route, reasonPolicyMissing
	}

	if v := res.Items(); len(v) == 1 {
		if p, ok := a.g.tlsProfiles[v[0]]; ok && (route.MX || !p.daneOnly) {
			route.TLS, route.TLSName, route.TLSVersion, route.DANEOnly = p.tls, v[0], p.version, p.daneOnly
			if !route.MX {
				route.TLS = withServerName(p.tls, hopHost(hop))
			}

			return route, ""
		}
	}

	a.s.cfg.Log.Error("TLS policy map names no policy", "queue_id", a.l.QueueID, "route", a.l.Route, "map", route.PolicyMap, "next_hop", hop)

	return route, reasonPolicyUnknown
}

// authenticates reports a policy that identifies the peer by a certificate
// or by pins.
func authenticates(ct *smtp.ClientTLS) bool {
	return ct != nil && ct.Required && ct.Config != nil && (!ct.Config.InsecureSkipVerify || ct.Config.VerifyConnection != nil)
}

// pinVerifiedTLS trusts exactly the public keys whose SHA-256 it lists: the pins
// replace the chain and the name, and no valid chain replaces them.
func pinVerifiedTLS(host string, pins []string) *smtp.ClientTLS {
	keys := make([]string, len(pins))
	for i, p := range pins {
		keys[i] = config.FingerprintKey(p)
	}

	cfg := &tls.Config{
		ServerName:         host,
		InsecureSkipVerify: true, //nolint:gosec // VerifyConnection checks the pins instead
		MinVersion:         tls.VersionTLS12,
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) > 0 && slices.Contains(keys, spkiSHA256(cs.PeerCertificates[0])) {
				return nil
			}

			return errPinMismatch
		},
	}

	return &smtp.ClientTLS{Config: cfg, Required: true}
}

func spkiSHA256(c *x509.Certificate) string {
	sum := sha256.Sum256(c.RawSubjectPublicKeyInfo)

	return hex.EncodeToString(sum[:])
}

// pinMismatch is the TLS failure kind of a next hop without a pinned key.
type pinMismatch struct{}

var errPinMismatch error = pinMismatch{}

func (pinMismatch) Error() string { return "tls: no pin matches the public key of the peer" }

// TLSFailureKind classifies the error for smtp.TLSFailure.
func (pinMismatch) TLSFailureKind() string { return "fingerprint" }

// both demands what an exchanger's domain published and the route's own pins.
func both(published, route *smtp.ClientTLS) *smtp.ClientTLS {
	if route == nil || route.Config == nil || route.Config.VerifyConnection == nil {
		return published
	}

	first, second := published.Config.VerifyConnection, route.Config.VerifyConnection
	cfg := published.Config.Clone()
	cfg.VerifyConnection = func(cs tls.ConnectionState) error {
		if first != nil {
			if err := first(cs); err != nil {
				return err
			}
		}

		return second(cs)
	}

	return &smtp.ClientTLS{Config: cfg, Required: true}
}
