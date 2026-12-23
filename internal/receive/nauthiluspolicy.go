package receive

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/nauthilus"
)

// nauthilusEntry binds a Nauthilus Generic Policy API target into a
// stage list (ARCHITECTURE "Nauthilus Generic Policy API"). It asserts
// the confirmed account as subject, the recipient as resource at RCPT,
// the instance and protocol as environment and only the attributes the
// target lists; never a password, a token or content.
type nauthilusEntry struct {
	p        *nauthilus.Policy
	instance string
	attrs    []string
	timeout  time.Duration
}

func (n *nauthilusEntry) kind() string       { return "nauthilus" }
func (n *nauthilusEntry) needsContent() bool { return false }

// errObligation blocks a decision that carries an obligation: SwitchPost
// has no obligation handler, so it cannot be satisfied.
var errObligation = errors.New("nauthilus policy: unsupported obligation")

// The results an entry returns before overrides and defaults.
const (
	nauthilusPermit        = "nauthilus.permit"
	nauthilusDeny          = "nauthilus.deny"
	nauthilusNotApplicable = "nauthilus.not_applicable"
)

func (n *nauthilusEntry) call(ctx context.Context, req extRequest) (extResult, error) {
	if n.timeout > 0 {
		var cancel context.CancelFunc

		ctx, cancel = context.WithTimeout(ctx, n.timeout)
		defer cancel()
	}

	d, err := n.p.Evaluate(ctx, n.request(req))
	if err != nil {
		return extResult{}, err
	}

	// A DENY stays effective with obligations; any other effect with an
	// obligation is blocked (temporary failure).
	res := extResult{decision: []any{"decision_id", printableID(d.DecisionID), "effect", d.Effect, "obligations", d.Obligations}}

	switch {
	case d.Effect == nauthilus.EffectDeny:
		res.action = nauthilusDeny
	case d.Obligations > 0:
		return extResult{}, fmt.Errorf("%w (decision %s)", errObligation, printableID(d.DecisionID))
	case d.Effect == nauthilus.EffectPermit:
		res.action = nauthilusPermit
	case d.Effect == nauthilus.EffectNotApplicable:
		res.action = nauthilusNotApplicable
	default: // indeterminate: always a temporary failure
		res.action = "defer"
	}

	return res, nil
}

// printableID is an ID of another service as far as a log takes it.
func printableID(v string) string {
	if len(v) > 128 || strings.ContainsFunc(v, func(r rune) bool { return r <= ' ' || r > '~' }) {
		return "invalid"
	}

	return v
}

func (n *nauthilusEntry) request(req extRequest) nauthilus.PolicyRequest {
	f := req.facts

	r := nauthilus.PolicyRequest{Service: "switchpost", Instance: n.instance, Protocol: "smtp", Attributes: map[string]nauthilus.Value{}}
	if f.ingress == "lmtp" {
		r.Protocol = "lmtp"
	}

	if f.account != "" {
		r.Subject = nauthilus.Entity{Type: "account", ID: f.account}
	}

	if req.rcpt != "" {
		r.Resource = nauthilus.Entity{Type: "recipient", ID: req.rcpt}
	}

	for _, a := range n.attrs {
		if v, ok := attributeValue(a, req); ok {
			r.Attributes[a] = v
		}
	}

	return r
}

// attributeValue is one nauthilus.attributes entry; an attribute the
// stage does not know is not sent.
func attributeValue(name string, req extRequest) (nauthilus.Value, bool) {
	f := req.facts

	switch name {
	case "stage":
		return nauthilus.String(req.stage), true
	case "listener":
		return nauthilus.String(f.listener), true
	case "client_ip":
		return nauthilus.String(addrString(f)), f.client.IsValid()
	case "helo_name":
		return nauthilus.String(f.helo), f.helo != ""
	case "sender":
		return nauthilus.String(f.sender), f.inMail
	case "recipient":
		return nauthilus.String(req.rcpt), req.rcpt != ""
	case "recipient_count":
		return nauthilus.Int(int64(f.rcpts)), f.inMail
	case "authenticated":
		return nauthilus.Bool(f.account != ""), true
	case "account":
		return nauthilus.String(f.account), f.account != ""
	case "tls_version":
		return nauthilus.String(strings.Replace(f.tlsVersion, "TLS ", "TLSv", 1)), f.tlsVersion != ""
	case "size":
		return nauthilus.Int(f.size), f.inMail
	default:
		return nauthilus.Value{}, false
	}
}

// openNauthilusPolicies builds one client per nauthilus.policies entry;
// nothing stays open on failure.
func openNauthilusPolicies(ic config.Instance, tlsProfiles map[string]config.TLSProfile) (map[string]*nauthilus.Policy, []func(), error) {
	out := map[string]*nauthilus.Policy{}

	var closers []func()

	fail := func(name string, err error) (map[string]*nauthilus.Policy, []func(), error) {
		for _, c := range closers {
			c()
		}

		return nil, nil, fmt.Errorf("nauthilus policy %s: %w", name, err)
	}

	for name, np := range ic.NauthilusPolicies {
		host := ""

		if np.Protocol == "https" {
			if u, err := url.Parse(np.Endpoint); err == nil {
				host = u.Hostname()
			}
		} else {
			host, _, _ = net.SplitHostPort(np.Endpoint)
		}

		tc, err := clientTLS(tlsProfiles[string(np.TLSProfile)], host)
		if err != nil {
			return fail(name, err)
		}

		c := nauthilus.PolicyConfig{Protocol: np.Protocol, Endpoint: np.Endpoint, TLS: tc, Namespace: np.Namespace, Action: np.Action}

		switch np.ServiceAuth.Method {
		case "basic":
			if c.BasicUser, err = readSecret(np.ServiceAuth.Username, "nauthilus.username"); err == nil {
				c.BasicPassword, err = readSecret(np.ServiceAuth.Password, "nauthilus.password")
			}
		case "bearer":
			c.Bearer, err = readSecret(np.ServiceAuth.Token, "nauthilus.token")
		}

		if err != nil {
			return fail(name, err)
		}

		p, err := nauthilus.NewPolicy(c)
		if err != nil {
			return fail(name, err)
		}

		out[name] = p
		closers = append(closers, p.Close)
	}

	return out, closers, nil
}

// nauthilusExt is the external entry of a rule naming a Nauthilus
// policy, or nil.
func nauthilusExt(ref string, o config.PolicyOverrides, instance string, ic config.Instance, clients map[string]*nauthilus.Policy) *extEntry {
	if ref == "" {
		return nil
	}

	overrides := map[string]string{}

	for k, v := range map[string]string{nauthilusPermit: o.Permit, nauthilusDeny: o.Deny, nauthilusNotApplicable: o.NotApplicable} {
		if v != "" {
			overrides[k] = v
		}
	}

	np := ic.NauthilusPolicies[ref]

	return &extEntry{
		ext:       &nauthilusEntry{p: clients[ref], instance: instance, attrs: np.Attributes, timeout: time.Duration(np.Timeout)},
		overrides: overrides,
		defaults:  map[string]string{nauthilusPermit: "continue", nauthilusDeny: "reject", nauthilusNotApplicable: "continue"},
	}
}
