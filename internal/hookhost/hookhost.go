// Package hookhost builds MTA Hooks clients from hooks.registrations
// entries; receive uses it for the inbound stages and deliver for the
// outbound stages (draft-degennaro-mta-hooks-03).
package hookhost

import (
	"context"
	"net/netip"
	"net/url"
	"reflect"
	"strings"
	"time"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/credfile"
	"github.com/croessner/switchpost/internal/dkim2"
	"github.com/croessner/switchpost/internal/hooks"
)

// Reg is a compiled registration. Its client registers on first use and
// deletes the registration on Close (draft-03 §4.4).
type Reg struct {
	Name, Label string
	Client      *hooks.Client
	// Subs are the subscriptions as requested; the confirmed ones only
	// narrow them.
	Subs    []hooks.Subscription
	timeout time.Duration
	// MaxMessage is the largest message described to the scanner, and budget
	// bounds what all of them hold in memory at once.
	MaxMessage int64
	budget     *dkim2.Budget
}

// contentCost is what describing a message takes: its octets, its decoded
// parts, and the request with both in base64.
const contentCost = 6

// Reserve takes the memory for a message of size octets, waiting for it until
// ctx ends. A message above the limit is a failure of the scanner, as one above
// its maxMessageSize (§3).
func (r *Reg) Reserve(ctx context.Context, size int64) (release func(), err error) {
	need := contentCost * size
	if size > r.MaxMessage || need > r.budget.Size() {
		return nil, hooks.TooLarge()
	}

	if err := r.budget.Acquire(ctx, need); err != nil {
		return nil, err
	}

	return func() { r.budget.Release(need) }, nil
}

// Open builds the client of one registration of an MTA instance named
// hostname.
func Open(hostname, name string, h config.HookRegistration, tlsProfiles map[string]config.TLSProfile) (*Reg, error) {
	c := hooks.Config{
		Label: config.HookLabel(name, h), Name: hostname, Registration: h.RegistrationURL, Discovery: h.DiscoveryURL,
		Origins: h.Origins, Loopback: h.LoopbackPlaintext, Timeout: time.Duration(h.Timeout),
		TTL: time.Duration(h.TTL), RenewBefore: time.Duration(h.RenewBefore), MaxReply: h.MaxReplyBytes,
		Retries: int(h.MaxRetries), RetryBase: time.Duration(h.RetryInterval),
		Serialization: serializations[h.Serialization], HTTP3: h.HTTP3, MaxFailures: int(h.MaxFailures), FailurePause: time.Duration(h.PauseAfter),
	}

	target := h.RegistrationURL + h.DiscoveryURL // exactly one is set
	if u, err := url.Parse(target); err == nil && u.Scheme == "https" {
		// No fixed server name: each request verifies its own host, so a
		// hook endpoint at a configured other origin works (§4.2).
		tc, err := credfile.ClientTLS(tlsProfiles[string(h.TLSProfile)], "")
		if err != nil {
			return nil, err
		}

		c.TLS = tc
	}

	if h.Bearer.IsSet() {
		b, err := credfile.ReadSecret(h.Bearer, "hooks.bearer")
		if err != nil {
			return nil, err
		}

		c.Bearer = b
	}

	r := &Reg{Name: name, Label: c.Label, timeout: time.Duration(h.Timeout), MaxMessage: h.MaxMessageBytes, budget: dkim2.NewBudget(h.WorkingSetBytes)}

	for _, s := range h.Subscriptions {
		sub, err := Subscription(s)
		if err != nil {
			return nil, err
		}

		r.Subs = append(r.Subs, sub)
	}

	c.Subscriptions = r.Subs

	cl, err := hooks.New(c)
	if err != nil {
		return nil, err
	}

	r.Client = cl

	return r, nil
}

// Close deletes the registration within its timeout.
func (r *Reg) Close() {
	ctx, cancel := context.WithTimeout(context.Background(), r.timeout)
	defer cancel()

	r.Client.Close(ctx)
}

// Timeout is the registration's timeoutMs.
func (r *Reg) Timeout() time.Duration { return r.timeout }

// Subscribes reports whether a subscription lists stage.
func (r *Reg) Subscribes(stage string) bool {
	for _, s := range r.Subs {
		for _, st := range s.Stages {
			if st == stage {
				return true
			}
		}
	}

	return false
}

// Subscription compiles one requested subscription.
func Subscription(s config.HookSub) (hooks.Subscription, error) {
	sub := hooks.Subscription{Stages: s.Stages, OnFailure: s.OnFailure}

	for _, p := range s.Properties {
		ptr, err := hooks.ParsePointer(p)
		if err != nil {
			return sub, err
		}

		sub.Properties = append(sub.Properties, ptr)
	}

	for _, g := range s.Grants {
		ptr, err := hooks.ParsePointer(g.Path)
		if err != nil {
			return sub, err
		}

		hg := hooks.Grant{Path: ptr, Values: g.Values, Relax: g.Relax}
		if g.Max >= 0 {
			m := uint64(g.Max)
			hg.Max = &m
		}

		sub.Grants = append(sub.Grants, hg)
	}

	f, err := Filter(s.Filter)
	if err != nil {
		return sub, err
	}

	sub.Filter = f

	return sub, nil
}

// serializations are the media types of hooks.serialization.
var serializations = map[string]string{"": hooks.JSON, "json": hooks.JSON, "cbor": hooks.CBOR, "auto": hooks.Auto}

// Filter builds the filter of a subscription; none matches everything.
func Filter(f config.HookFilter) (hooks.Filter, error) {
	subs, err := each(f.Conditions, func(g config.HookFilterGroup) (hooks.Filter, error) {
		subs, err := each(g.Conditions, func(i config.HookFilterInner) (hooks.Filter, error) {
			subs, err := each(i.Conditions, func(c config.HookCondition) (hooks.Filter, error) { return condition(c) })

			return operator(i.Operator, subs, i.HookCondition, err)
		})

		return operator(g.Operator, subs, g.HookCondition, err)
	})

	return operator(f.Operator, subs, f.HookCondition, err)
}

func each[T any](list []T, build func(T) (hooks.Filter, error)) ([]hooks.Filter, error) {
	out := make([]hooks.Filter, 0, len(list))

	for _, e := range list {
		f, err := build(e)
		if err != nil {
			return nil, err
		}

		out = append(out, f)
	}

	return out, nil
}

func operator(op string, subs []hooks.Filter, c config.HookCondition, err error) (hooks.Filter, error) {
	switch {
	case err != nil:
		return hooks.Filter{}, err
	case op != "":
		return hooks.Filter{Operator: strings.ToUpper(op), Conditions: subs}, nil
	default:
		return condition(c)
	}
}

// condition builds one FilterCondition; an empty one matches everything.
func condition(f config.HookCondition) (hooks.Filter, error) {
	if reflect.ValueOf(f).IsZero() {
		return hooks.Filter{}, nil
	}

	c := &hooks.Condition{
		EnvelopeFrom: given(f.EnvelopeFrom), EnvelopeTo: given(f.EnvelopeTo), AuthLogin: given(f.AuthLogin), TLS: required(f.TLS), Authenticated: required(f.Authenticated),
		HasAttachment: required(f.HasAttachment), Text: given(f.Text), From: given(f.From), To: given(f.To), Cc: given(f.Cc), Bcc: given(f.Bcc),
		Subject: given(f.Subject), Body: given(f.Body), MinSize: given(uint64(max(f.MinSize, 0))), MaxSize: given(uint64(max(f.MaxSize, 0))),
	}

	if len(f.Header) > 0 {
		c.Header = f.Header
	}

	if f.ClientIP != "" {
		p, err := netip.ParsePrefix(f.ClientIP)
		if err != nil {
			return hooks.Filter{}, err
		}

		c.ClientIP = &p
	}

	if f.ServerPort > 0 && f.ServerPort <= 65535 {
		c.ServerPort = given(uint16(f.ServerPort))
	}

	return hooks.Filter{Cond: c}, nil
}

// given is a value that is set.
func given[T comparable](v T) *T {
	var zero T
	if v == zero {
		return nil
	}

	return &v
}

func required(v string) *bool {
	if v == "" {
		return nil
	}

	b := v == "required"

	return &b
}
