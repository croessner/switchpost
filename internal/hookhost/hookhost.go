// Package hookhost builds MTA Hooks clients from hooks.registrations
// entries; receive uses it for the inbound stages and deliver for the
// outbound stages (draft-degennaro-mta-hooks-03).
package hookhost

import (
	"context"
	"net/netip"
	"net/url"
	"time"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/credfile"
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
}

// Open builds the client of one registration of an MTA instance named
// hostname.
func Open(hostname, name string, h config.HookRegistration, tlsProfiles map[string]config.TLSProfile) (*Reg, error) {
	c := hooks.Config{
		Label: config.HookLabel(name, h), Name: hostname, Registration: h.RegistrationURL, Discovery: h.DiscoveryURL,
		Origins: h.Origins, Loopback: h.LoopbackPlaintext, Timeout: time.Duration(h.Timeout),
		TTL: time.Duration(h.TTL), RenewBefore: time.Duration(h.RenewBefore), MaxReply: h.MaxReplyBytes,
		Retries: int(h.MaxRetries), RetryBase: time.Duration(h.RetryInterval),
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

	r := &Reg{Name: name, Label: c.Label, timeout: time.Duration(h.Timeout)}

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

// Filter builds the FilterCondition of a subscription; none matches
// everything.
func Filter(f config.HookFilter) (hooks.Filter, error) {
	c := &hooks.Condition{}
	set := false

	str := func(v string) *string {
		set = true

		return &v
	}

	if f.EnvelopeFrom != "" {
		c.EnvelopeFrom = str(f.EnvelopeFrom)
	}

	if f.EnvelopeTo != "" {
		c.EnvelopeTo = str(f.EnvelopeTo)
	}

	if f.AuthLogin != "" {
		c.AuthLogin = str(f.AuthLogin)
	}

	if f.ClientIP != "" {
		p, err := netip.ParsePrefix(f.ClientIP)
		if err != nil {
			return hooks.Filter{}, err
		}

		c.ClientIP, set = &p, true
	}

	if f.ServerPort > 0 && f.ServerPort <= 65535 {
		port := uint16(f.ServerPort)
		c.ServerPort, set = &port, true
	}

	if f.TLS != "" {
		v := f.TLS == "required"
		c.TLS, set = &v, true
	}

	if f.Authenticated != "" {
		v := f.Authenticated == "required"
		c.Authenticated, set = &v, true
	}

	if !set {
		return hooks.Filter{}, nil
	}

	return hooks.Filter{Cond: c}, nil
}
