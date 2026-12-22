package receive

import (
	"context"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/lookup"
	"github.com/croessner/switchpost/smtp"
)

// identityMap maps a verified client key to a partner (M10.4, ARCHITECTURE
// "Explicit inbound and outbound TLS partner mapping"). The partner only
// feeds smtpd.partner of a relay rule: it is no login and no permission.
type identityMap struct {
	name string
	m    lookup.Map
}

func identityMaps(ic config.Instance, lk *lookups) map[string]identityMap {
	out := map[string]identityMap{}

	for name, l := range ic.Listeners {
		if l.IdentityMap == "" {
			continue
		}

		out[name] = identityMap{name: l.IdentityMap, m: lk.build(ic, l.IdentityMap, keyMap)}
	}

	return out
}

// keyMap is an identity map with static keys in the form of the queried one.
func keyMap(m config.LookupMap, dynamic lookup.Map) lookup.Map {
	if m.Dynamic() {
		return dynamic
	}

	s := lookup.Static{}
	for k, v := range m.Entries {
		s[config.FingerprintKey(k)] = v
	}

	return s
}

// identify asks for the client's partner at each MAIL, so a changed map
// applies from the next transaction. Only a certificate this server
// verified is a key; an intermediary's never stands for the client XCLIENT
// names. On a listener that requires certificates an unknown key is
// refused, elsewhere it is no partner. A failed or invalid answer defers.
func (s *session) identify(ctx context.Context) smtp.Reply {
	s.partner = ""

	if s.p.Rules == nil {
		return smtp.Reply{}
	}

	id, ok := s.p.Rules.identities[s.listener]
	if !ok || s.spki == "" {
		return smtp.Reply{}
	}

	ctx, cancel := context.WithTimeout(ctx, s.p.Rules.limit("mail_from"))
	defer cancel()

	res := id.m.Lookup(ctx, s.spki)

	switch {
	case res.Kind == lookup.Miss:
		s.logger().Info("client certificate without a partner", "listener", s.listener, "map", id.name)

		if s.tlsInfo.mandatory {
			return replyPartnerUnknown
		}

		return smtp.Reply{}
	case res.Failed():
		s.p.Rules.lookupFailed("identity", id.name, res)

		return replySenderDefer
	}

	if v := res.Items(); len(v) == 1 && config.ValidPartner(v[0]) {
		s.partner = v[0]

		return smtp.Reply{}
	}

	s.p.Rules.lookupFailed("identity", id.name, lookup.Result{Kind: lookup.Contract, Detail: "not one partner name"})

	return replySenderDefer
}
