package queuewire

import (
	"encoding/json"
	"slices"
	"strings"
)

// Origin is where a message came from, for a next hop's logs or access
// rules (Postfix XFORWARD_README, XCLIENT_README): attribute values in the
// form of these commands before xtext encoding, "" when unknown.
type Origin struct {
	Name   string `json:"name,omitempty"`
	Addr   string `json:"addr,omitempty"`
	Port   string `json:"port,omitempty"`
	Proto  string `json:"proto,omitempty"`
	Helo   string `json:"helo,omitempty"`
	Ident  string `json:"ident,omitempty"`
	Source string `json:"source,omitempty"`
}

// Provenance keeps what the session itself saw or was told by XCLIENT apart
// from what an authorized hop forwarded with XFORWARD. It is context only
// and grants nothing.
type Provenance struct {
	Client    *Origin `json:"client,omitempty"`
	Forwarded *Origin `json:"forwarded,omitempty"`
	// Accepted says how this instance took the message, Source how the instance
	// did that handed it over (M18).
	Accepted *Accepted `json:"accepted,omitempty"`
	Source   *Accepted `json:"source,omitempty"`
}

// Accepted are the facts of an acceptance that a retry, a hold, a report and an
// internal handoff keep. They document and grant nothing.
type Accepted struct {
	// Instance and QueueID name the job at the source of a handoff.
	Instance string `json:"instance,omitempty"`
	QueueID  string `json:"queue_id,omitempty"`
	// Session is the receiving session; a report has that of its original.
	Session string `json:"session,omitempty"`
	// Listener and Ingress are the listener and what it serves: smtp,
	// submission, lmtp, relay or jmap; empty for what the system made.
	Listener string `json:"listener,omitempty"`
	Ingress  string `json:"ingress,omitempty"`
	// Origin is external or system, Kind mail, report or alert.
	Origin string `json:"origin,omitempty"`
	Kind   string `json:"kind,omitempty"`
	// Account is the authenticated account at the source of a handoff.
	Account string `json:"account,omitempty"`
	// Revision names the configuration whose rules admitted the message.
	Revision string `json:"revision,omitempty"`
	// AtMs is the acceptance at the source, in milliseconds since the epoch.
	AtMs int64 `json:"at_ms,omitempty"`
}

// clean drops what the stored form cannot hold.
func (a *Accepted) clean() *Accepted {
	if a == nil {
		return nil
	}

	c := *a
	for _, v := range c.values() {
		if !plain(*v, 96) {
			*v = ""
		}
	}

	if c == (Accepted{}) {
		return nil
	}

	return &c
}

func (a *Accepted) values() []*string {
	return []*string{&a.Instance, &a.QueueID, &a.Session, &a.Listener, &a.Ingress, &a.Origin, &a.Kind, &a.Account, &a.Revision}
}

func (a *Accepted) valid() bool {
	return a == nil || a.AtMs >= 0 && !slices.ContainsFunc(a.values(), func(v *string) bool { return !plain(*v, 96) })
}

// MaxProvenance bounds an encoded Provenance: two origins of seven values
// of at most 255 octets, and two acceptances of nine at most 96.
const MaxProvenance = 6144

// Encode is the stored form; empty for an empty record and for one that
// does not decode again, which is then unknown.
func (p Provenance) Encode() string {
	p.Accepted, p.Source = p.Accepted.clean(), p.Source.clean()

	if p == (Provenance{}) {
		return ""
	}

	b, err := json.Marshal(p)
	if err != nil {
		return ""
	}

	if _, ok := DecodeProvenance(string(b)); !ok {
		return ""
	}

	return string(b)
}

// DecodeProvenance reads and checks a stored form; empty is an empty
// record.
func DecodeProvenance(s string) (Provenance, bool) {
	var p Provenance

	if s == "" {
		return p, true
	}

	if len(s) > MaxProvenance {
		return p, false
	}

	d := json.NewDecoder(strings.NewReader(s))
	d.DisallowUnknownFields()

	if d.Decode(&p) != nil || d.More() || !p.Client.valid() || !p.Forwarded.valid() || !p.Accepted.valid() || !p.Source.valid() {
		return Provenance{}, false
	}

	return p, true
}

func (o *Origin) valid() bool {
	if o == nil {
		return true
	}

	return !slices.ContainsFunc([]string{o.Name, o.Addr, o.Port, o.Proto, o.Helo, o.Ident, o.Source}, func(v string) bool { return !plain(v, 255) })
}

// plain reports a value of at most limit visible ASCII characters.
func plain(v string, limit int) bool {
	return len(v) <= limit && !strings.ContainsFunc(v, func(r rune) bool { return r <= ' ' || r > '~' })
}
