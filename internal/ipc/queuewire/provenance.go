package queuewire

import (
	"encoding/json"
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
}

// MaxProvenance bounds an encoded Provenance: two origins of seven values
// of at most 255 octets.
const MaxProvenance = 4096

// Encode is the stored form; empty for an empty record and for one that
// does not decode again, which is then unknown.
func (p Provenance) Encode() string {
	if p.Client == nil && p.Forwarded == nil {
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

	if d.Decode(&p) != nil || d.More() || !p.Client.valid() || !p.Forwarded.valid() {
		return Provenance{}, false
	}

	return p, true
}

func (o *Origin) valid() bool {
	if o == nil {
		return true
	}

	for _, v := range []string{o.Name, o.Addr, o.Port, o.Proto, o.Helo, o.Ident, o.Source} {
		if len(v) > 255 || strings.ContainsFunc(v, func(r rune) bool { return r <= ' ' || r > '~' }) {
			return false
		}
	}

	return true
}
