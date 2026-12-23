package hooks

import (
	"encoding/base64"
	"slices"

	"github.com/croessner/switchpost/internal/mailobj"
)

// The message in a hook state (§5.5): "message" is the Email object,
// "rawMessage" the octets. Both are large, so a state holds only what the
// subscription may read or change.

// changeable are the members of message a patch may change; the others follow
// from them.
var changeable = []string{"headers", "bodyValues", "bodyStructure"}

// paths are what the subscription reads and changes.
func (s *Subscription) paths() []Pointer {
	out := slices.Clone(s.Properties)
	for _, g := range s.Grants {
		out = append(out, g.Path)
	}

	return out
}

func (s *Subscription) wants(name string) bool {
	return slices.ContainsFunc(s.paths(), func(p Pointer) bool {
		return len(p) > 0 && p[0] == "message" && (len(p) == 1 || p[1] == name)
	})
}

// Reads reports a subscription that reads or changes a top-level member.
func (s *Subscription) Reads(name string) bool {
	return slices.ContainsFunc(s.paths(), func(p Pointer) bool { return len(p) > 0 && p[0] == name })
}

// Relaxes reports a grant that lets the scanner move the member at a path in the
// permissive direction (§6.3).
func (s *Subscription) Relaxes(path ...string) bool {
	g := applying(s.Grants, Pointer(path))

	return g != nil && g.Relax
}

// NeedsContent reports a subscription that reads, changes or is matched by more
// of the message than its header fields and its size.
func (s *Subscription) NeedsContent() bool {
	return s.Reads("rawMessage") || s.Filter.NeedsMessage() || slices.ContainsFunc(s.paths(), func(p Pointer) bool {
		return len(p) > 0 && p[0] == "message" && (len(p) == 1 || p[1] != "headers" && p[1] != "size")
	})
}

// PutMessage describes m in the state.
func (s *Subscription) PutMessage(state map[string]any, m *mailobj.Message) {
	state["message"] = m.Object(func(name string) bool { return name == "headers" || name == "size" || s.wants(name) })

	if s.Reads("rawMessage") {
		state["rawMessage"] = m.Raw()
	}
}

// Changed builds the message a valid result describes, m itself without a
// change (§5.5, §9.7).
func Changed(m *mailobj.Message, orig any, res map[string]any) ([]byte, error) {
	if raw, ok := res["rawMessage"].([]byte); ok && !Equal(raw, Get2(orig, "rawMessage")) {
		if err := mailobj.CheckRaw(m.Raw(), raw); err != nil {
			return nil, err
		}

		return raw, nil
	}

	before, _ := Get2(orig, "message").(map[string]any)
	after, _ := res["message"].(map[string]any)

	return m.Change(before, after, Equal)
}

// bytesIn turns the base64 strings a JSON patch wrote at Bytes locations into
// octets (§1.3); in CBOR they are byte strings already. A value of another type
// there is invalid.
func bytesIn(res any, cbor bool) error {
	root, _ := res.(map[string]any)

	if v, ok := root["rawMessage"]; ok {
		b, err := octets(v, cbor, true)
		if err != nil {
			return err
		}

		root["rawMessage"] = b
	}

	return blobsIn(root["message"], cbor)
}

func blobsIn(v any, cbor bool) error {
	switch x := v.(type) {
	case map[string]any:
		for k, e := range x {
			if k == "blob" {
				b, err := octets(e, cbor, true)
				if err != nil {
					return err
				}

				x[k] = b

				continue
			}

			if err := blobsIn(e, cbor); err != nil {
				return err
			}
		}
	case []any:
		for _, e := range x {
			if err := blobsIn(e, cbor); err != nil {
				return err
			}
		}
	}

	return nil
}

func octets(v any, cbor, null bool) (any, error) {
	switch x := v.(type) {
	case []byte:
		return x, nil
	case string:
		if b, err := base64.StdEncoding.Strict().DecodeString(x); err == nil && !cbor {
			return b, nil
		}
	case nil:
		if null {
			return nil, nil //nolint:nilnil // null stands for no value
		}
	}

	return nil, invalid("a Bytes value is none")
}

// checkMessage refuses a change of a derived member (§5.5).
func checkMessage(locs []Pointer) error {
	for _, l := range locs {
		if l[0] == "message" && (len(l) < 2 || !slices.Contains(changeable, l[1])) {
			return invalid("%s cannot be changed", l)
		}
	}

	return nil
}
