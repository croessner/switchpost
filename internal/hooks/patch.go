package hooks

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
)

// A hook state is a generic JSON value: map[string]any, []any, string,
// json.Number, bool or nil. Numbers stay json.Number so that no value
// changes by being parsed and written again.

// Op is one JSON Patch operation (RFC 6902 §4).
type Op struct {
	Op    string
	Path  Pointer
	From  Pointer // move and copy
	Value any     // add, replace and test
}

// Patch is a parsed JSON Patch document.
type Patch []Op

var errPatch = errors.New("hooks: invalid JSON patch")

// ParsePatch decodes a JSON Patch array. Members other than op, path,
// from and value are ignored (RFC 6902 §4).
func ParsePatch(b []byte) (Patch, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()

	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, fmt.Errorf("%w: %w", errPatch, err)
	}

	if dec.More() {
		return nil, fmt.Errorf("%w: trailing data", errPatch)
	}

	return patchOf(v)
}

// parseCBORPatch decodes the same array in CBOR (§6.1).
func parseCBORPatch(b []byte) (Patch, error) {
	v, err := UnmarshalCBOR(b)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errPatch, err)
	}

	return patchOf(v)
}

func patchOf(v any) (Patch, error) {
	list, ok := v.([]any)
	if !ok {
		return nil, fmt.Errorf("%w: not an array", errPatch)
	}

	p := make(Patch, 0, len(list))

	for i, e := range list {
		m, _ := e.(map[string]any)

		op, err := parseOp(m)
		if err != nil {
			return nil, fmt.Errorf("%w: operation %d: %w", errPatch, i, err)
		}

		p = append(p, op)
	}

	return p, nil
}

func parseOp(m map[string]any) (Op, error) {
	var o Op

	str := func(name string) (string, error) {
		s, ok := m[name].(string)
		if !ok {
			return "", fmt.Errorf("no string %s", name)
		}

		return s, nil
	}

	var err error
	if o.Op, err = str("op"); err != nil {
		return o, err
	}

	path, err := str("path")
	if err != nil {
		return o, err
	}

	if o.Path, err = ParsePointer(path); err != nil {
		return o, err
	}

	switch o.Op {
	case "add", "replace", "test":
		v, ok := m["value"]
		if !ok {
			return o, errors.New("no value")
		}

		o.Value = v
	case "move", "copy":
		from, err := str("from")
		if err != nil {
			return o, err
		}

		if o.From, err = ParsePointer(from); err != nil {
			return o, err
		}
	case "remove":
	default:
		return o, fmt.Errorf("unknown op %q", o.Op)
	}

	return o, nil
}

// decodeValue decodes one JSON value with json.Number.
func decodeValue(b []byte) (any, error) {
	var v any

	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()

	if err := dec.Decode(&v); err != nil {
		return nil, err
	}

	return v, nil
}

// Apply applies the patch to a deep copy of doc and returns the result;
// doc is never changed. Any failing operation, including a failed test,
// fails the whole patch (RFC 6902 §5).
func (p Patch) Apply(doc any) (any, error) {
	d := Clone(doc)

	for i, o := range p {
		var err error

		if d, err = o.apply(d); err != nil {
			return nil, fmt.Errorf("%w: operation %d (%s %s): %w", errPatch, i, o.Op, o.Path, err)
		}
	}

	return d, nil
}

func (o *Op) apply(d any) (any, error) {
	switch o.Op {
	case "add":
		return add(d, o.Path, Clone(o.Value))
	case "remove":
		d, _, err := remove(d, o.Path)

		return d, err
	case "replace":
		if _, err := get(d, o.Path); err != nil {
			return nil, err
		}

		d, _, err := remove(d, o.Path)
		if err != nil {
			return nil, err
		}

		return add(d, o.Path, Clone(o.Value))
	case "move":
		if o.Path.hasPrefix(o.From) && len(o.Path) > len(o.From) {
			return nil, errors.New("move into its own child")
		}

		d, v, err := remove(d, o.From)
		if err != nil {
			return nil, err
		}

		return add(d, o.Path, v)
	case "copy":
		v, err := get(d, o.From)
		if err != nil {
			return nil, err
		}

		return add(d, o.Path, Clone(v))
	case "test":
		v, err := get(d, o.Path)
		if err != nil {
			return nil, err
		}

		if !Equal(v, o.Value) {
			return nil, errors.New("test failed")
		}

		return d, nil
	}

	return nil, errors.New("unknown op")
}

// get returns the value at p.
func get(doc any, p Pointer) (any, error) {
	v := doc

	for _, t := range p {
		switch c := v.(type) {
		case map[string]any:
			x, ok := c[t]
			if !ok {
				return nil, errors.New("no such member")
			}

			v = x
		case []any:
			i, ok := index(t, len(c), false)
			if !ok {
				return nil, errors.New("no such index")
			}

			v = c[i]
		default:
			return nil, errors.New("path through a scalar")
		}
	}

	return v, nil
}

// Get returns the value at p, or false when there is none.
func Get(doc any, p Pointer) (any, bool) {
	v, err := get(doc, p)

	return v, err == nil
}

// add sets the value at p as RFC 6902 §4.1 defines and returns the new
// document (the root changes when p is empty).
func add(doc any, p Pointer, v any) (any, error) {
	if len(p) == 0 {
		return v, nil
	}

	parent, err := get(doc, p[:len(p)-1])
	if err != nil {
		return nil, err
	}

	last := p[len(p)-1]

	switch c := parent.(type) {
	case map[string]any:
		c[last] = v
	case []any:
		i, ok := index(last, len(c), true)
		if !ok {
			return nil, errors.New("index out of range")
		}

		c = append(c, nil)
		copy(c[i+1:], c[i:])
		c[i] = v

		return setAt(doc, p[:len(p)-1], c)
	default:
		return nil, errors.New("parent is a scalar")
	}

	return doc, nil
}

// remove deletes the value at p and returns the document and the value.
func remove(doc any, p Pointer) (any, any, error) {
	if len(p) == 0 {
		return nil, doc, nil
	}

	parent, err := get(doc, p[:len(p)-1])
	if err != nil {
		return nil, nil, err
	}

	last := p[len(p)-1]

	switch c := parent.(type) {
	case map[string]any:
		v, ok := c[last]
		if !ok {
			return nil, nil, errors.New("no such member")
		}

		delete(c, last)

		return doc, v, nil
	case []any:
		i, ok := index(last, len(c), false)
		if !ok {
			return nil, nil, errors.New("no such index")
		}

		v := c[i]
		c = append(c[:i:i], c[i+1:]...)

		d, err := setAt(doc, p[:len(p)-1], c)

		return d, v, err
	default:
		return nil, nil, errors.New("parent is a scalar")
	}
}

// setAt replaces the container at p (arrays change identity on resize).
func setAt(doc any, p Pointer, v any) (any, error) {
	if len(p) == 0 {
		return v, nil
	}

	parent, err := get(doc, p[:len(p)-1])
	if err != nil {
		return nil, err
	}

	last := p[len(p)-1]

	switch c := parent.(type) {
	case map[string]any:
		c[last] = v
	case []any:
		i, _ := index(last, len(c), false)
		c[i] = v
	}

	return doc, nil
}

// Clone deep-copies a JSON value.
func Clone(v any) any {
	switch c := v.(type) {
	case map[string]any:
		m := make(map[string]any, len(c))
		for k, x := range c {
			m[k] = Clone(x)
		}

		return m
	case []any:
		a := make([]any, len(c))
		for i, x := range c {
			a[i] = Clone(x)
		}

		return a
	default:
		return v
	}
}

// Equal compares two JSON values (RFC 6902 §4.6): numbers by value,
// objects regardless of member order, arrays element by element.
func Equal(a, b any) bool {
	switch x := a.(type) {
	case map[string]any:
		y, ok := b.(map[string]any)

		return ok && equalObjects(x, y)
	case []any:
		y, ok := b.([]any)

		return ok && equalArrays(x, y)
	case json.Number:
		y, ok := b.(json.Number)

		return ok && equalNumbers(x, y)
	case []byte:
		return equalBytes(x, b)
	default:
		if y, ok := b.([]byte); ok {
			return equalBytes(y, a)
		}

		return a == b
	}
}

// equalBytes compares a Bytes value with another one, or with the base64
// string that stands for it in JSON (§1.3).
func equalBytes(x []byte, v any) bool {
	switch y := v.(type) {
	case []byte:
		return bytes.Equal(x, y)
	case string:
		d, err := base64.StdEncoding.Strict().DecodeString(y)

		return err == nil && bytes.Equal(x, d)
	}

	return false
}

func equalObjects(x, y map[string]any) bool {
	if len(x) != len(y) {
		return false
	}

	for k, v := range x {
		w, ok := y[k]
		if !ok || !Equal(v, w) {
			return false
		}
	}

	return true
}

func equalArrays(x, y []any) bool {
	if len(x) != len(y) {
		return false
	}

	for i := range x {
		if !Equal(x[i], y[i]) {
			return false
		}
	}

	return true
}

func equalNumbers(x, y json.Number) bool {
	if x == y {
		return true
	}

	fx, ex := x.Float64()
	fy, ey := y.Float64()

	return ex == nil && ey == nil && fx == fy
}
