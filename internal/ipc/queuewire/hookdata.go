package queuewire

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
)

// HookData is what MTA hook scanners keep with a message
// (draft-degennaro-mta-hooks-03 §§5.2, 5.8): an identifier that correlates it
// across MTAs, and extension data by namespace. The queue stores it opaquely
// and hands it to the outbound stages.
type HookData struct {
	TraceID string                     `json:"traceId,omitempty"`
	Ext     map[string]json.RawMessage `json:"ext,omitempty"`
}

// MaxHookData bounds an encoded HookData: with its quotes escaped it leaves room
// in a Begin and in a lease for everything else.
const MaxHookData = 16 << 10

// maxTraceID bounds the identifier.
const maxTraceID = 128

// ErrHookData is data beyond the bounds, or that is no HookData.
var ErrHookData = errors.New("queuewire: invalid hook data")

// Encode returns the stored form, empty without data.
func (d HookData) Encode() (string, error) {
	if d.TraceID == "" && len(d.Ext) == 0 {
		return "", nil
	}

	var b bytes.Buffer

	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)

	if err := enc.Encode(d); err != nil {
		return "", ErrHookData
	}

	s := strings.TrimSpace(b.String())
	if _, err := DecodeHookData(s); err != nil {
		return "", err
	}

	return s, nil
}

// DecodeHookData reads and checks a stored form; empty has no data.
func DecodeHookData(s string) (HookData, error) {
	var d HookData

	if s == "" {
		return d, nil
	}

	if len(s) > MaxHookData || strings.ContainsRune(s, 0) {
		return d, ErrHookData
	}

	dec := json.NewDecoder(strings.NewReader(s))
	dec.DisallowUnknownFields()

	if dec.Decode(&d) != nil || dec.More() || !printable(d.TraceID, maxTraceID, true) {
		return HookData{}, ErrHookData
	}

	for k, v := range d.Ext {
		if k == "" || len(k) > 255 || !bytes.HasPrefix(bytes.TrimSpace(v), []byte("{")) {
			return HookData{}, ErrHookData
		}
	}

	return d, nil
}

// MergeHookData takes the namespaces of changed into stored: each as a whole,
// null removes one. An identifier once set stays (§5.2). Attempts of one
// message run at the same time, so a scanner's write never drops another's
// namespace.
func MergeHookData(stored, changed string) (string, error) {
	d, err := DecodeHookData(stored)
	if err != nil {
		return "", err
	}

	var c HookData
	if json.Unmarshal([]byte(changed), &c) != nil {
		return "", ErrHookData
	}

	if d.TraceID == "" {
		d.TraceID = c.TraceID
	}

	for k, v := range c.Ext {
		if d.Ext == nil {
			d.Ext = map[string]json.RawMessage{}
		}

		if d.Ext[k] = v; string(bytes.TrimSpace(v)) == "null" {
			delete(d.Ext, k)
		}
	}

	return d.Encode()
}
