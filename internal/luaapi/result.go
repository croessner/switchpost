// Package luaapi holds the parts of the SwitchPost Lua policy API v1 that
// a role runs (ARCHITECTURE "SwitchPost Lua policy API v1"): the
// validation of a script's result and the framed exchange with the
// restricted worker program. It never runs Lua itself; only
// cmd/switchpost-lua does, through internal/luavm.
package luaapi

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/croessner/switchpost/internal/luareg"
)

// Binding is a validated binding as a role runs it (ARCHITECTURE "Binding
// and grants"). Every grant list is finite; an omitted grant is empty.
type Binding struct {
	ID, Stage, Mode, OnError string
	// Digest is the SHA-256 of the source in hex; the worker refuses a
	// call whose source does not match.
	Digest string
	// Source is the script's file name for diagnostics, relative to the
	// instance's root.
	Source string

	Read, Required                 []string
	Actions, ReplyKeys, ReasonKeys []string
	Operations, HeaderNames, Maps  []string
	// ReadHeaders narrows ctx.headers; empty shows every field.
	ReadHeaders []string
	// Routes is lua.route_allowlist_ref: the routes an outbound.route
	// select may name (M4.4 WP-3b).
	Routes []string
	// Findings and Explanations are lua.findings and lua.explanations:
	// the keys a config.check or ops.explain suggestion may name (M4.5
	// WP-3).
	Findings, Explanations []string
	// Classes, RetryProfiles and Categories are the grants of
	// queue.classify and queue.retry.
	Classes, RetryProfiles, Categories       []string
	Params                                   map[string]any
	Timeout                                  int64 // milliseconds
	MaxInput, MaxOutput, MaxDepth, MaxLookup int64
}

// Change is one item of an Edit result.
type Change struct {
	Op, ID, Name, Value string
	// Address is the mailbox of set_sender (empty: the null
	// reverse-path) and add_recipient; the role checks its syntax.
	Address string
}

// Result is a validated script result.
type Result struct {
	Action, Reason, ReplyKey string
	Changes                  []Change
	// Mechanisms is a Narrow restrict result; the role intersects it with
	// the set it offered.
	Mechanisms []string
	// Extensions is an outbound.capabilities require result: the EHLO or
	// LHLO keywords the peer must offer (M4.4 WP-3).
	Extensions []string
	// RouteRef is an outbound.route select result, a granted route.
	RouteRef string
	// Candidates is an outbound.resolve restrict result: candidate IDs
	// the role intersects with the ones it offered.
	Candidates []string
	// Finding and Path are a config.check suggestion: a granted finding
	// key and the candidate path it concerns; the role checks the path.
	Finding, Path string
	// Explanation and EvidenceIDs are an ops.explain suggestion: a
	// granted explanation key and the evidence it rests on; the role
	// checks that it offered each ID.
	Explanation string
	EvidenceIDs []string
	// ClassRef is a queue.classify suggestion, a granted class; Category
	// and RetryProfileRef are a queue.retry one; RatePercent and Duration
	// a queue.pace one, whose length the role caps.
	ClassRef, Category, RetryProfileRef string
	RatePercent                         int64
	Duration                            time.Duration
}

// ErrInvalid marks a result that breaks the contract; the binding's
// error policy applies (ARCHITECTURE "Isolation and failure contract").
var ErrInvalid = errors.New("lua: invalid result")

func invalid(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, a...))
}

// Check validates a raw result (decoded JSON of the worker's reply) for
// the binding: only listed fields, an action the row and the binding
// allow, a registered reason, a reply key of the right class for a
// refusal, and changes within the granted operations and header names.
func Check(b Binding, raw any) (Result, error) {
	row, ok := luareg.Lookup(b.Stage)
	if !ok {
		return Result{}, invalid("unknown stage")
	}

	m, ok := raw.(map[string]any)
	if !ok {
		return Result{}, invalid("result is not a table")
	}

	var res Result

	res.Action, _ = m["action"].(string)
	res.Reason, _ = m["reason"].(string)

	if res.Action != "continue" && (!slices.Contains(row.Actions(), res.Action) || !slices.Contains(b.Actions, res.Action)) {
		return Result{}, invalid("action not permitted")
	}

	if !slices.Contains(b.ReasonKeys, res.Reason) {
		return Result{}, invalid("reason not registered")
	}

	allowed, err := checkAction(b, row, m, &res)
	if err != nil {
		return Result{}, err
	}

	for k := range m {
		if !slices.Contains(allowed, k) {
			return Result{}, invalid("unknown field")
		}
	}

	return res, nil
}

// checkMechanisms validates the mechanism list of a restrict result:
// a dense list of names, possibly empty (an empty one disables AUTH).
func checkMechanisms(raw any) ([]string, error) {
	// An empty Lua table reaches the role as an empty object.
	if m, ok := raw.(map[string]any); ok && len(m) == 0 {
		return []string{}, nil
	}

	list, ok := raw.([]any)
	if !ok || len(list) > 32 {
		return nil, invalid("mechanisms is not a list")
	}

	out := make([]string, 0, len(list))

	for _, v := range list {
		s, ok := v.(string)
		if !ok || s == "" || len(s) > 20 || strings.ToUpper(s) != s {
			return nil, invalid("mechanism name")
		}

		out = append(out, s)
	}

	return out, nil
}

// checkRestrict validates a restrict result: candidate IDs at
// outbound.resolve, mechanisms at a Narrow stage.
func checkRestrict(b Binding, m map[string]any, res *Result, allowed []string) ([]string, error) {
	if b.Stage == "outbound.resolve" {
		ids, err := checkCandidates(m["candidate_ids"])
		if err != nil {
			return nil, err
		}

		res.Candidates = ids

		return append(allowed, "candidate_ids"), nil
	}

	mechs, err := checkMechanisms(m["mechanisms"])
	if err != nil {
		return nil, err
	}

	res.Mechanisms = mechs

	return append(allowed, "mechanisms"), nil
}

// checkCandidates validates the candidate_ids of an outbound.resolve
// restrict: a nonempty dense list of at most 64 short IDs.
func checkCandidates(raw any) ([]string, error) {
	list, ok := raw.([]any)
	if !ok || len(list) == 0 || len(list) > 64 {
		return nil, invalid("candidate_ids is not a nonempty list")
	}

	out := make([]string, 0, len(list))

	for _, v := range list {
		s, ok := v.(string)
		if !ok || s == "" || len(s) > 16 {
			return nil, invalid("candidate id")
		}

		out = append(out, s)
	}

	return out, nil
}

// checkExtensions validates the keyword list of a require result: one to
// 32 EHLO keywords (RFC 5321 §4.1.1.1: a letter or digit, then letters,
// digits and hyphens), written in capitals.
func checkExtensions(raw any) ([]string, error) {
	list, ok := raw.([]any)
	if !ok || len(list) == 0 || len(list) > 32 {
		return nil, invalid("extensions is not a nonempty list")
	}

	out := make([]string, 0, len(list))

	for _, v := range list {
		s, ok := v.(string)
		if !ok || !ehloKeyword(s) || strings.ToUpper(s) != s {
			return nil, invalid("extension keyword")
		}

		out = append(out, s)
	}

	return out, nil
}

func ehloKeyword(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}

	for i := range len(s) {
		c := s[i]
		alnum := c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9'

		if !alnum && (i == 0 || c != '-') {
			return false
		}
	}

	return true
}

// checkChanges validates the header operations of an Edit result; the
// role checks IDs against the header it showed.
func checkChanges(b Binding, raw any) ([]Change, error) {
	list, ok := raw.([]any)
	if !ok || len(list) == 0 {
		return nil, invalid("changes is not a nonempty list")
	}

	out := make([]Change, 0, len(list))

	for _, item := range list {
		m, ok := item.(map[string]any)
		if !ok {
			return nil, invalid("change is not a table")
		}

		c, err := checkChange(b, m)
		if err != nil {
			return nil, err
		}

		out = append(out, c)
	}

	return out, nil
}

// changeFields are the required item fields of each carried-out
// operation.
var changeFields = map[string][]string{
	"add_header":     {"op", "name", "value"},
	"replace_header": {"op", "id", "value"},
	"remove_header":  {"op", "id"},
	// Envelope operations (M3.4 WP-9b); the role resolves and checks
	// the changed envelope again and records a removed recipient's end
	// (M13.2).
	"set_sender":       {"op", "address"},
	"add_recipient":    {"op", "address"},
	"remove_recipient": {"op", "id"},
}

// maxAddress bounds an address an envelope operation introduces (RFC
// 5321 §4.5.3.1.3: a path of 256 octets with its brackets).
const maxAddress = 254

func checkChange(b Binding, m map[string]any) (Change, error) {
	var c Change

	c.Op, _ = m["op"].(string)
	if !slices.Contains(b.Operations, c.Op) {
		return c, invalid("operation not granted")
	}

	fields, ok := changeFields[c.Op]
	if !ok {
		return c, invalid("operation not carried out")
	}

	if len(m) != len(fields) {
		return c, invalid("change field missing")
	}

	for k, v := range m {
		s, isString := v.(string)
		if !slices.Contains(fields, k) || !isString {
			return c, invalid("change field")
		}

		c.set(k, s)
	}

	if (c.Op == "set_sender" || c.Op == "add_recipient") && !envelopeAddress(c.Address) {
		return c, invalid("address")
	}

	if c.Op == "add_header" && !HeaderNameGranted(b.HeaderNames, c.Name) {
		return c, invalid("header name not granted")
	}

	return c, nil
}

// set fills one checked item field.
func (c *Change) set(k, s string) {
	switch k {
	case "id":
		c.ID = s
	case "name":
		c.Name = s
	case "value":
		c.Value = s
	case "address":
		c.Address = s
	}
}

// envelopeAddress is nonempty ASCII without control characters within
// maxAddress; the role checks the mailbox grammar, which allows spaces
// in a quoted local part.
func envelopeAddress(s string) bool {
	if s == "" || len(s) > maxAddress {
		return false
	}

	for i := range len(s) {
		if s[i] < ' ' || s[i] > '~' {
			return false
		}
	}

	return true
}

// HeaderNameGranted compares header names case-insensitively.
func HeaderNameGranted(names []string, name string) bool {
	return slices.ContainsFunc(names, func(n string) bool { return strings.EqualFold(n, name) })
}

// checkAction validates the fields that come with the action and returns
// the fields the result may carry.
func checkAction(b Binding, row luareg.Row, m map[string]any, res *Result) ([]string, error) {
	allowed := []string{"action", "reason"}

	switch res.Action {
	case "reject", "defer":
		// A stage without reply keys, such as an outbound plan, defers
		// with its reason only: no SMTP reply is answered.
		if _, catalog := luareg.ReplyKeys[b.Stage]; catalog && !row.Native {
			allowed = append(allowed, "reply_key")
			res.ReplyKey, _ = m["reply_key"].(string)

			if _, ok := luareg.ReplyAction(b.Stage, res.Action, res.ReplyKey); !ok || !slices.Contains(b.ReplyKeys, res.ReplyKey) {
				return nil, invalid("reply key not registered for the action")
			}
		}
	case "restrict":
		return checkRestrict(b, m, res, allowed)
	case "select":
		allowed = append(allowed, "route_ref")

		res.RouteRef, _ = m["route_ref"].(string)
		if !slices.Contains(b.Routes, res.RouteRef) {
			return nil, invalid("route not granted")
		}
	case "require":
		allowed = append(allowed, "extensions")

		exts, err := checkExtensions(m["extensions"])
		if err != nil {
			return nil, err
		}

		res.Extensions = exts
	case "suggest":
		return checkSuggest(b, m, res, allowed)
	case "edit":
		allowed = append(allowed, "changes")

		changes, err := checkChanges(b, m["changes"])
		if err != nil {
			return nil, err
		}

		res.Changes = changes
	}

	return allowed, nil
}

// MaxEvidence bounds the evidence IDs of one ops.explain suggestion.
const MaxEvidence = 32

// checkSuggest validates an advice result of the executed advisory rows:
// config.check names a granted finding and a path, ops.explain a granted
// explanation and at least one evidence ID (ARCHITECTURE "Reports and
// additional advisory functions").
func checkSuggest(b Binding, m map[string]any, res *Result, allowed []string) ([]string, error) {
	switch b.Stage {
	case "config.check":
		res.Finding, _ = m["finding"].(string)
		res.Path, _ = m["path"].(string)

		if !slices.Contains(b.Findings, res.Finding) {
			return nil, invalid("finding not granted")
		}

		if res.Path == "" || len(res.Path) > 1024 {
			return nil, invalid("path missing or too long")
		}

		return append(allowed, "finding", "path"), nil
	case "ops.explain":
		res.Explanation, _ = m["explanation"].(string)
		if !slices.Contains(b.Explanations, res.Explanation) {
			return nil, invalid("explanation not granted")
		}

		list, ok := m["evidence_ids"].([]any)
		if !ok || len(list) == 0 || len(list) > MaxEvidence {
			return nil, invalid("evidence_ids must list 1 to 32 IDs")
		}

		for _, v := range list {
			id, ok := v.(string)
			if !ok || id == "" || len(id) > 64 || slices.Contains(res.EvidenceIDs, id) {
				return nil, invalid("evidence ID malformed or repeated")
			}

			res.EvidenceIDs = append(res.EvidenceIDs, id)
		}

		return append(allowed, "explanation", "evidence_ids"), nil
	}

	return checkQueueAdvice(b, m, res, allowed)
}

// checkQueueAdvice validates a suggestion of the queue's own rows: a
// granted class, a granted category and profile, or a rate and duration.
func checkQueueAdvice(b Binding, m map[string]any, res *Result, allowed []string) ([]string, error) {
	switch b.Stage {
	case "queue.classify":
		if res.ClassRef, _ = m["class_ref"].(string); !slices.Contains(b.Classes, res.ClassRef) {
			return nil, invalid("class not granted")
		}

		return append(allowed, "class_ref"), nil
	case "queue.retry":
		if res.Category, _ = m["category"].(string); !slices.Contains(b.Categories, res.Category) {
			return nil, invalid("category not granted")
		}

		if res.RetryProfileRef, _ = m["retry_profile_ref"].(string); !slices.Contains(b.RetryProfiles, res.RetryProfileRef) {
			return nil, invalid("retry profile not granted")
		}

		return append(allowed, "category", "retry_profile_ref"), nil
	case "queue.pace":
		percent, ok := integer(m["rate_percent"])
		if !ok || percent < 1 || percent > 100 {
			return nil, invalid("rate_percent outside 1 to 100")
		}

		ms, ok := integer(m["duration_ms"])
		if !ok || ms < 1 {
			return nil, invalid("duration_ms is not positive")
		}

		res.RatePercent, res.Duration = percent, time.Duration(min(ms, maxPaceMS))*time.Millisecond

		return append(allowed, "rate_percent", "duration_ms"), nil
	}

	return nil, invalid("no suggestion at this stage")
}

// maxPaceMS keeps a suggested duration within time.Duration; the role
// caps it far lower (queue.max_pace_duration).
const maxPaceMS = int64(24 * time.Hour / time.Millisecond)

// integer is a whole number within the exact range of a double.
func integer(v any) (int64, bool) {
	switch n := v.(type) {
	case int64:
		return n, true
	case json.Number:
		i, err := n.Int64()

		return i, err == nil
	case float64:
		if n != math.Trunc(n) || math.Abs(n) > 1<<53-1 {
			return 0, false
		}

		return int64(n), true
	}

	return 0, false
}
