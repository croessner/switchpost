// Package jmapserver is the JMAP submission server (ARCHITECTURE "JMAP
// submission server"): the capability urn:ietf:params:jmap:submission of RFC
// 8621 over HTTPS. It keeps identities, submissions and their schedule in
// PostgreSQL, reads messages from the mail store over JMAP, and hands them to
// the native submission service of one instance. It never touches the queue.
package jmapserver

import (
	"bytes"
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/croessner/switchpost/internal/timing"
)

// Capabilities of the service.
const (
	capCore       = "urn:ietf:params:jmap:core"
	capSubmission = "urn:ietf:params:jmap:submission"
	capMail       = "urn:ietf:params:jmap:mail"
)

// object is a JSON object whose members are decoded one by one.
type object map[string]jsontext.Value

// request is the Request object (RFC 8620 §3.3). Duplicate names and invalid
// UTF-8 are errors of the decoder (I-JSON, RFC 7493).
type request struct {
	Using       []string          `json:"using"`
	MethodCalls []invocation      `json:"methodCalls"`
	CreatedIDs  map[string]string `json:"createdIds,omitzero"`
}

// invocation is a method call or response (RFC 8620 §3.2).
type invocation struct {
	Name string
	Args jsontext.Value
	ID   string
}

var errInvocation = errors.New("an invocation is an array of a name, an object and an ID")

// UnmarshalJSON implements json.Unmarshaler.
func (i *invocation) UnmarshalJSON(b []byte) error {
	var parts []jsontext.Value
	if err := json.Unmarshal(b, &parts); err != nil || len(parts) != 3 || parts[1].Kind() != '{' || parts[0].Kind() != '"' || parts[2].Kind() != '"' {
		return errInvocation
	}

	i.Args = parts[1]

	return errors.Join(json.Unmarshal(parts[0], &i.Name), json.Unmarshal(parts[2], &i.ID))
}

// MarshalJSON implements json.Marshaler.
func (i invocation) MarshalJSON() ([]byte, error) {
	return json.Marshal([]any{i.Name, i.Args, i.ID})
}

// response is the Response object (RFC 8620 §3.4).
type response struct {
	MethodResponses []invocation      `json:"methodResponses"`
	CreatedIDs      map[string]string `json:"createdIds,omitzero"`
	SessionState    string            `json:"sessionState"`
}

// problem is a request-level error (RFC 8620 §3.6.1, RFC 7807).
type problem struct {
	Type   string `json:"type"`
	Status int    `json:"status"`
	Detail string `json:"detail,omitzero"`
	Limit  string `json:"limit,omitzero"`
}

func (p *problem) Error() string { return p.Type + ": " + p.Detail }

const (
	problemUnknownCapability = "urn:ietf:params:jmap:error:unknownCapability"
	problemNotJSON           = "urn:ietf:params:jmap:error:notJSON"
	problemNotRequest        = "urn:ietf:params:jmap:error:notRequest"
	problemLimit             = "urn:ietf:params:jmap:error:limit"
)

// methodError is a method-level error (RFC 8620 §3.6.2).
type methodError struct {
	Type        string `json:"type"`
	Description string `json:"description,omitzero"`
}

func (e *methodError) Error() string { return e.Type + ": " + e.Description }

const (
	errServerUnavailable = "serverUnavailable"
	errServerFail        = "serverFail"
	errServerPartialFail = "serverPartialFail"
	errUnknownMethod     = "unknownMethod"
	errInvalidArguments  = "invalidArguments"
	errInvalidReference  = "invalidResultReference"
	errAccountNotFound   = "accountNotFound"
	errRequestTooLarge   = "requestTooLarge"
	errStateMismatch     = "stateMismatch"
	errCannotCalculate   = "cannotCalculateChanges"
	errAnchorNotFound    = "anchorNotFound"
	errUnsupportedFilter = "unsupportedFilter"
	errUnsupportedSort   = "unsupportedSort"
)

func invalidArguments(format string, a ...any) *methodError {
	return &methodError{Type: errInvalidArguments, Description: fmt.Sprintf(format, a...)}
}

// The limits of the core capability (RFC 8620 §2) that are no setting.
const (
	maxCalls        = 16
	maxObjectsInGet = 500
	maxObjectsInSet = 50
	maxDepth        = 32
	// What the resolved references of one request and its responses may take. A
	// reference can name a result that itself came from references.
	maxResolvedBytes = 4 << 20
	maxResponseBytes = 32 << 20
)

// parseRequest reads a Request object.
func parseRequest(body []byte) (*request, *problem) {
	if !jsontext.Value(body).IsValid() || depth(body) > maxDepth {
		return nil, &problem{Type: problemNotJSON, Status: 400, Detail: "the body is not I-JSON"}
	}

	var r request
	if err := json.Unmarshal(body, &r); err != nil || r.Using == nil || r.MethodCalls == nil {
		return nil, &problem{Type: problemNotRequest, Status: 400, Detail: "the body is not a Request object"}
	}

	if len(r.MethodCalls) > maxCalls {
		return nil, &problem{Type: problemLimit, Status: 400, Limit: "maxCallsInRequest", Detail: "at most " + strconv.Itoa(maxCalls) + " method calls"}
	}

	for _, u := range r.Using {
		if u != capCore && u != capSubmission {
			return nil, &problem{Type: problemUnknownCapability, Status: 400, Detail: "the capability " + strconv.Quote(clip(u)) + " is not offered here"}
		}
	}

	return &r, nil
}

// clip bounds a client's text in a message.
func clip(s string) string {
	if len(s) > 100 {
		return strings.ToValidUTF8(s[:100], "")
	}

	return s
}

// depth is the deepest nesting of valid JSON.
func depth(b []byte) int {
	dec, deepest := jsontext.NewDecoder(bytes.NewReader(b)), 0

	for {
		if _, err := dec.ReadToken(); err != nil {
			return deepest
		}

		deepest = max(deepest, dec.StackDepth())
	}
}

// turn is one API request of a user while it is processed.
type turn struct {
	*user
	srv     *Server
	using   []string
	created map[string]string
	done    []invocation
	// resolved and answered are the octets of references and responses so far.
	resolved, answered int
	// until is when the request begins no further handoff.
	until time.Time
}

// method answers one call. Further results follow the first under the same call
// ID, as the implicit Email/set of a submission does.
type method func(ctx context.Context, t *turn, args object) ([]result, *methodError)

type served struct {
	capability string
	run        method
}

// methods are the calls the server answers.
var methods = map[string]served{
	"Core/echo":                    {capCore, echo},
	"Identity/get":                 {capSubmission, identityGet},
	"Identity/changes":             {capSubmission, identityChanges},
	"Identity/set":                 {capSubmission, identitySet},
	"EmailSubmission/get":          {capSubmission, submissionGet},
	"EmailSubmission/changes":      {capSubmission, submissionChanges},
	"EmailSubmission/query":        {capSubmission, submissionQuery},
	"EmailSubmission/queryChanges": {capSubmission, submissionQueryChanges},
	"EmailSubmission/set":          {capSubmission, submissionSet},
}

func echo(_ context.Context, _ *turn, args object) ([]result, *methodError) {
	return one("Core/echo", args), nil
}

type result struct {
	name string
	body any
}

func one(name string, body any) []result { return []result{{name, body}} }

// metricLabel spells a method or an error type as a metric label, which takes
// no capitals and no slash: "Identity/queryChanges" is "identity.query_changes".
func metricLabel(name string) string {
	var b strings.Builder

	for i, r := range name {
		switch {
		case r == '/':
			b.WriteByte('.')
		case r >= 'A' && r <= 'Z':
			if i > 0 && name[i-1] != '/' {
				b.WriteByte('_')
			}

			b.WriteRune(r - 'A' + 'a')
		default:
			b.WriteRune(r)
		}
	}

	return b.String()
}

// run answers the calls in order.
func (t *turn) run(ctx context.Context, calls []invocation) {
	for _, c := range calls {
		name := "unknown"
		if _, ok := methods[c.Name]; ok {
			name = metricLabel(c.Name)
		}

		mctx, op := timing.Start(ctx, timing.JMAPMethod, name)

		res, err := t.call(mctx, c)
		if err != nil {
			op.End(metricLabel(err.Type))

			res = append(res, result{"error", err})
		} else {
			op.End("ok")
		}

		for _, r := range res {
			raw, merr := json.Marshal(r.body)
			if merr != nil {
				r.name, raw = "error", []byte(`{"type":"`+errServerFail+`"}`)
			}

			// The response to a change has to say what happened, and is short.
			if t.answered += len(raw); t.answered > maxResponseBytes && !strings.HasSuffix(r.name, "/set") {
				t.answered -= len(raw)
				r.name, raw = "error", []byte(`{"type":"`+errRequestTooLarge+`"}`)
			}

			t.done = append(t.done, invocation{r.name, raw, c.ID})
		}
	}
}

func (t *turn) call(ctx context.Context, c invocation) ([]result, *methodError) {
	m, ok := methods[c.Name]
	if !ok || !slices.Contains(t.using, m.capability) {
		return nil, &methodError{Type: errUnknownMethod}
	}

	args := object{}
	if err := json.Unmarshal(c.Args, &args); err != nil {
		return nil, invalidArguments("the arguments are not an object")
	}

	if err := t.resolve(args); err != nil {
		return nil, err
	}

	if m.capability != capCore {
		var account string
		if json.Unmarshal(args["accountId"], &account) != nil {
			return nil, invalidArguments("accountId is missing")
		}

		if err := t.srv.knows(ctx, t, account); err != nil {
			return nil, err
		}

		delete(args, "accountId")
	}

	return m.run(ctx, t, args)
}

// reference is a ResultReference (RFC 8620 §3.7).
type reference struct {
	ResultOf string `json:"resultOf"`
	Name     string `json:"name"`
	Path     string `json:"path"`
}

// resolve replaces every "#name" argument by the value it refers to.
func (t *turn) resolve(args object) *methodError {
	for k, v := range args {
		name, ok := strings.CutPrefix(k, "#")
		if !ok {
			continue
		}

		if _, both := args[name]; both {
			return invalidArguments("%s is given twice", clip(name))
		}

		var ref reference
		if err := json.Unmarshal(v, &ref); err != nil {
			return &methodError{Type: errInvalidReference}
		}

		i := slices.IndexFunc(t.done, func(d invocation) bool { return d.ID == ref.ResultOf })
		if i < 0 || t.done[i].Name != ref.Name {
			return &methodError{Type: errInvalidReference}
		}

		got, ok := pointer(t.done[i].Args, ref.Path)
		if !ok {
			return &methodError{Type: errInvalidReference}
		}

		if t.resolved += len(got); t.resolved > maxResolvedBytes {
			return &methodError{Type: errRequestTooLarge, Description: "the references name too much"}
		}

		delete(args, k)
		args[name] = got
	}

	return nil
}

// pointer evaluates a JSON Pointer (RFC 6901) with the "*" of RFC 8620 §3.7,
// which maps the rest of the path over an array and flattens arrays.
func pointer(v jsontext.Value, path string) (jsontext.Value, bool) {
	if path == "" {
		return v, true
	}

	if path[0] != '/' {
		return nil, false
	}

	token, rest, more := strings.Cut(path[1:], "/")
	if more {
		rest = "/" + rest
	}

	token = strings.NewReplacer("~1", "/", "~0", "~").Replace(token)

	switch v.Kind() {
	case '{':
		var o object
		if json.Unmarshal(v, &o) != nil {
			return nil, false
		}

		next, ok := o[token]
		if !ok {
			return nil, false
		}

		return pointer(next, rest)
	case '[':
		var list []jsontext.Value
		if json.Unmarshal(v, &list) != nil {
			return nil, false
		}

		if token == "*" {
			return pointerAll(list, rest)
		}

		i, err := strconv.Atoi(token)
		if err != nil || i < 0 || i >= len(list) || strconv.Itoa(i) != token {
			return nil, false
		}

		return pointer(list[i], rest)
	}

	return nil, false
}

func pointerAll(list []jsontext.Value, rest string) (jsontext.Value, bool) {
	out := []jsontext.Value{}

	for _, e := range list {
		got, ok := pointer(e, rest)
		if !ok {
			return nil, false
		}

		if got.Kind() != '[' {
			out = append(out, got)

			continue
		}

		var inner []jsontext.Value
		if json.Unmarshal(got, &inner) != nil {
			return nil, false
		}

		out = append(out, inner...)
	}

	raw, err := json.Marshal(out)

	return raw, err == nil
}

// take decodes the named arguments into the values of want and refuses any
// other. A missing argument leaves its value as it is.
func (o object) take(want map[string]any) *methodError {
	for k, v := range o {
		dst, ok := want[k]
		if !ok {
			return invalidArguments("unknown argument %s", clip(k))
		}

		if err := json.Unmarshal(v, dst); err != nil {
			return invalidArguments("%s has the wrong type", clip(k))
		}
	}

	return nil
}

// creationID replaces "#name" by the ID created under that name (RFC 8620 §5.3).
func (t *turn) creationID(id string) (string, bool) {
	name, ok := strings.CutPrefix(id, "#")
	if !ok {
		return id, true
	}

	id, ok = t.created[name]

	return id, ok
}
