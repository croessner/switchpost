//go:build unix

package admin

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/yamlsrc"
)

// get is the value of key in mapping n, or nil.
func get(n *yamlsrc.Node, key string) *yamlsrc.Node {
	if n == nil {
		return nil
	}

	for i, k := range n.Keys {
		if k.Value == key {
			return n.Values[i]
		}
	}

	return nil
}

func keys(n *yamlsrc.Node) []string {
	var out []string

	if n != nil {
		for _, k := range n.Keys {
			out = append(out, k.Value)
		}
	}

	return out
}

// TestContract (ARCHITECTURE "CLI, HTTP contracts and documentation"):
// the server serves exactly the operations of docs/api/admin-v1.yaml,
// each with the documented permission, and answers only documented
// statuses.
func TestContract(t *testing.T) {
	doc := contract(t)
	h := newHarness(t)
	perms := map[string]uint32{PermInspect: 100, PermMutate: 300, PermCancel: 600, PermSimulate: 400, PermActivate: 500}
	documented := 0

	for _, p := range keys(get(doc, "paths")) {
		for _, m := range keys(get(get(doc, "paths"), p)) {
			op := get(get(get(doc, "paths"), p), m)
			if get(op, "x-roles") != nil {
				continue // other roles serve it (internal/manage)
			}

			documented++

			path := strings.ReplaceAll(p, "{qid}", "Q1")
			perm := get(op, "x-permission").Value

			var body any

			if m == "post" {
				m := Mutation{Reason: "contract", ExpectedVersion: "0000000000000000"}
				if strings.HasSuffix(p, "/cancel") {
					m.Report = new(bool)
				}

				body = m
			}

			if strings.HasPrefix(p, "/v1/config/") {
				body = Activation{Reason: "contract", ExpectedGeneration: "1"}
			}

			// The documented permission admits; no other one does.
			for other, uid := range perms {
				if other == perm {
					continue
				}

				if code, _ := h.do(uid, strings.ToUpper(m), path, body); code != http.StatusForbidden {
					t.Errorf("%s %s with %s: %d, want 403", m, p, other, code)
				}
			}

			code, _ := h.do(perms[perm], strings.ToUpper(m), path, body)
			if code == http.StatusNotFound || code == http.StatusForbidden || code == http.StatusMethodNotAllowed {
				t.Errorf("%s %s not served: %d", m, p, code)
			}

			if !slices.Contains(keys(get(op, "responses")), strconv.Itoa(code)) {
				t.Errorf("%s %s answered %d, which the contract does not list", m, p, code)
			}
		}
	}

	if documented != 16 {
		t.Errorf("%d documented operations, the server has 16", documented)
	}
}

// TestContractSchemas: the error codes and the JSON fields of every
// schema match the types the server and the client share.
func TestContractSchemas(t *testing.T) {
	doc := contract(t)
	schemas := get(get(doc, "components"), "schemas")
	enum := get(get(get(get(get(schemas, "Problem"), "properties"), "error"), "properties"), "code")

	var codes []string
	for _, n := range get(enum, "enum").Items {
		codes = append(codes, n.Value)
	}

	if want := []string{CodeInvalid, CodeForbidden, CodeNotFound, CodeStale, CodeLocksFull, CodeRefused, CodeUnavailable}; !reflect.DeepEqual(codes, want) {
		t.Errorf("error codes %v, server %v", codes, want)
	}

	for name, v := range map[string]any{
		"Status": Status{}, "Job": Job{}, "Recipient": Recipient{}, "Mutation": Mutation{}, "Result": Result{},
		"JobSummary": JobSummary{}, "JobList": JobList{}, "ConfigPlan": ConfigPlan{}, "Activation": Activation{},
		"History": History{}, "Event": Event{}, "ConfigFinding": ConfigFinding{}, "Explained": Explained{}, "Explanation": Explanation{},
		"CopyFailureList": CopyFailureList{}, "CopyFailure": CopyFailure{},
	} {
		got := keys(get(get(schemas, name), "properties"))
		want := jsonFields(reflect.TypeOf(v))

		slices.Sort(got)
		slices.Sort(want)

		if !slices.Equal(got, want) {
			t.Errorf("schema %s: contract %v, Go %v", name, got, want)
		}
	}
}

func contract(t *testing.T) *yamlsrc.Node {
	t.Helper()

	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "docs", "api", "admin-v1.yaml"))
	if err != nil {
		t.Fatal(err)
	}

	doc, errs := yamlsrc.Parse(raw, yamlsrc.Limits{})
	if len(errs) > 0 {
		t.Fatal(errs)
	}

	return doc
}

func jsonFields(t reflect.Type) []string {
	var out []string

	for f := range t.Fields() {
		name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
		out = append(out, name)
	}

	return out
}

// TestContractResponses drives every documented
// status of every operation and checks each body against its schema:
// required keys, no undocumented keys, types, enums and date-times.
func TestContractResponses(t *testing.T) {
	doc := contract(t)
	v := Version(testJob())
	ok := Mutation{Reason: "contract", ExpectedVersion: v}
	stale := Mutation{Reason: "contract", ExpectedVersion: "0000000000000000"}

	type call struct {
		uid     uint32
		path    string
		body    any
		broken  bool  // the store fails
		refuse  error // the candidate is refused
		noCheck bool  // the server has no reloader
	}

	cases := map[string]map[string]call{
		"/v1/status get": {"200": {uid: 100, path: "/v1/status"}, "403": {uid: 300, path: "/v1/status"}},
		"/v1/jobs/{qid} get": {
			"200": {uid: 100, path: "/v1/jobs/Q1"}, "400": {uid: 100, path: "/v1/jobs/a%20b"}, "403": {uid: 300, path: "/v1/jobs/Q1"},
			"404": {uid: 100, path: "/v1/jobs/Q9"}, "503": {uid: 100, path: "/v1/jobs/Q1", broken: true},
		},
		"/v1/jobs/{qid}/events get": {
			"200": {uid: 100, path: "/v1/jobs/Q1/events"}, "400": {uid: 100, path: "/v1/jobs/Q1/events?limit=0"}, "403": {uid: 300, path: "/v1/jobs/Q1/events"},
			"404": {uid: 100, path: "/v1/jobs/Q9/events"}, "503": {uid: 100, path: "/v1/jobs/Q1/events", broken: true},
		},
		"/v1/jobs/{qid}/explain get": {
			"200": {uid: 100, path: "/v1/jobs/Q1/explain?question=why"}, "400": {uid: 100, path: "/v1/jobs/Q1/explain?limit=0"}, "403": {uid: 300, path: "/v1/jobs/Q1/explain"},
			"404": {uid: 100, path: "/v1/jobs/Q9/explain"}, "503": {uid: 100, path: "/v1/jobs/Q1/explain", broken: true},
		},
		"/v1/jobs get": {
			"200": {uid: 100, path: "/v1/jobs?limit=1"}, "400": {uid: 100, path: "/v1/jobs?limit=0"}, "403": {uid: 300, path: "/v1/jobs"},
			"503": {uid: 100, path: "/v1/jobs", broken: true},
		},
		"/v1/copy-failures get": {
			"200": {uid: 100, path: "/v1/copy-failures?limit=1"}, "400": {uid: 100, path: "/v1/copy-failures?after=x"}, "403": {uid: 300, path: "/v1/copy-failures"},
			"503": {uid: 100, path: "/v1/copy-failures", broken: true},
		},
		"/v1/config/check post": {
			"200": {uid: 400, path: "/v1/config/check"}, "403": {uid: 500, path: "/v1/config/check"},
			"409": {uid: 400, path: "/v1/config/check", refuse: errors.New("candidate does not compile")},
			"503": {uid: 400, path: "/v1/config/check", noCheck: true},
		},
		"/v1/config/activate post": {
			"200": {uid: 500, path: "/v1/config/activate", body: Activation{Reason: "contract", ExpectedGeneration: "1"}}, "400": {uid: 500, path: "/v1/config/activate", body: `{}`},
			"403": {uid: 400, path: "/v1/config/activate", body: Activation{Reason: "contract", ExpectedGeneration: "1"}},
			"409": {uid: 500, path: "/v1/config/activate", body: Activation{Reason: "contract", ExpectedGeneration: "1"}, refuse: errors.New("changes need a restart")},
			"503": {uid: 500, path: "/v1/config/activate", body: Activation{Reason: "contract", ExpectedGeneration: "1"}, noCheck: true},
		},
	}

	cases["/v1/config/prepare post"] = map[string]call{
		"200": {uid: 500, path: "/v1/config/prepare"}, "403": {uid: 400, path: "/v1/config/prepare"},
		"409": {uid: 500, path: "/v1/config/prepare", refuse: errors.New("candidate does not compile")}, "503": {uid: 500, path: "/v1/config/prepare", noCheck: true},
	}
	cases["/v1/config/rollback post"] = map[string]call{
		"200": {uid: 500, path: "/v1/config/rollback", body: Activation{Reason: "contract", ExpectedGeneration: "1"}}, "400": {uid: 500, path: "/v1/config/rollback", body: `{}`},
		"403": {uid: 400, path: "/v1/config/rollback", body: Activation{Reason: "contract", ExpectedGeneration: "1"}},
		"409": {uid: 500, path: "/v1/config/rollback", body: Activation{Reason: "contract", ExpectedGeneration: "1"}, refuse: errors.New("no earlier configuration")},
		"503": {uid: 500, path: "/v1/config/rollback", body: Activation{Reason: "contract", ExpectedGeneration: "1"}, noCheck: true},
	}
	cases["/v1/config/discard post"] = map[string]call{
		"200": {uid: 500, path: "/v1/config/discard"}, "403": {uid: 100, path: "/v1/config/discard"}, "503": {uid: 500, path: "/v1/config/discard", noCheck: true},
	}
	cases["/v1/config/history get"] = map[string]call{
		"200": {uid: 100, path: "/v1/config/history"}, "403": {uid: 500, path: "/v1/config/history"}, "503": {uid: 100, path: "/v1/config/history", noCheck: true},
	}

	for op, uid := range map[string]uint32{"hold": 300, "release": 300, "retry": 300, "cancel": 600} {
		p, ok, stale := "/v1/jobs/Q1/"+op, ok, stale
		if op == "cancel" {
			ok.Report, stale.Report = new(bool), new(bool)
		}

		cases["/v1/jobs/{qid}/"+op+" post"] = map[string]call{
			"200": {uid: uid, path: p, body: ok}, "400": {uid: uid, path: p, body: `{"reason":""}`}, "403": {uid: 100, path: p, body: ok},
			"404": {uid: uid, path: "/v1/jobs/Q9/" + op, body: ok}, "409": {uid: uid, path: p, body: stale},
			"503": {uid: uid, path: p, body: ok, broken: true},
		}
	}

	seen := 0

	for _, p := range keys(get(doc, "paths")) {
		for _, m := range keys(get(get(doc, "paths"), p)) {
			responses := get(get(get(get(doc, "paths"), p), m), "responses")
			if get(get(get(get(doc, "paths"), p), m), "x-roles") != nil {
				continue
			}

			calls := cases[p+" "+m]

			for _, status := range keys(responses) {
				c, found := calls[status]
				if !found {
					t.Errorf("%s %s: no scenario for documented status %s", m, p, status)

					continue
				}

				seen++
				h := newHarness(t)

				if c.broken {
					h.store.err = errors.New("store down")
				}

				h.cfg.err = c.refuse
				if c.noCheck {
					h = noConfig(t)
				}

				code, b := h.do(c.uid, strings.ToUpper(m), c.path, c.body)
				if strconv.Itoa(code) != status {
					t.Errorf("%s %s scenario %s answered %d: %s", m, p, status, code, b)

					continue
				}

				var body any
				if err := json.Unmarshal(b, &body); err != nil {
					t.Errorf("%s %s %s: body is not JSON: %v", m, p, status, err)

					continue
				}

				schema := get(get(get(resolve(doc, get(responses, status)), "content"), "application/json"), "schema")
				validate(t, doc, schema, body, m+" "+p+" "+status)
			}
		}
	}

	if seen != 2+5+5+5+6+6+6+6+4+4+4+5+4+5+3+3 {
		t.Errorf("%d statuses driven, want 73", seen)
	}
}

// resolve follows a local $ref.
func resolve(doc, n *yamlsrc.Node) *yamlsrc.Node {
	for n != nil {
		ref := get(n, "$ref")
		if ref == nil {
			return n
		}

		n = doc
		for _, part := range strings.Split(strings.TrimPrefix(ref.Value, "#/"), "/") {
			n = get(n, part)
		}
	}

	return nil
}

// validate checks v against the subset of JSON Schema the contract uses.
func validate(t *testing.T, doc, schema *yamlsrc.Node, v any, at string) {
	t.Helper()

	schema = resolve(doc, schema)
	if schema == nil {
		t.Errorf("%s: no schema", at)

		return
	}

	typ := ""
	if n := get(schema, "type"); n != nil {
		typ = n.Value
	}

	switch typ {
	case "object":
		validateObject(t, doc, schema, v, at)
	case "array":
		arr, ok := v.([]any)
		if !ok {
			t.Errorf("%s: %T, want array", at, v)

			return
		}

		for i, it := range arr {
			validate(t, doc, get(schema, "items"), it, at+"["+strconv.Itoa(i)+"]")
		}
	case "string":
		validateString(t, schema, v, at)
	case "integer":
		if f, ok := v.(float64); !ok || f != float64(int64(f)) {
			t.Errorf("%s: %v, want integer", at, v)
		}
	case "boolean":
		if _, ok := v.(bool); !ok {
			t.Errorf("%s: %T, want boolean", at, v)
		}
	default:
		t.Errorf("%s: schema type %q not checked", at, typ)
	}
}

func validateObject(t *testing.T, doc, schema *yamlsrc.Node, v any, at string) {
	t.Helper()

	obj, ok := v.(map[string]any)
	if !ok {
		t.Errorf("%s: %T, want object", at, v)

		return
	}

	props := get(schema, "properties")

	var required []*yamlsrc.Node
	if n := get(schema, "required"); n != nil {
		required = n.Items
	}

	for _, r := range required {
		if _, ok := obj[r.Value]; !ok {
			t.Errorf("%s: required %q missing", at, r.Value)
		}
	}

	for k, val := range obj {
		p := get(props, k)
		if p == nil {
			switch ap := get(schema, "additionalProperties"); {
			case ap != nil && ap.Value == "false":
				t.Errorf("%s: undocumented key %q", at, k)
			case ap != nil && get(ap, "type") != nil:
				validate(t, doc, ap, val, at+"."+k)
			}

			continue
		}

		validate(t, doc, p, val, at+"."+k)
	}
}

func validateString(t *testing.T, schema *yamlsrc.Node, v any, at string) {
	t.Helper()

	s, ok := v.(string)
	if !ok {
		t.Errorf("%s: %T, want string", at, v)

		return
	}

	if f := get(schema, "format"); f != nil && f.Value == "date-time" {
		if _, err := time.Parse(time.RFC3339Nano, s); err != nil {
			t.Errorf("%s: %q is no date-time", at, s)
		}
	}

	if e := get(schema, "enum"); e != nil && !slices.ContainsFunc(e.Items, func(n *yamlsrc.Node) bool { return n.Value == s }) {
		t.Errorf("%s: %q not in the enum", at, s)
	}
}

// noConfig is a harness whose server does not reload.
func noConfig(t *testing.T) *harness {
	t.Helper()

	h := newHarness(t)
	s := &Server{Store: h.store, Instance: "mx1", Log: slog.New(slog.DiscardHandler), Grants: map[uint32][]string{100: {PermInspect}, 400: {PermSimulate}, 500: {PermActivate}}}
	h.h = s.Handler()

	return h
}
