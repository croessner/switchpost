package luahost

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/lmdb"
	"github.com/croessner/switchpost/internal/lookup"
	"github.com/croessner/switchpost/internal/luaapi"
	"github.com/croessner/switchpost/internal/luareg"
)

func fields(lines ...string) []Field {
	out := make([]Field, len(lines))

	for i, l := range lines {
		name, _, _ := strings.Cut(l, ":")
		out[i] = Field{Name: strings.TrimSpace(name), Raw: []byte(l)}
	}

	return out
}

func raw(fs []Field) string {
	var b strings.Builder

	for _, f := range fs {
		b.Write(f.Raw)
	}

	return b.String()
}

// TestApply pins the semantics both roles share: granted, unprotected
// fields only, all or nothing, IDs from the snapshot.
func TestApply(t *testing.T) {
	in := fields("Subject: s\r\n", "X-Drop: 1\r\n", "Received : x\r\n", "X-Keep: k\r\n")
	granted := []string{"Subject", "x-drop", "Received", "X-New"}

	for name, tc := range map[string]struct {
		changes []luaapi.Change
		want    string // empty: refused
	}{
		"add":               {[]luaapi.Change{{Op: "add_header", Name: "X-New", Value: "v"}}, "Subject: s\r\nX-Drop: 1\r\nReceived : x\r\nX-Keep: k\r\nX-New: v\r\n"},
		"remove granted":    {[]luaapi.Change{{Op: "remove_header", ID: "h2"}}, "Subject: s\r\nReceived : x\r\nX-Keep: k\r\n"},
		"replace granted":   {[]luaapi.Change{{Op: "replace_header", ID: "h1", Value: "t"}}, "Subject: t\r\nX-Drop: 1\r\nReceived : x\r\nX-Keep: k\r\n"},
		"protected trimmed": {[]luaapi.Change{{Op: "remove_header", ID: "h3"}}, ""},
		"not granted":       {[]luaapi.Change{{Op: "remove_header", ID: "h4"}}, ""},
		"twice":             {[]luaapi.Change{{Op: "remove_header", ID: "h2"}, {Op: "remove_header", ID: "h2"}}, ""},
		"unknown id":        {[]luaapi.Change{{Op: "remove_header", ID: "h5"}}, ""},
		"leading zero":      {[]luaapi.Change{{Op: "remove_header", ID: "h02"}}, ""},
		"add protected":     {[]luaapi.Change{{Op: "add_header", Name: "Received", Value: "v"}}, ""},
		"line break value":  {[]luaapi.Change{{Op: "add_header", Name: "X-New", Value: "a\r\nb"}}, ""},
		"one bad, all fail": {[]luaapi.Change{{Op: "remove_header", ID: "h2"}, {Op: "remove_header", ID: "h3"}}, ""},
	} {
		out, err := Apply(granted, in, tc.changes)

		switch {
		case tc.want == "" && !errors.Is(err, ErrChange):
			t.Errorf("%s: %q, %v; want refused", name, raw(out), err)
		case tc.want != "" && (err != nil || raw(out) != tc.want):
			t.Errorf("%s: %q, %v; want %q", name, raw(out), err, tc.want)
		}
	}

	if raw(in) != "Subject: s\r\nX-Drop: 1\r\nReceived : x\r\nX-Keep: k\r\n" {
		t.Fatalf("Apply changed its input: %q", raw(in))
	}
}

// TestSnapshot: IDs follow the order, values are unfolded, also after a
// bare LF, and invalid UTF-8 is replaced.
func TestSnapshot(t *testing.T) {
	got := Snapshot(fields("Subject: a\r\n b\r\n", "X-LF: c\n d\n", "X-Bin: \xff\r\n"))

	want := []map[string]any{
		{"id": "h1", "name": "Subject", "value": "a b"},
		{"id": "h2", "name": "X-LF", "value": "c d"},
		{"id": "h3", "name": "X-Bin", "value": "\uFFFD"},
	}

	for i, w := range want {
		g, _ := got[i].(map[string]any)
		for k, v := range w {
			if g[k] != v {
				t.Errorf("field %d %s: %q, want %q", i, k, g[k], v)
			}
		}
	}
}

// TestGranted: lua.read_header_names narrows what a script sees, and what it sees keeps
// its ID.
func TestGranted(t *testing.T) {
	list := Snapshot(fields("Subject: a\r\n", "X-Secret: b\r\n", "subject: c\r\n"))

	got, _ := Granted(luaapi.Binding{ReadHeaders: []string{"Subject"}}, "headers", list).([]any)
	if len(got) != 2 || got[1].(map[string]any)["id"] != "h3" {
		t.Errorf("narrowed to %v", got)
	}

	if got, _ := Granted(luaapi.Binding{}, "headers", list).([]any); len(got) != 3 || len(list) != 3 {
		t.Errorf("without a list: %v", got)
	}

	if Granted(luaapi.Binding{ReadHeaders: []string{"Subject"}}, "sender", "a@b.test") != "a@b.test" {
		t.Error("another field changed")
	}
}

// TestOpenRole: a runtime takes only the bindings of its role's stages.
func TestOpenRole(t *testing.T) {
	saved := Program

	t.Cleanup(func() { Program = saved })

	errProgram := errors.New("no worker in this test")
	Program = func() (string, error) { return "", errProgram }

	receiveOnly := config.Instance{LuaBindings: map[string]config.LuaBinding{
		"rcpt": {Stage: "inbound.rcpt", Mode: "enforce"},
	}}

	if rt, err := Open("mx1", receiveOnly, nil, luareg.RoleCleanup); rt != nil || err != nil {
		t.Fatalf("cleanup opened a receive binding: %v %v", rt, err)
	}

	if _, err := Open("mx1", receiveOnly, nil, luareg.RoleReceive); !errors.Is(err, errProgram) {
		t.Fatalf("receive skipped its own binding: %v", err)
	}
}

// TestLookupPatterns: lookup.get answers from a regexp map with the
// first matching pattern, a miss without one, and from static maps.
func TestLookupPatterns(t *testing.T) {
	maps := map[string]config.LookupMap{
		"roles": {Type: "regexp", Patterns: []config.MapPattern{
			{Expr: `^(abuse|postmaster)@`, Values: []string{"system@example.org", "$1-copy@example.org"}},
			{Expr: `^abuse@`, Values: []string{"never"}},
		}},
		"plain": {Type: "static", Entries: map[string][]string{"k": {"v"}}},
		"empty": {Type: "regexp", Patterns: []config.MapPattern{{Expr: `^(x)?k$`, Values: []string{"$1"}}}},
		"after": {Type: "list", MapsRef: []string{"empty", "plain"}},
		"bad":   {Type: "regexp", Patterns: []config.MapPattern{{Expr: `(`, Values: []string{"x"}}}},
	}

	file := filepath.Join(t.TempDir(), "m.lmdb")
	if err := lmdb.Build(file, []lmdb.Entry{{Key: []byte("k"), Value: []byte("a,b")}}, 0o600); err != nil {
		t.Fatal(err)
	}

	maps["file"] = config.LookupMap{Type: "lmdb", Path: file}
	maps["closed"] = maps["file"] // in no binding's allowlist
	maps["all"] = config.LookupMap{Type: "list", MapsRef: []string{"plain", "member", "roles"}}
	maps["member"] = maps["file"]
	maps["down"] = config.LookupMap{Type: "list", MapsRef: []string{"closed", "plain"}}

	rt := &Runtime{maps: maps, patterns: regexpMaps(maps)}
	if err := rt.openFiles(&lookup.Files{}, map[string]config.LuaBinding{"b": {Maps: []string{"file", "all"}}}); err != nil {
		t.Fatal(err)
	}

	defer rt.Close()

	for _, tc := range []struct{ m, key, kind, value string }{
		{"roles", "abuse@example.test", "hit", "system@example.org,abuse-copy@example.org"},
		{"roles", "user@example.test", "miss", ""},
		{"plain", "k", "hit", "v"},
		{"bad", "x", "error", ""},
		{"after", "k", "error", ""},
		{"file", "k", "hit", "a,b"},
		{"file", "x", "miss", ""},
		{"closed", "k", "error", ""},
		{"all", "k", "hit", "v"},
		{"all", "postmaster@example.test", "hit", "system@example.org,postmaster-copy@example.org"},
		{"all", "x", "miss", ""},
		{"down", "k", "error", ""}, // a failed member lets no later one decide
	} {
		if kind, value, _ := rt.lookup(t.Context(), tc.m, tc.key); kind != tc.kind || value != tc.value {
			t.Errorf("%s %s: %s %q", tc.m, tc.key, kind, value)
		}
	}
}
