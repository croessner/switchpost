// Copyright (C) 2026 Christian Rößner
//
// SPDX-License-Identifier: GPL-3.0-only

// Command importcheck verifies the package boundaries required by the
// architecture against the transitive Go import graph.
//
// Rules:
//   - The independent SMTP/LMTP library under smtp/ depends only on the Go
//     standard library and its own subpackages. This is a local decision
//     stricter than the architecture, which forbids Fx and SwitchPost
//     internals; widen it only in a reviewed change.
//   - Every direct import outside the standard library and this module is
//     allowlisted per package in thirdParty. In particular only
//     internal/yamlsrc imports the YAML library, so the parser that enforces
//     the configuration's YAML subset cannot be bypassed and the library
//     can be replaced in one place. A new dependency fails until allowed.
//   - A role program under cmd/switchpost-<role> may import, from this
//     module, only the packages on its explicit allowlist below. Any other
//     SwitchPost package, including a new one, fails until it is allowed.
//     Test-support packages (testOnly) fail even inside an allowed prefix.
//
// The graph includes test dependencies and is evaluated for every GOOS in
// goosList so that build-constrained files are covered. A rule without
// matching packages is reported as not applicable.
package main

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"os"
	"os/exec"
	"sort"
	"strings"
)

const module = "github.com/croessner/switchpost"

// shared lists module packages any role program may import.
// The configuration compiler checks address syntax with the smtp package and
// frame bounds with queuewire's constants, so every role links both.
var shared = []string{"internal/buildinfo", "internal/cli", "internal/clock", "internal/config", "internal/manifest", "internal/failpoint", "internal/generation", "internal/luareg", "internal/roff", "internal/worker", "internal/yamlsrc", "internal/ipc/queuewire", "smtp"}

// thirdParty maps module package prefixes (relative to the module) to the
// third-party import paths their packages may import directly. Test
// variants are checked under the package they test.
var thirdParty = map[string][]string{
	"cmd": {"github.com/spf13/cobra"},
	// The generated command reference reads the flag sets.
	"internal/cli":       {"github.com/spf13/cobra", "github.com/spf13/pflag"},
	"internal/managecli": {"github.com/spf13/cobra"},
	"internal/yamlsrc":   {"go.yaml.in/yaml/v4"},
	// Only the Lua VM wrapper, run by switchpost-lua alone, imports the
	// interpreter (ARCHITECTURE "Isolation and failure contract").
	"internal/luavm":     {"github.com/croessner/gopher-lua-jit", "github.com/croessner/gopher-lua-jit/parse"},
	"cmd/switchpost-lua": {"github.com/croessner/gopher-lua-jit"},
	// Only the PostgreSQL store talks to the database driver.
	"internal/dnsres":  {"golang.org/x/net/dns/dnsmessage"},
	"internal/deliver": {"golang.org/x/net/idna"},
	// HTTP/3 to scanners (draft-degennaro-mta-hooks-03 §7.1), and charsets and
	// text comparison of the messages they see.
	"internal/hooks":   {"github.com/quic-go/quic-go", "github.com/quic-go/quic-go/http3"},
	"internal/mailobj": {"golang.org/x/text/cases", "golang.org/x/text/encoding/htmlindex", "golang.org/x/text/unicode/norm"},
	// Receive's DNS checks of the client (reverse names, DNS lists).
	"internal/receive": {"golang.org/x/net/dns/dnsmessage", "golang.org/x/net/idna",
		"google.golang.org/grpc", "google.golang.org/grpc/codes", "google.golang.org/grpc/credentials", "google.golang.org/grpc/keepalive", "google.golang.org/grpc/peer", "google.golang.org/grpc/status"},
	// Destination budget maps compare domains as deliver counts them.
	"internal/config":         {"golang.org/x/net/idna"},
	"internal/e2e":            {"github.com/jackc/pgx/v5", "google.golang.org/grpc", "google.golang.org/grpc/codes", "google.golang.org/grpc/credentials", "google.golang.org/grpc/status"},
	"internal/pgpool":         {"github.com/jackc/pgx/v5", "github.com/jackc/pgx/v5/pgxpool"},
	"internal/tlsrpt/service": {"github.com/jackc/pgx/v5", "github.com/jackc/pgx/v5/pgconn", "github.com/jackc/pgx/v5/pgxpool"},
	"internal/mtasts/pgsts":   {"github.com/jackc/pgx/v5", "github.com/jackc/pgx/v5/pgconn", "github.com/jackc/pgx/v5/pgxpool"},
	"internal/dnssec":         {"github.com/miekg/dns"},
	"internal/queue/pgstore":  {"github.com/jackc/pgx/v5", "github.com/jackc/pgx/v5/pgconn", "github.com/jackc/pgx/v5/pgxpool"},
	// The lookup helper's maps (M4.4 WP-1).
	"internal/lookuphelper": {"github.com/jackc/pgx/v5", "github.com/jackc/pgx/v5/pgconn", "github.com/jackc/pgx/v5/pgxpool", "github.com/go-ldap/ldap/v3", "github.com/go-asn1-ber/asn1-ber", "github.com/go-sql-driver/mysql"}, // asn1-ber: the tests' LDAP peer
	// Only the Nauthilus and lookup clients and their generated code talk
	// gRPC.
	"internal/lookup": {
		"google.golang.org/grpc", "google.golang.org/grpc/backoff", "google.golang.org/grpc/codes", "google.golang.org/grpc/credentials", "google.golang.org/grpc/keepalive",
		"google.golang.org/grpc/peer", "google.golang.org/grpc/status", "google.golang.org/protobuf/proto",
		"google.golang.org/protobuf/reflect/protoreflect", "google.golang.org/protobuf/runtime/protoimpl",
	},
	// The internal handoff (M8.1): its client in deliver, its server in
	// receive.
	"internal/relay": {
		"google.golang.org/grpc", "google.golang.org/grpc/backoff", "google.golang.org/grpc/codes", "google.golang.org/grpc/connectivity", "google.golang.org/grpc/credentials", "google.golang.org/grpc/keepalive",
		"google.golang.org/grpc/metadata", "google.golang.org/grpc/peer", "google.golang.org/grpc/status", "google.golang.org/protobuf/proto",
		"google.golang.org/protobuf/reflect/protoreflect", "google.golang.org/protobuf/runtime/protoimpl",
	},
	"internal/clientcreds": {"google.golang.org/grpc/codes", "google.golang.org/grpc/status"},
	// OTLP export encodes its Protobuf by hand (M4.5 WP-4d).
	"internal/metrics/otlp": {"google.golang.org/protobuf/encoding/protowire"},
	// The MCP endpoint (M19).
	"internal/mcpserver": {"github.com/modelcontextprotocol/go-sdk/auth", "github.com/modelcontextprotocol/go-sdk/jsonrpc", "github.com/modelcontextprotocol/go-sdk/mcp"},
	// The JMAP submission server (M20): its store and the client of the native
	// submission service.
	"internal/jmapserver": {
		"github.com/jackc/pgx/v5", "github.com/jackc/pgx/v5/pgconn", "github.com/jackc/pgx/v5/pgxpool",
		"google.golang.org/grpc", "google.golang.org/grpc/backoff", "google.golang.org/grpc/codes", "google.golang.org/grpc/credentials", "google.golang.org/grpc/keepalive", "google.golang.org/grpc/status",
	},
	"internal/nauthilus": {
		"google.golang.org/grpc", "google.golang.org/grpc/backoff", "google.golang.org/grpc/codes", "google.golang.org/grpc/credentials", "google.golang.org/grpc/grpclog", "google.golang.org/grpc/keepalive",
		"google.golang.org/grpc/metadata", "google.golang.org/grpc/status", "google.golang.org/protobuf/proto",
		"google.golang.org/protobuf/reflect/protoreflect", "google.golang.org/protobuf/runtime/protoimpl",
		// The policy contract's timestamp values (generated code only).
		"google.golang.org/protobuf/types/known/timestamppb",
	},
}

// testOnly lists module packages that exist for tests; no role program may
// import them.
var testOnly = []string{"internal/queue/storetest", "internal/testpki", "internal/nauthilus/nauthilustest", "internal/lookup/lookuptest", "internal/hooks/hookstest"}

// allowed maps each role program to the additional module packages it may
// import (prefixes, relative to the module). Roles absent from the
// repository are reported as not applicable.
var allowed = map[string][]string{
	"receive": {"internal/proxyproto", "internal/manage", "internal/managecli", "internal/lmdb", "internal/cdb", "internal/mapfile", "internal/scrape", "internal/timing", "internal/metrics", "internal/receive", "internal/authres", "internal/copygrant", "internal/clientcreds", "internal/relay", "internal/dkim2", "internal/ipc", "internal/lookup", "internal/lookupconn", "internal/dnsres", "internal/dnssec", "internal/dnsprofile", "internal/nauthilus", "internal/hooks", "internal/hookhost", "internal/mailobj", "internal/credfile", "internal/luaapi", "internal/luahost", "smtp"},
	// A Lua host resolves the scripts' map lookups (internal/lookup).
	"cleanup": {"internal/manage", "internal/managecli", "internal/diskfree", "internal/authres", "internal/dkimsign", "internal/lmdb", "internal/cdb", "internal/mapfile", "internal/scrape", "internal/timing", "internal/metrics", "internal/credfile", "internal/cleanup", "internal/ipc", "internal/luaapi", "internal/luahost", "internal/lookup"},
	"queue":   {"internal/manage", "internal/managecli", "internal/diskfree", "internal/pgpool", "internal/lmdb", "internal/cdb", "internal/mapfile", "internal/scrape", "internal/timing", "internal/queue", "internal/dkim2", "internal/ipc", "internal/credfile", "internal/metrics", "internal/luaapi", "internal/luahost", "internal/lookup"},
	"deliver": {"internal/manage", "internal/managecli", "internal/pgpool", "internal/lmdb", "internal/cdb", "internal/mapfile", "internal/scrape", "internal/timing", "internal/metrics", "internal/deliver", "internal/clientcreds", "internal/relay", "internal/dkim2", "internal/ipc", "internal/hooks", "internal/hookhost", "internal/mailobj", "internal/credfile", "internal/lookup", "internal/lookupconn", "internal/dnsres", "internal/dnssec", "internal/dnsprofile", "internal/dane", "internal/mtasts", "internal/tlsrpt", "internal/luaapi", "internal/luahost", "smtp"},
	"lua":     {"internal/luaapi", "internal/luavm"},
	"tlsrpt":  {"internal/pgpool", "internal/dkimsign", "internal/scrape", "internal/timing", "internal/metrics", "internal/tlsrpt", "internal/credfile", "internal/dnsres", "internal/dnssec", "internal/dnsprofile"},
	"lookup":  {"internal/pgpool", "internal/lookuphelper", "internal/credfile", "internal/ipc"},
	// Only a client of the management API: neither the queue nor another role's
	// protocol is within its reach. The map packages come with internal/manage.
	"mcp": {"internal/gate", "docs/api", "internal/lookup", "internal/lmdb", "internal/cdb", "internal/mapfile", "internal/mcpserver", "internal/manage", "internal/ipc", "internal/credfile", "internal/scrape", "internal/timing", "internal/metrics"},
	// A producer of the native submission contract with a database of its own:
	// neither the queue nor its protocol is within its reach.
	"jmap":    {"internal/jmapserver", "internal/gate", "internal/pgpool", "internal/nauthilus", "internal/clientcreds", "internal/credfile", "internal/proxyproto", "internal/relay", "internal/scrape", "internal/timing", "internal/metrics"},
	"map":     {"internal/lmdb", "internal/cdb", "internal/mapfile"},
	"rollout": {"internal/manage", "internal/credfile", "internal/rollout", "internal/ipc", "internal/timing", "internal/metrics", "internal/lookup"},
}

// roles fixes the report order.
var roles = []string{"receive", "cleanup", "queue", "deliver", "lua", "tlsrpt", "lookup", "mcp", "jmap", "map"}

// goosList are the operating systems whose build constraints are checked.
var goosList = []string{"linux", "darwin"}

// Package is one entry of the import graph.
type Package struct {
	Path     string
	Standard bool
	Deps     []string
	Imports  []string
}

// Violation is one forbidden dependency.
type Violation struct {
	Rule    string
	Package string
	Dep     string
}

// Result is the outcome of one rule.
type Result struct {
	Rule       string
	Checked    int
	Violations []Violation
}

func main() {
	code := 0

	for _, goos := range goosList {
		pkgs, err := loadGraph(goos)
		if err != nil {
			fmt.Fprintf(os.Stderr, "importcheck: GOOS=%s: %v\n", goos, err)
			os.Exit(1)
		}

		fmt.Printf("importcheck: GOOS=%s, %d packages incl. tests\n", goos, len(pkgs))

		if report(os.Stdout, Evaluate(pkgs)) != 0 {
			code = 1
		}
	}

	os.Exit(code)
}

// report prints results and returns the exit code.
func report(w io.Writer, results []Result) int {
	code := 0

	for _, r := range results {
		switch {
		case r.Checked == 0:
			fmt.Fprintf(w, "importcheck: %s: NOT APPLICABLE (no matching packages)\n", r.Rule)
		case len(r.Violations) == 0:
			fmt.Fprintf(w, "importcheck: %s: ok (%d packages)\n", r.Rule, r.Checked)
		default:
			code = 1

			for _, v := range r.Violations {
				fmt.Fprintf(w, "importcheck: %s: FAIL %s imports %s\n", r.Rule, v.Package, v.Dep)
			}
		}
	}

	return code
}

// Evaluate applies all rules to the module's packages.
func Evaluate(pkgs []Package) []Result {
	std := map[string]bool{}

	for _, p := range pkgs {
		if p.Standard {
			std[p.Path] = true
		}
	}

	results := []Result{smtpRule(pkgs, std), thirdPartyRule(pkgs, std)}

	for _, role := range roles {
		results = append(results, roleRule(pkgs, role))
	}

	return append(results, registeredRule(pkgs))
}

// registeredRule fails for a role program without an allowlist entry, so a
// new program cannot escape the boundary check.
func registeredRule(pkgs []Package) Result {
	prefix := module + "/cmd/"
	res := Result{Rule: "every role program has an import allowlist"}

	for _, p := range pkgs {
		if !strings.HasPrefix(p.Path, prefix) {
			continue
		}

		res.Checked++

		name := strings.SplitN(strings.TrimPrefix(p.Path, prefix), "/", 2)[0]
		if _, ok := allowed[strings.TrimPrefix(name, "switchpost-")]; !ok || !strings.HasPrefix(name, "switchpost-") {
			res.Violations = append(res.Violations, Violation{res.Rule, p.Path, "(no allowlist entry)"})
		}
	}

	return res
}

func smtpRule(pkgs []Package, std map[string]bool) Result {
	const prefix = module + "/smtp"

	res := Result{Rule: "smtp library uses only the standard library"}

	for _, p := range pkgs {
		if !within(p.Path, prefix) {
			continue
		}

		res.Checked++

		for _, d := range p.Deps {
			if std[d] || within(d, prefix) {
				continue
			}

			res.Violations = append(res.Violations, Violation{res.Rule, p.Path, d})
		}
	}

	return res
}

func thirdPartyRule(pkgs []Package, std map[string]bool) Result {
	res := Result{Rule: "third-party imports are allowlisted (YAML only in internal/yamlsrc)"}

	for _, p := range pkgs {
		if !within(p.Path, module) {
			continue
		}

		res.Checked++

		for _, d := range p.Imports {
			if std[d] || within(d, module) || d == "C" || d == "unsafe" || thirdPartyAllowed(p.Path, d) {
				continue
			}

			res.Violations = append(res.Violations, Violation{res.Rule, p.Path, d})
		}
	}

	return res
}

func thirdPartyAllowed(pkg, dep string) bool {
	for rel, deps := range thirdParty {
		if !within(pkg, module+"/"+rel) {
			continue
		}

		for _, d := range deps {
			if dep == d {
				return true
			}
		}
	}

	return false
}

func roleRule(pkgs []Package, role string) Result {
	cmd := module + "/cmd/switchpost-" + role
	res := Result{Rule: "switchpost-" + role + " imports only allowed SwitchPost packages"}
	permitted := append(append([]string{}, shared...), allowed[role]...)

	for _, p := range pkgs {
		if !within(p.Path, cmd) {
			continue
		}

		res.Checked++

		for _, d := range p.Deps {
			if !within(d, module) || within(d, cmd) || (permittedDep(d, permitted) && !permittedDep(d, testOnly)) {
				continue
			}

			res.Violations = append(res.Violations, Violation{res.Rule, p.Path, d})
		}
	}

	return res
}

func permittedDep(dep string, permitted []string) bool {
	for _, rel := range permitted {
		if within(dep, module+"/"+rel) {
			return true
		}
	}

	return false
}

// within reports whether path equals prefix or lies below it.
func within(path, prefix string) bool {
	return path == prefix || strings.HasPrefix(path, prefix+"/")
}

// normalize maps test variants that go list -test reports onto the package
// they test: "pkg [pkg.test]", the synthesized "pkg.test" main package and
// an external "pkg_test" package all become "pkg", so their imports are
// checked under the same rule. A real package directory ending in "_test"
// would be folded the same way; the project does not use such names.
func normalize(path string) string {
	if i := strings.Index(path, " ["); i >= 0 {
		path = path[:i]
	}

	path = strings.TrimSuffix(path, ".test")

	return strings.TrimSuffix(path, "_test")
}

// loadGraph lists the module's packages, including test variants, with
// transitive dependencies for one GOOS.
func loadGraph(goos string) ([]Package, error) {
	out, err := goList(goos, "-deps", "-test", "-f", "{{.ImportPath}}\t{{.Standard}}\t{{join .Deps \",\"}}\t{{join .Imports \",\"}}", "./...")
	if err != nil {
		return nil, err
	}

	return parseGraph(out)
}

func goList(goos string, args ...string) ([]byte, error) {
	var stderr bytes.Buffer

	goCmd := os.Getenv("GO")
	if goCmd == "" {
		goCmd = "go"
	}

	cmd := exec.Command(goCmd, append([]string{"list"}, args...)...)
	cmd.Env = append(os.Environ(), "GOOS="+goos)
	cmd.Stderr = &stderr

	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("go list: %w: %s", err, strings.TrimSpace(stderr.String()))
	}

	return out, nil
}

func parseGraph(out []byte) ([]Package, error) {
	var pkgs []Package

	sc := bufio.NewScanner(bytes.NewReader(out))
	sc.Buffer(make([]byte, 0, 64*1024), 16*1024*1024)

	for sc.Scan() {
		fields := strings.SplitN(sc.Text(), "\t", 4)
		if len(fields) != 4 {
			return nil, fmt.Errorf("unexpected go list line %q", sc.Text())
		}

		pkgs = append(pkgs, Package{
			Path:     normalize(fields[0]),
			Standard: fields[1] == "true",
			Deps:     splitList(fields[2]),
			Imports:  splitList(fields[3]),
		})
	}

	return pkgs, sc.Err()
}

// splitList splits a comma-separated go list field into sorted, normalized
// package paths.
func splitList(field string) []string {
	var out []string

	for _, d := range strings.Split(field, ",") {
		if d != "" {
			out = append(out, normalize(d))
		}
	}

	sort.Strings(out)

	return out
}
