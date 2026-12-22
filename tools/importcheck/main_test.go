// Copyright (C) 2026 Christian Rößner
//
// SPDX-License-Identifier: GPL-3.0-only

package main

import (
	"bytes"
	"strings"
	"testing"
)

func graph() []Package {
	return []Package{
		{Path: "fmt", Standard: true},
		{Path: "net", Standard: true},
		{Path: "github.com/spf13/cobra"},
		{Path: module + "/smtp", Deps: []string{"fmt", "net", module + "/smtp/internal/wire"}},
		{Path: module + "/smtp/internal/wire", Deps: []string{"fmt"}},
		{Path: module + "/cmd/switchpost-receive", Deps: []string{module + "/internal/receive", module + "/smtp"}},
		{Path: module + "/internal/receive"},
	}
}

func resultFor(t *testing.T, results []Result, prefix string) Result {
	t.Helper()

	for _, r := range results {
		if strings.HasPrefix(r.Rule, prefix) {
			return r
		}
	}

	t.Fatalf("no rule %q", prefix)

	return Result{}
}

func TestCleanGraphPasses(t *testing.T) {
	results := Evaluate(graph())

	if r := resultFor(t, results, "smtp library"); r.Checked != 2 || len(r.Violations) != 0 {
		t.Fatalf("smtp rule = %+v", r)
	}

	if r := resultFor(t, results, "switchpost-receive"); r.Checked != 1 || len(r.Violations) != 0 {
		t.Fatalf("receive rule = %+v", r)
	}
}

func TestSMTPMustNotImportThirdPartyOrInternal(t *testing.T) {
	pkgs := graph()
	pkgs[3].Deps = append(pkgs[3].Deps, "github.com/spf13/cobra", module+"/internal/worker")

	r := resultFor(t, Evaluate(pkgs), "smtp library")
	if len(r.Violations) != 2 {
		t.Fatalf("violations = %+v, want 2", r.Violations)
	}
}

func TestUnlistedModulePackageFails(t *testing.T) {
	pkgs := graph()
	pkgs[5].Deps = append(pkgs[5].Deps, module+"/internal/delivery")

	r := resultFor(t, Evaluate(pkgs), "switchpost-receive")
	if len(r.Violations) != 1 || r.Violations[0].Dep != module+"/internal/delivery" {
		t.Fatalf("an unlisted package must fail: %+v", r.Violations)
	}
}

func TestSharedAndThirdPartyAllowed(t *testing.T) {
	pkgs := graph()
	pkgs[5].Deps = append(pkgs[5].Deps, module+"/internal/cli", module+"/internal/buildinfo", "github.com/spf13/cobra")

	if r := resultFor(t, Evaluate(pkgs), "switchpost-receive"); len(r.Violations) != 0 {
		t.Fatalf("violations = %+v", r.Violations)
	}
}

func TestQueueMayNotImportDeliver(t *testing.T) {
	pkgs := append(graph(), Package{Path: module + "/cmd/switchpost-queue", Deps: []string{module + "/internal/deliver"}})

	if r := resultFor(t, Evaluate(pkgs), "switchpost-queue"); len(r.Violations) != 1 {
		t.Fatalf("violations = %+v", r.Violations)
	}
}

func TestRoleMustNotImportTestSupport(t *testing.T) {
	pkgs := append(graph(), Package{Path: module + "/cmd/switchpost-queue", Deps: []string{module + "/internal/queue/storetest"}})

	if r := resultFor(t, Evaluate(pkgs), "switchpost-queue"); len(r.Violations) != 1 {
		t.Fatalf("violations = %+v", r.Violations)
	}
}

func TestRoleMustNotImportOtherRole(t *testing.T) {
	pkgs := graph()
	pkgs[5].Deps = append(pkgs[5].Deps, module+"/internal/deliver/smtpclient")

	r := resultFor(t, Evaluate(pkgs), "switchpost-receive")
	if len(r.Violations) != 1 || r.Violations[0].Dep != module+"/internal/deliver/smtpclient" {
		t.Fatalf("violations = %+v", r.Violations)
	}
}

func TestSimilarPrefixIsNotARole(t *testing.T) {
	pkgs := graph()
	pkgs = append(pkgs, Package{Path: module + "/cmd/switchpost-queue", Deps: []string{module + "/internal/queueclient"}})

	r := resultFor(t, Evaluate(pkgs), "switchpost-queue")
	if len(r.Violations) != 1 {
		t.Fatalf("internal/queueclient must not match the internal/queue allowance: %+v", r.Violations)
	}
}

func TestMissingPackagesAreNotApplicable(t *testing.T) {
	var out bytes.Buffer

	code := report(&out, Evaluate([]Package{{Path: "fmt", Standard: true}}))
	if code != 0 {
		t.Fatalf("code = %d", code)
	}

	if !strings.Contains(out.String(), "smtp library uses only the standard library: NOT APPLICABLE") {
		t.Fatalf("output = %q", out.String())
	}
}

func TestViolationFailsReport(t *testing.T) {
	var out bytes.Buffer

	pkgs := graph()
	pkgs[4].Deps = append(pkgs[4].Deps, "github.com/spf13/cobra")

	if code := report(&out, Evaluate(pkgs)); code != 1 {
		t.Fatalf("code = %d, want 1", code)
	}
}

func TestParseGraph(t *testing.T) {
	pkgs, err := parseGraph([]byte("fmt\ttrue\terrors,io\terrors\nexample.org/x [example.org/x.test]\tfalse\texample.org/y [example.org/x.test]\texample.org/y [example.org/x.test]\nexample.org/z\tfalse\t\t\n"))
	if err != nil {
		t.Fatal(err)
	}

	if len(pkgs) != 3 || len(pkgs[2].Deps) != 0 || !pkgs[0].Standard || len(pkgs[0].Deps) != 2 || pkgs[1].Standard ||
		pkgs[1].Path != "example.org/x" || pkgs[1].Deps[0] != "example.org/y" || pkgs[1].Imports[0] != "example.org/y" ||
		len(pkgs[0].Imports) != 1 {
		t.Fatalf("pkgs = %+v", pkgs)
	}

	if _, err := parseGraph([]byte("broken line\n")); err == nil {
		t.Fatal("expected error for malformed line")
	}
}

func TestUnregisteredRoleProgramFails(t *testing.T) {
	pkgs := append(graph(), Package{Path: module + "/cmd/switchpost-extra"})

	r := resultFor(t, Evaluate(pkgs), "every role program")
	if len(r.Violations) != 1 {
		t.Fatalf("violations = %+v", r.Violations)
	}
}

func TestNormalizeTestVariants(t *testing.T) {
	cases := map[string]string{
		module + "/cmd/switchpost-queue [" + module + "/cmd/switchpost-queue.test]": module + "/cmd/switchpost-queue",
		module + "/cmd/switchpost-queue.test":                                       module + "/cmd/switchpost-queue",
		module + "/cmd/switchpost-queue_test":                                       module + "/cmd/switchpost-queue",
		"fmt":                                                                       "fmt",
	}

	for in, want := range cases {
		if got := normalize(in); got != want {
			t.Errorf("normalize(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestCmdTestPackageIsChecked(t *testing.T) {
	pkgs, err := parseGraph([]byte(module + "/cmd/switchpost-queue.test\tfalse\t" + module + "/internal/delivery\t\n"))
	if err != nil {
		t.Fatal(err)
	}

	results := Evaluate(pkgs)
	if r := resultFor(t, results, "every role program"); len(r.Violations) != 0 {
		t.Fatalf("test main must map to its registered role: %+v", r.Violations)
	}

	if r := resultFor(t, results, "switchpost-queue"); len(r.Violations) != 1 {
		t.Fatalf("test imports must be checked: %+v", r.Violations)
	}
}

func TestThirdPartyImportsAllowlisted(t *testing.T) {
	const yamlsrc = module + "/internal/yamlsrc"

	pkgs := append(graph(),
		Package{Path: yamlsrc, Imports: []string{"fmt", "go.yaml.in/yaml/v4"}},
		Package{Path: module + "/internal/config", Imports: []string{yamlsrc}, Deps: []string{yamlsrc, "go.yaml.in/yaml/v4"}},
		Package{Path: module + "/cmd/switchpost-receive", Imports: []string{"github.com/spf13/cobra"}},
	)

	if r := resultFor(t, Evaluate(pkgs), "third-party imports"); len(r.Violations) != 0 || r.Checked == 0 {
		t.Fatalf("clean graph: %+v", r)
	}

	pkgs = append(pkgs,
		Package{Path: module + "/internal/other", Imports: []string{"github.com/ghodss/yaml"}},
		Package{Path: module + "/internal/config", Imports: []string{"go.yaml.in/yaml/v4"}},
		Package{Path: yamlsrc, Imports: []string{"github.com/spf13/viper"}},
	)

	if r := resultFor(t, Evaluate(pkgs), "third-party imports"); len(r.Violations) != 3 {
		t.Fatalf("violations = %+v, want 3", r.Violations)
	}
}
