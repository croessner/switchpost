// Copyright (C) 2026 Christian Rößner
//
// SPDX-License-Identifier: GPL-3.0-only

// Command openapicheck compares the published surface of each OpenAPI
// contract under docs/api with its reviewed baseline, a sorted text file next
// to it (admin-v1.yaml → admin-v1.surface). The surface lists every
// operation with its permission, parameters and response codes, and every
// schema property with its type and whether it is required. A line missing
// from the contract is an incompatible change of the published API version;
// a line missing from the baseline is a change nobody recorded. Both fail.
// With -write the baselines are recorded from the contracts, so every change
// shows up in review as a diff of the baseline.
//
// The admin package's contract tests check that the implementation serves
// what the contract says; this check keeps the contract itself stable.
package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/croessner/switchpost/internal/yamlsrc"
)

// main checks or records the baselines of every contract in -dir.
func main() {
	dir := flag.String("dir", "docs/api", "directory of the OpenAPI contracts")
	write := flag.Bool("write", false, "record the baselines instead of checking them")

	flag.Parse()

	files, err := filepath.Glob(filepath.Join(*dir, "*.yaml"))
	if err != nil || len(files) == 0 {
		fmt.Fprintf(os.Stderr, "check-openapi: FAIL: no contract in %s\n", *dir)
		os.Exit(1)
	}

	failed := false

	for _, f := range files {
		if err := checkFile(f, *write); err != nil {
			fmt.Fprintf(os.Stderr, "check-openapi: FAIL: %v\n", err)

			failed = true
		}
	}

	if failed {
		os.Exit(1)
	}

	fmt.Printf("check-openapi: ok (%d contracts match their baselines)\n", len(files))
}

// checkFile compares one contract with its baseline, or records it.
func checkFile(path string, write bool) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}

	doc, errs := yamlsrc.Parse(raw, yamlsrc.Limits{})
	if len(errs) > 0 {
		return fmt.Errorf("%s: %w", path, errs[0])
	}

	got, err := surface(doc)
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}

	base := strings.TrimSuffix(path, filepath.Ext(path)) + ".surface"
	if write {
		return os.WriteFile(base, []byte(strings.Join(got, "\n")+"\n"), 0o644)
	}

	b, err := os.ReadFile(base)
	if err != nil {
		return fmt.Errorf("%s: no baseline (record it with -write): %w", path, err)
	}

	removed, added := diff(strings.Split(strings.TrimRight(string(b), "\n"), "\n"), got)
	if len(removed)+len(added) == 0 {
		return nil
	}

	var msg strings.Builder

	fmt.Fprintf(&msg, "%s differs from %s", path, base)

	for _, l := range removed {
		fmt.Fprintf(&msg, "\n  incompatible, no longer published: %s", l)
	}

	for _, l := range added {
		fmt.Fprintf(&msg, "\n  not in the reviewed baseline: %s", l)
	}

	return fmt.Errorf("%s", msg.String())
}

// diff returns the lines only in want and the lines only in got.
func diff(want, got []string) (removed, added []string) {
	for _, l := range want {
		if !slices.Contains(got, l) {
			removed = append(removed, l)
		}
	}

	for _, l := range got {
		if !slices.Contains(want, l) {
			added = append(added, l)
		}
	}

	return removed, added
}

// surface flattens the published parts of a contract into sorted lines.
func surface(doc *yamlsrc.Node) ([]string, error) {
	if v := get(doc, "openapi"); v == nil || !strings.HasPrefix(v.Value, "3.") {
		return nil, fmt.Errorf("not an OpenAPI 3 document")
	}

	paths := get(doc, "paths")
	if paths == nil {
		return nil, fmt.Errorf("no paths")
	}

	var out []string

	for i, p := range paths.Keys {
		for j, m := range paths.Values[i].Keys {
			lines, err := operation(doc, strings.ToUpper(m.Value)+" "+p.Value, paths.Values[i].Values[j])
			if err != nil {
				return nil, err
			}

			out = append(out, lines...)
		}
	}

	schemas := get(get(doc, "components"), "schemas")
	if schemas != nil {
		for i, name := range schemas.Keys {
			out = append(out, schema(name.Value, schemas.Values[i])...)
		}
	}

	slices.Sort(out)

	return slices.Compact(out), nil
}

// operation lists one operation, its parameters and its response codes.
func operation(doc *yamlsrc.Node, key string, op *yamlsrc.Node) ([]string, error) {
	out := []string{fmt.Sprintf("op %s id=%s permission=%s", key, value(get(op, "operationId")), value(get(op, "x-permission")))}

	if params := get(op, "parameters"); params != nil {
		for _, p := range params.Items {
			p, err := resolve(doc, p)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", key, err)
			}

			out = append(out, fmt.Sprintf("param %s %s in=%s required=%s", key, value(get(p, "name")), value(get(p, "in")), value(get(p, "required"))))
		}
	}

	if body := get(op, "requestBody"); body != nil {
		out = append(out, fmt.Sprintf("body %s required=%s", key, value(get(body, "required"))))
	}

	if resp := get(op, "responses"); resp != nil {
		for _, code := range resp.Keys {
			out = append(out, fmt.Sprintf("response %s %s", key, code.Value))
		}
	}

	return out, nil
}

// schema lists the properties of one component schema and its required
// ones; a property's type is its type keyword or the schema it refers to.
func schema(name string, s *yamlsrc.Node) []string {
	out := []string{fmt.Sprintf("schema %s type=%s", name, value(get(s, "type")))}

	if req := get(s, "required"); req != nil {
		for _, r := range req.Items {
			out = append(out, fmt.Sprintf("schema %s required %s", name, r.Value))
		}
	}

	if props := get(s, "properties"); props != nil {
		for i, p := range props.Keys {
			t := value(get(props.Values[i], "type"))
			if ref := get(props.Values[i], "$ref"); ref != nil {
				t = ref.Value
			}

			out = append(out, fmt.Sprintf("schema %s property %s type=%s", name, p.Value, t))
		}
	}

	return out
}

// resolve follows a local $ref to a component.
func resolve(doc, n *yamlsrc.Node) (*yamlsrc.Node, error) {
	ref := get(n, "$ref")
	if ref == nil {
		return n, nil
	}

	parts, ok := strings.CutPrefix(ref.Value, "#/")
	if !ok {
		return nil, fmt.Errorf("unsupported reference %q", ref.Value)
	}

	cur := doc
	for _, seg := range strings.Split(parts, "/") {
		if cur = get(cur, seg); cur == nil {
			return nil, fmt.Errorf("unresolved reference %q", ref.Value)
		}
	}

	return cur, nil
}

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

// value is the scalar text of n, or "-" when n is absent.
func value(n *yamlsrc.Node) string {
	if n == nil {
		return "-"
	}

	if n.Value == "" && n.Kind != yamlsrc.Scalar {
		return "?"
	}

	return n.Value
}
