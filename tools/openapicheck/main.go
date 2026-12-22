// Copyright (C) 2026 Christian Rößner
//
// SPDX-License-Identifier: GPL-3.0-only

// Command openapicheck compares the published surface of each OpenAPI
// contract under docs/api with its reviewed baseline, a sorted text file next
// to it (admin-v1.yaml → admin-v1.surface). The surface lists every value
// below paths and components except descriptions: operations, permissions,
// parameters, request and response payload schemas, schema properties,
// array items, enumerations and required fields. A line missing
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

// surface flattens the published parts of a contract into sorted lines:
// every scalar below paths and components as "location=value", except
// the descriptive keys, which no client depends on. Operations, parameters,
// request bodies, response codes and their payload schemas, schema types,
// properties, array items, enumerations, formats and required fields all
// appear, so any change to them shows as a removed or an added line.
func surface(doc *yamlsrc.Node) ([]string, error) {
	if v := get(doc, "openapi"); v == nil || !strings.HasPrefix(v.Value, "3.") {
		return nil, fmt.Errorf("not an OpenAPI 3 document")
	}

	if get(doc, "paths") == nil {
		return nil, fmt.Errorf("no paths")
	}

	for _, top := range []string{"paths", "components"} {
		if err := checkRefs(doc, get(doc, top)); err != nil {
			return nil, err
		}
	}

	var out []string

	flatten("paths", get(doc, "paths"), false, &out)
	flatten("components", get(doc, "components"), false, &out)

	slices.Sort(out)

	return slices.Compact(out), nil
}

// checkRefs resolves every $ref below n: a reference outside the document
// or to nothing would leave a client without the definition it names.
func checkRefs(doc, n *yamlsrc.Node) error {
	if n == nil {
		return nil
	}

	switch n.Kind {
	case yamlsrc.Mapping:
		for i, k := range n.Keys {
			if k.Value == "$ref" && n.Values[i].Kind == yamlsrc.Scalar {
				if _, err := resolve(doc, n); err != nil {
					return err
				}

				continue
			}

			if err := checkRefs(doc, n.Values[i]); err != nil {
				return err
			}
		}
	case yamlsrc.Sequence:
		for _, item := range n.Items {
			if err := checkRefs(doc, item); err != nil {
				return err
			}
		}
	}

	return nil
}

// resolve follows a local $ref of n to its target.
func resolve(doc, n *yamlsrc.Node) (*yamlsrc.Node, error) {
	ref := get(n, "$ref")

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

// descriptive are keys that document a contract without changing what a
// client sends or receives.
var descriptive = map[string]bool{"description": true, "summary": true, "title": true, "example": true, "examples": true, "externalDocs": true}

// named are the keys whose mapping holds names chosen by the contract
// (properties, schemas, media types, response codes), never keywords: a
// property called "description" is part of the payload.
var named = map[string]bool{
	"properties": true, "patternProperties": true, "schemas": true, "parameters": true, "responses": true, "headers": true,
	"requestBodies": true, "securitySchemes": true, "links": true, "callbacks": true, "pathItems": true, "content": true,
	"encoding": true, "mapping": true, "variables": true, "paths": true,
}

// flatten appends the scalars below n. A sequence of scalars (required,
// enum) lists each value under "location[]", so their order does not
// matter; a sequence of mappings names each item by its name and location
// (a parameter), its $ref, or else its position.
func flatten(at string, n *yamlsrc.Node, names bool, out *[]string) {
	if n == nil {
		return
	}

	switch n.Kind {
	case yamlsrc.Mapping:
		// Each key is a line of its own, so a key whose content is only
		// descriptive (a response code with a description) still counts.
		// The keys of a mapping of names are never descriptive.
		for i, k := range n.Keys {
			if names || !descriptive[k.Value] {
				*out = append(*out, at+"."+k.Value)
				flatten(at+"."+k.Value, n.Values[i], !names && named[k.Value], out)
			}
		}
	case yamlsrc.Sequence:
		for i, item := range n.Items {
			flatten(at+"["+itemName(item, i)+"]", item, false, out)
		}
	default:
		*out = append(*out, at+"="+n.Value)
	}
}

// itemName names one sequence item: empty for a scalar, so equal values
// collapse into one line, else name@in, the $ref, or the position.
func itemName(item *yamlsrc.Node, i int) string {
	switch {
	case item.Kind != yamlsrc.Mapping:
		return ""
	case get(item, "name") != nil:
		return value(get(item, "name")) + "@" + value(get(item, "in"))
	case get(item, "$ref") != nil:
		return get(item, "$ref").Value
	default:
		return fmt.Sprint(i)
	}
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
