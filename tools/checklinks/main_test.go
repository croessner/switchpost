// Copyright (C) 2026 Christian Rößner
//
// SPDX-License-Identifier: GPL-3.0-only

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSlug(t *testing.T) {
	cases := map[string]string{
		"SwitchPost architecture":                       "switchpost-architecture",
		"9. Implementation decisions and release gates": "9-implementation-decisions-and-release-gates",
		"End-to-end Docker tests under `contrib/`":      "end-to-end-docker-tests-under-contrib",
		"CLI, HTTP contracts and documentation":         "cli-http-contracts-and-documentation",
		"M1 · Local mail path":                          "m1--local-mail-path",
		"[Linked](x.md) title":                          "linked-title",
		"snake_case Ünïcode":                            "snake_case-ünïcode",
		"Title _emph_ here":                             "title-emph-here",
		"__init__ and *star*":                           "init-and-star",
		"`__init__` method":                             "__init__-method",
	}

	for in, want := range cases {
		if got := Slug(in); got != want {
			t.Errorf("Slug(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestParseSkipsCodeAndCountsDuplicates(t *testing.T) {
	src := strings.Join([]string{
		"# Title",
		"## Part",
		"## Part",
		`<a id="Custom-ID"></a>`,
		"See [a](b.md#part-1) and `[not](a link)`.",
		"```",
		"[inside](fence.md)",
		"# not a heading",
		"```",
		"![img](pic.svg \"t\")",
	}, "\n")

	doc, err := Parse(strings.NewReader(src))
	if err != nil {
		t.Fatal(err)
	}

	for _, a := range []string{"title", "part", "part-1", "custom-id"} {
		if !doc.Anchors[a] {
			t.Errorf("missing anchor %q in %v", a, doc.Anchors)
		}
	}

	if doc.Anchors["not-a-heading"] {
		t.Error("heading inside a fence was indexed")
	}

	if len(doc.Links) != 2 || doc.Links[0].Target != "b.md#part-1" || doc.Links[1].Target != "pic.svg" {
		t.Fatalf("links = %+v", doc.Links)
	}
}

func TestParseLinkForms(t *testing.T) {
	src := strings.Join([]string{
		"[single](a.md 'title') [paren](b.md (title)) [angle](<c d.md>)",
		"[ref use][r1] and [collapsed][] and matrix[i][j]",
		"[paren](k_(a).md) <a href='l.md'>l</a>",
		"[r1]: e.md#x",
		"[collapsed]: <f g.md>",
		`<a href="h.md">h</a> <img src="i.svg" alt="">`,
		"````md",
		"```",
		"[inside](fence.md)",
		"````",
		"[after](j.md)",
	}, "\n")

	doc, err := Parse(strings.NewReader(src))
	if err != nil {
		t.Fatal(err)
	}

	var got []string
	for _, l := range doc.Links {
		got = append(got, l.Target)
	}

	want := "a.md b.md c d.md k_(a).md l.md e.md#x f g.md h.md i.svg j.md"
	if strings.Join(got, " ") != want {
		t.Fatalf("links = %q\nwant    %q", strings.Join(got, " "), want)
	}
}

func write(t *testing.T, dir, name, content string) {
	t.Helper()

	path := filepath.Join(dir, name)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestCheckTree(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "README.md", strings.Join([]string{
		"# Top",
		"[ok](docs/a.md#section-one)",
		"[self](#top)",
		"[ext](https://example.org/x)",
		"[missing file](docs/none.md)",
		"[missing anchor](docs/a.md#nope)",
		"[escape](../outside.md)",
		"[dir](docs/)",
		"[frag on svg](docs/p.svg#x)",
		"[root](/docs/a.md#section%2Done)",
		"[encoded](docs/a.md#Section-One)",
	}, "\n"))
	write(t, dir, ".agents/skill/SKILL.md", "[up](../../docs/missing.md)\n")
	write(t, dir, "docs/a.md", "## Section one\n")
	write(t, dir, "docs/p.svg", "<svg/>")

	problems, checked, external, err := CheckTree(dir)
	if err != nil {
		t.Fatal(err)
	}

	if checked != 10 || external != 1 {
		t.Fatalf("checked=%d external=%d", checked, external)
	}

	want := map[string]string{
		"docs/none.md":          "target does not exist",
		"docs/a.md#nope":        "anchor not found",
		"../outside.md":         "target leaves the repository",
		"docs/p.svg#x":          "fragment on a non-Markdown target",
		"../../docs/missing.md": "target does not exist",
	}

	if len(problems) != len(want) {
		t.Fatalf("problems = %+v", problems)
	}

	for _, p := range problems {
		if want[p.Target] != p.Reason {
			t.Errorf("%s: reason %q, want %q", p.Target, p.Reason, want[p.Target])
		}
	}
}
