// Copyright (C) 2026 Christian Rößner
//
// SPDX-License-Identifier: GPL-3.0-only

// Command checklinks verifies repository-relative links and anchors in the
// Markdown documentation.
//
// It checks, outside code blocks and code spans, inline links and images,
// reference definitions, and HTML <a href> and <img src>. A reference use
// with an unknown label renders as plain text on GitHub and is not checked. The
// target file or directory must exist inside the repository, and a fragment
// must name a heading (GitHub slug rules) or an explicit <a id> anchor in
// the target. A path starting with "/" is resolved against the repository
// root. External URLs are counted and skipped because the check runs
// offline. Link text that wraps across lines is not recognized.
package main

import (
	"bufio"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"unicode"
)

var (
	// [text](target), [text](<target with spaces>), optional "t", 't' or (t) title.
	linkRE      = regexp.MustCompile(`!?\[(?:[^\[\]]|\[[^\[\]]*\])*\]\(\s*(?:<([^<>\n]*)>|((?:[^()\s<>]|\([^()\s]*\))+))(?:\s+(?:"[^"]*"|'[^']*'|\([^()]*\)))?\s*\)`)
	refDefRE    = regexp.MustCompile(`^ {0,3}\[([^\[\]]+)\]:\s*(?:<([^<>]*)>|(\S+))`)
	htmlLinkRE  = regexp.MustCompile(`<(?:a|img)\b[^>]*?\s(?:href|src)\s*=\s*(?:"([^"]*)"|'([^']*)')`)
	anchorRE    = regexp.MustCompile(`<a\s+(?:[^>]*\s)?(?:id|name)\s*=\s*"([^"]+)"`)
	headingRE   = regexp.MustCompile(`^ {0,3}(#{1,6})\s+(.*?)(?:\s+#+)?\s*$`)
	codeSpanRE  = regexp.MustCompile("`+[^`]*`+")
	htmlTagRE   = regexp.MustCompile(`<[^>]+>`)
	inlineLnkRE = regexp.MustCompile(`!?\[([^\]]*)\]\([^)]*\)`)
	fenceRE     = regexp.MustCompile("^ {0,3}(`{3,}|~{3,})")
)

// Problem is one broken link.
type Problem struct {
	File   string
	Line   int
	Target string
	Reason string
}

// Doc holds the parsed parts of one Markdown file.
type Doc struct {
	Anchors map[string]bool
	Links   []Link
}

// Link is one link occurrence.
type Link struct {
	Line   int
	Target string
}

func main() {
	root := "."
	if len(os.Args) > 1 {
		root = os.Args[1]
	}

	problems, checked, external, err := CheckTree(root)
	if err != nil {
		fmt.Fprintf(os.Stderr, "checklinks: %v\n", err)
		os.Exit(1)
	}

	for _, p := range problems {
		fmt.Printf("checklinks: FAIL %s:%d: %s: %s\n", p.File, p.Line, p.Target, p.Reason)
	}

	fmt.Printf("checklinks: %d local links checked, %d external links skipped (offline), %d broken\n",
		checked, external, len(problems))

	if len(problems) > 0 {
		os.Exit(1)
	}
}

// CheckTree checks all Markdown files below root.
func CheckTree(root string) (problems []Problem, checked, external int, err error) {
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return nil, 0, 0, err
	}

	docs, err := loadDocs(absRoot)
	if err != nil {
		return nil, 0, 0, err
	}

	names := make([]string, 0, len(docs))
	for name := range docs {
		names = append(names, name)
	}

	sort.Strings(names)

	for _, name := range names {
		for _, l := range docs[name].Links {
			if isExternal(l.Target) {
				external++

				continue
			}

			checked++

			if reason := resolve(absRoot, name, l.Target, docs); reason != "" {
				rel, relErr := filepath.Rel(absRoot, name)
				if relErr != nil {
					rel = name
				}

				problems = append(problems, Problem{filepath.ToSlash(rel), l.Line, l.Target, reason})
			}
		}
	}

	return problems, checked, external, nil
}

// loadDocs parses every Markdown file below root, keyed by absolute path.
// It skips .git, vendor, build output and the untracked local scratch
// directory, but includes other hidden directories such as .github and
// .agents.
func loadDocs(root string) (map[string]*Doc, error) {
	docs := map[string]*Doc{}

	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}

		if d.IsDir() {
			if path != root && skipDir(d.Name()) {
				return filepath.SkipDir
			}

			return nil
		}

		if !strings.HasSuffix(path, ".md") {
			return nil
		}

		doc, parseErr := parseFile(path)
		if parseErr != nil {
			return fmt.Errorf("%s: %w", path, parseErr)
		}

		docs[filepath.Clean(path)] = doc

		return nil
	})

	return docs, err
}

func skipDir(name string) bool {
	return name == ".git" || name == "vendor" || name == "dist" || name == "bin" || name == "node_modules" || name == "scratch"
}

func parseFile(path string) (*Doc, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	return Parse(f)
}

func isExternal(target string) bool {
	u, err := url.Parse(target)

	return err == nil && u.Scheme != ""
}

// resolve returns an empty string for a valid link or the failure reason.
// from is an absolute path.
func resolve(absRoot, from, target string, docs map[string]*Doc) string {
	pathPart, fragment, _ := strings.Cut(target, "#")

	unescaped, err := url.PathUnescape(pathPart)
	if err != nil {
		return "invalid escape in path"
	}

	dest := from

	switch {
	case strings.HasPrefix(unescaped, "/"):
		dest = filepath.Join(absRoot, filepath.FromSlash(unescaped))
	case unescaped != "":
		dest = filepath.Join(filepath.Dir(from), filepath.FromSlash(unescaped))
	}

	dest = filepath.Clean(dest)

	if dest != absRoot && !strings.HasPrefix(dest, absRoot+string(filepath.Separator)) {
		return "target leaves the repository"
	}

	if _, err := os.Stat(dest); err != nil {
		return "target does not exist"
	}

	if fragment == "" {
		return ""
	}

	frag, err := url.PathUnescape(fragment)
	if err != nil {
		return "invalid escape in fragment"
	}

	doc, ok := docs[dest]
	if !ok {
		return "fragment on a non-Markdown target"
	}

	if !doc.Anchors[strings.ToLower(frag)] {
		return "anchor not found"
	}

	return ""
}

// parser keeps the per-document state of Parse.
type parser struct {
	doc   *Doc
	seen  map[string]int
	defs  map[string]bool
	fence string
}

// Parse extracts anchors and links from one Markdown document.
func Parse(r io.Reader) (*Doc, error) {
	p := &parser{doc: &Doc{Anchors: map[string]bool{}}, seen: map[string]int{}, defs: map[string]bool{}}
	line := 0

	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)

	for sc.Scan() {
		line++

		if p.inFence(sc.Text()) {
			continue
		}

		p.line(line, sc.Text())
	}

	return p.doc, sc.Err()
}

// inFence tracks fenced code blocks. A fence closes only with the same
// character and at least the opening length, per CommonMark.
func (p *parser) inFence(text string) bool {
	m := fenceRE.FindStringSubmatch(text)

	if p.fence != "" {
		if m != nil && m[1][0] == p.fence[0] && len(m[1]) >= len(p.fence) &&
			strings.TrimSpace(strings.TrimLeft(strings.TrimSpace(text), m[1][:1])) == "" {
			p.fence = ""
		}

		return true
	}

	if m != nil {
		p.fence = m[1]

		return true
	}

	return false
}

func (p *parser) line(n int, text string) {
	for _, m := range anchorRE.FindAllStringSubmatch(text, -1) {
		p.doc.Anchors[strings.ToLower(m[1])] = true
	}

	if m := headingRE.FindStringSubmatch(text); m != nil {
		p.heading(m[2])
	}

	code := codeSpanRE.ReplaceAllString(text, "")

	if m := refDefRE.FindStringSubmatch(code); m != nil {
		p.defs[normalizeLabel(m[1])] = true
		p.add(n, m[2]+m[3])

		return
	}

	for _, m := range linkRE.FindAllStringSubmatch(code, -1) {
		p.add(n, m[1]+m[2])
	}

	for _, m := range htmlLinkRE.FindAllStringSubmatch(code, -1) {
		p.add(n, m[1]+m[2])
	}
}

func (p *parser) add(line int, target string) {
	if target != "" {
		p.doc.Links = append(p.doc.Links, Link{Line: line, Target: target})
	}
}

func (p *parser) heading(text string) {
	slug := Slug(text)
	if n := p.seen[slug]; n > 0 {
		p.doc.Anchors[fmt.Sprintf("%s-%d", slug, n)] = true
	} else {
		p.doc.Anchors[slug] = true
	}

	p.seen[slug]++
}

func normalizeLabel(label string) string {
	return strings.ToLower(strings.Join(strings.Fields(label), " "))
}

// Slug converts heading text to its GitHub anchor: the rendered text,
// lowercased, with spaces turned into hyphens and punctuation other than
// hyphens and underscores removed. Underscores that only delimit emphasis
// (at the edges of a word) disappear in rendering, so they are removed.
func Slug(heading string) string {
	text := inlineLnkRE.ReplaceAllString(heading, "$1")
	text = htmlTagRE.ReplaceAllString(text, "")
	// Code spans render literally: protect their underscores and asterisks
	// from emphasis trimming.
	text = codeSpanRE.ReplaceAllStringFunc(text, func(span string) string {
		span = strings.Trim(span, "`")
		span = strings.ReplaceAll(span, "_", codeUnderscore)

		return strings.ReplaceAll(span, "*", "")
	})

	words := strings.Split(strings.ToLower(text), " ")
	for i, w := range words {
		words[i] = strings.ReplaceAll(trimEmphasis(w), codeUnderscore, "_")
	}

	var b strings.Builder

	for _, r := range strings.Join(words, " ") {
		switch {
		case r == ' ':
			b.WriteRune('-')
		case r == '-' || r == '_' || unicode.IsLetter(r) || unicode.IsNumber(r) || unicode.Is(unicode.Mn, r):
			b.WriteRune(r)
		}
	}

	return b.String()
}

// codeUnderscore stands in for an underscore inside a code span.
const codeUnderscore = "\uE000"

// trimEmphasis removes emphasis markers at the edges of one word while
// keeping inner underscores such as in snake_case.
func trimEmphasis(word string) string {
	isMark := func(r rune) bool { return r == '_' || r == '*' }

	return strings.TrimRightFunc(strings.TrimLeftFunc(word, isMark), isMark)
}
