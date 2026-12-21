// Package yamlsrc parses one YAML configuration file into a position-aware
// tree that the configuration compiler can trust.
//
// It is the only package that imports the YAML library, so the library can
// be replaced in one place. It accepts the subset of YAML that the
// configuration format uses and refuses everything that would make a value's
// origin ambiguous or its cost unbounded: anchors, aliases, merge keys,
// explicit tags, non-scalar keys, duplicate keys, several documents and
// input beyond the configured limits, directives, and the raw line
// separators U+0085, U+2028 and U+2029, which YAML treats as line breaks
// while editors do not, so reported line numbers would differ.
//
// Errors carry a code and a position only. They never contain source text
// or values, because a configuration line may hold a credential; the
// library's own messages are reduced to their line and column.
package yamlsrc

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"

	yaml "go.yaml.in/yaml/v4"
)

// Kind is the shape of a node.
type Kind uint8

// Node kinds. A null scalar (empty, "~" or "null" in plain style) is Null,
// a quoted "null" is a Scalar.
const (
	Null Kind = iota
	Scalar
	Mapping
	Sequence
)

func (k Kind) String() string {
	switch k {
	case Null:
		return "null"
	case Scalar:
		return "scalar"
	case Mapping:
		return "mapping"
	default:
		return "sequence"
	}
}

// Pos is a 1-based line and column; zero means unknown.
type Pos struct {
	Line   int
	Column int
}

func (p Pos) String() string {
	if p.Line == 0 {
		return "unknown position"
	}

	return fmt.Sprintf("%d:%d", p.Line, p.Column)
}

// Node is one value of the document.
type Node struct {
	Kind Kind
	// Value is the scalar text without quotes or escapes.
	Value string
	// Plain is true for a plain (unquoted, non-block) scalar. Only plain
	// scalars may be read as booleans, numbers or null.
	Plain bool
	// Tag is the core-schema tag the library resolved for a scalar, such as
	// "!!str", "!!int", "!!bool" or "!!float". It is informational: the
	// configuration schema decides how a scalar is interpreted.
	Tag string
	Pos Pos
	// Keys and Values hold a mapping's entries in source order; Keys are
	// scalar nodes compared as text, so 1 and "1" are the same key while 1
	// and 01 are not. Items holds a sequence's elements.
	Keys   []*Node
	Values []*Node
	Items  []*Node
}

// Code classifies a parse error.
type Code string

// Error codes.
const (
	CodeTooLarge       Code = "file_too_large"
	CodeNotUTF8        Code = "not_utf8"
	CodeLineSeparator  Code = "unicode_line_separator"
	CodeDirective      Code = "directive_not_supported"
	CodeTooManyErrors  Code = "too_many_errors"
	CodeSyntax         Code = "yaml_syntax"
	CodeMultipleDocs   Code = "multiple_documents"
	CodeAnchor         Code = "anchor_not_supported"
	CodeAlias          Code = "alias_not_supported"
	CodeMergeKey       Code = "merge_key_not_supported"
	CodeTag            Code = "explicit_tag_not_supported"
	CodeNonScalarKey   Code = "non_scalar_key"
	CodeDuplicateKey   Code = "duplicate_key"
	CodeTooDeep        Code = "nesting_too_deep"
	CodeTooManyNodes   Code = "too_many_nodes"
	CodeUnexpectedNode Code = "unexpected_node"
)

// Error is one parse error. Related holds further positions, such as the
// first occurrence of a duplicate key.
type Error struct {
	Code    Code
	Pos     Pos
	Related []Pos
}

func (e Error) Error() string {
	return fmt.Sprintf("yaml %s at %s", e.Code, e.Pos)
}

// Limits bound the work spent on one file.
type Limits struct {
	// MaxBytes is the largest accepted file. Default 4 MiB.
	MaxBytes int
	// MaxDepth is the deepest accepted nesting of mappings and sequences.
	// Default 64.
	MaxDepth int
	// MaxNodes is the largest accepted number of nodes. Default 200000.
	MaxNodes int
	// MaxErrors caps the returned errors. Default 50. When more errors
	// exist, one further error with CodeTooManyErrors ends the list.
	MaxErrors int
}

func (l Limits) withDefaults() Limits {
	if l.MaxBytes <= 0 {
		l.MaxBytes = 4 << 20
	}

	if l.MaxDepth <= 0 {
		l.MaxDepth = 64
	}

	if l.MaxNodes <= 0 {
		l.MaxNodes = 200000
	}

	if l.MaxErrors <= 0 {
		l.MaxErrors = 50
	}

	return l
}

// Parse parses one file. An empty file or one holding only comments yields
// a nil root and no error. On error the root is nil.
func Parse(data []byte, lim Limits) (*Node, []Error) {
	lim = lim.withDefaults()

	if len(data) > lim.MaxBytes {
		return nil, []Error{{Code: CodeTooLarge}}
	}

	if !utf8.Valid(data) {
		return nil, []Error{{Code: CodeNotUTF8, Pos: invalidUTF8Pos(data)}}
	}

	if e, bad := scanText(data); bad {
		return nil, []Error{e}
	}

	dec := yaml.NewDecoder(bytes.NewReader(data))

	var doc yaml.Node
	if err := dec.Decode(&doc); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, nil
		}

		return nil, []Error{libraryError(err)}
	}

	var second yaml.Node

	switch err := dec.Decode(&second); {
	case errors.Is(err, io.EOF):
	case err != nil:
		return nil, []Error{libraryError(err)}
	default:
		return nil, []Error{{Code: CodeMultipleDocs, Pos: pos(&second)}}
	}

	c := converter{lim: lim}

	root := c.document(&doc)
	if len(c.errs) > 0 {
		return nil, c.errs
	}

	return root, nil
}

// libraryError keeps only the position of a library error.
func libraryError(err error) Error {
	var le *yaml.LoadError
	if errors.As(err, &le) {
		return Error{Code: CodeSyntax, Pos: Pos{Line: le.Mark.Line, Column: le.Mark.Column}}
	}

	return Error{Code: CodeSyntax}
}

// scanText refuses raw Unicode line separators anywhere and directive lines
// before the first document, so behaviour does not depend on how the
// library handles them.
func scanText(data []byte) (Error, bool) {
	p := Pos{Line: 1, Column: 1}
	header := true

	for len(data) > 0 {
		r, n := utf8.DecodeRune(data)

		switch {
		case r == '\u0085' || r == '\u2028' || r == '\u2029':
			return Error{Code: CodeLineSeparator, Pos: p}, true
		case p.Column == 1 && header && r == '%':
			return Error{Code: CodeDirective, Pos: p}, true
		case p.Column == 1 && !strings.ContainsRune("#\n\r \t\ufeff", r):
			header = false
		}

		if r == '\n' {
			p.Line++
			p.Column = 1
		} else {
			p.Column++
		}

		data = data[n:]
	}

	return Error{}, false
}

// invalidUTF8Pos locates the first invalid octet.
func invalidUTF8Pos(data []byte) Pos {
	p := Pos{Line: 1, Column: 1}

	for len(data) > 0 {
		r, n := utf8.DecodeRune(data)
		if r == utf8.RuneError && n <= 1 {
			return p
		}

		if r == '\n' {
			p.Line++
			p.Column = 1
		} else {
			p.Column++
		}

		data = data[n:]
	}

	return p
}

func pos(n *yaml.Node) Pos {
	return Pos{Line: n.Line, Column: n.Column}
}

type converter struct {
	lim   Limits
	nodes int
	errs  []Error
	full  bool
}

func (c *converter) fail(e Error) {
	if c.full {
		return
	}

	if len(c.errs) >= c.lim.MaxErrors {
		c.full = true
		c.errs = append(c.errs, Error{Code: CodeTooManyErrors})

		return
	}

	c.errs = append(c.errs, e)
}

func (c *converter) document(doc *yaml.Node) *Node {
	if doc.Kind != yaml.DocumentNode || len(doc.Content) != 1 {
		c.fail(Error{Code: CodeUnexpectedNode, Pos: pos(doc)})

		return nil
	}

	return c.node(doc.Content[0], 0)
}

// node converts one library node; depth counts enclosing collections.
func (c *converter) node(n *yaml.Node, depth int) *Node {
	c.nodes++
	if c.nodes == c.lim.MaxNodes+1 {
		c.fail(Error{Code: CodeTooManyNodes, Pos: pos(n)})
	}

	if c.nodes > c.lim.MaxNodes {
		return nil
	}

	if n.Anchor != "" {
		c.fail(Error{Code: CodeAnchor, Pos: pos(n)})
	}

	// An explicit tag sets TaggedStyle; the non-specific tag "!" does not
	// but leaves Tag as written instead of a resolved "!!" tag.
	if n.Style&yaml.TaggedStyle != 0 || (n.Tag != "" && !strings.HasPrefix(n.Tag, "!!")) {
		c.fail(Error{Code: CodeTag, Pos: pos(n)})
	}

	switch n.Kind {
	case yaml.ScalarNode:
		return scalar(n)
	case yaml.MappingNode:
		if depth >= c.lim.MaxDepth {
			c.fail(Error{Code: CodeTooDeep, Pos: pos(n)})

			return nil
		}

		return c.mapping(n, depth+1)
	case yaml.SequenceNode:
		if depth >= c.lim.MaxDepth {
			c.fail(Error{Code: CodeTooDeep, Pos: pos(n)})

			return nil
		}

		out := &Node{Kind: Sequence, Pos: pos(n), Items: make([]*Node, 0, len(n.Content))}
		for _, item := range n.Content {
			out.Items = append(out.Items, c.node(item, depth+1))
		}

		return out
	case yaml.AliasNode:
		c.fail(Error{Code: CodeAlias, Pos: pos(n)})

		return nil
	default:
		c.fail(Error{Code: CodeUnexpectedNode, Pos: pos(n)})

		return nil
	}
}

func scalar(n *yaml.Node) *Node {
	plain := n.Style&(yaml.DoubleQuotedStyle|yaml.SingleQuotedStyle|yaml.LiteralStyle|yaml.FoldedStyle) == 0
	tag := n.ShortTag()

	if plain && tag == "!!null" {
		return &Node{Kind: Null, Plain: true, Tag: tag, Pos: pos(n)}
	}

	return &Node{Kind: Scalar, Value: n.Value, Plain: plain, Tag: tag, Pos: pos(n)}
}

func (c *converter) mapping(n *yaml.Node, depth int) *Node {
	out := &Node{Kind: Mapping, Pos: pos(n)}
	seen := make(map[string]Pos, len(n.Content)/2)

	for i := 0; i+1 < len(n.Content); i += 2 {
		k, v := n.Content[i], n.Content[i+1]

		if k.Kind != yaml.ScalarNode {
			c.fail(Error{Code: CodeNonScalarKey, Pos: pos(k)})

			continue
		}

		key := c.node(k, depth)
		if key == nil {
			continue
		}

		if key.Kind != Scalar {
			c.fail(Error{Code: CodeNonScalarKey, Pos: key.Pos})

			continue
		}

		if key.Plain && key.Value == "<<" {
			c.fail(Error{Code: CodeMergeKey, Pos: key.Pos})

			continue
		}

		if first, dup := seen[key.Value]; dup {
			c.fail(Error{Code: CodeDuplicateKey, Pos: key.Pos, Related: []Pos{first}})

			continue
		}

		seen[key.Value] = key.Pos
		out.Keys = append(out.Keys, key)
		out.Values = append(out.Values, c.node(v, depth))
	}

	return out
}
