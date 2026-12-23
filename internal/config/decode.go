package config

import (
	"encoding/hex"
	"net/mail"
	"net/netip"
	"net/url"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/croessner/switchpost/internal/yamlsrc"
)

// Leaf is one compiled value with its origin, as shown by config show.
type Leaf struct {
	Path   Path
	Value  string // rendered; protected values are redacted
	Source Source
	// Origin is "file", "default", "inherited from <key>", "patch
	// core.patch/<n> <op>", "environment <variable>" or "option --<flag>",
	// possibly followed by a removal note.
	Origin string
	// Displaced lists earlier layers this value replaced, oldest first.
	Displaced []Source
	typed     any // JSON value: string, int64, bool, []any or nil
	spec      *spec
}

// decoder turns the merged canonical tree into the typed model. It also
// collects the diagnostics of the earlier loading stages.
type decoder struct {
	file    string // main file, for positions without a node
	diags   Diagnostics
	leaves  []Leaf
	secrets map[string]string // path text -> referenced file, never rendered
	// removed names values patches removed, by path text.
	removed map[string]removal
	// partial checks one file before merging: present values only, no
	// defaults and no required fields.
	partial bool
	// global and local are the condition sets of the file and of each
	// instance (sets.go).
	global sets
	local  map[string]sets
}

func (d *decoder) src(n *cnode) Source {
	if n == nil {
		return Source{File: d.file}
	}

	return n.Src
}

func (d *decoder) report(code Code, path Path, n *cnode, expected string, related ...Source) {
	d.diags = append(d.diags, Diagnostic{
		Level: LevelError, Code: code, Path: path, Expected: expected, Source: d.src(n), Related: related,
	})
}

// decodeStruct fills a struct value from a mapping node. n is nil when the
// whole struct is absent, so defaults and required checks still apply;
// owner then locates the enclosing mapping for diagnostics.
func (d *decoder) decodeStruct(sp *spec, n *cnode, v reflect.Value, path Path, owner *cnode) {
	entries := map[string]*cnode{}

	if n != nil {
		for i, k := range n.Keys {
			entries[k.Value] = n.Values[i]
		}

		owner = n

		if v.CanAddr() {
			if m, ok := v.Addr().Interface().(interface{ markPresent() }); ok {
				m.markPresent()
			}
		}
	}

	for _, f := range sp.fields {
		fp := path.Child(f.key)
		fv := v.FieldByIndex(f.index)

		if e, ok := entries[f.key]; ok {
			d.decodeValue(f, e, fv, fp)

			continue
		}

		switch {
		case d.partial:
		case f.def != nil:
			d.decodeDefault(f, fv, fp)
		case f.kind == kStruct:
			d.decodeStruct(f, nil, fv, fp, owner)
		case f.required:
			var related []Source
			if owner != nil {
				related = owner.Displaced
			}

			d.report(CodeRequired, fp, owner, "", related...)
		}
	}
}

// decodeDefault applies a built-in default by parsing it like input.
func (d *decoder) decodeDefault(sp *spec, v reflect.Value, path Path) {
	before := len(d.diags)
	node := &cnode{Kind: yamlsrc.Scalar, Value: *sp.def, Plain: false, Tag: "!!str"}

	if sp.kind == kInt || sp.kind == kBool {
		node.Plain = true
		node.Tag = map[kind]string{kInt: "!!int", kBool: "!!bool"}[sp.kind]
	}

	d.decodeValue(sp, node, v, path)

	if len(d.diags) != before {
		panic("config: invalid default for " + sp.key)
	}

	if n := len(d.leaves); n > 0 && d.leaves[n-1].Path.Equal(path) {
		d.leaves[n-1].Origin = "default"
		d.leaves[n-1].Source = Source{}

		if r, ok := d.removed[path.String()]; ok {
			d.leaves[n-1].Origin += r.note
			d.leaves[n-1].Displaced = r.displaced
		}
	}
}

func (d *decoder) decodeValue(sp *spec, n *cnode, v reflect.Value, path Path) {
	if n == nil || n.Kind == yamlsrc.Null {
		if sp.nullable {
			v.SetZero()
			d.leaf(sp, path, n, "null", nil)

			return
		}

		d.report(CodeNullNotAllowed, path, n, "")

		return
	}

	switch sp.kind {
	case kStruct:
		if n.Kind != yamlsrc.Mapping {
			d.report(CodeWrongType, path, n, "mapping")

			return
		}

		d.decodeStruct(sp, n, v, path, n)
	case kList:
		d.decodeList(sp, n, v, path)
	case kMap:
		d.decodeMap(sp, n, v, path)
	default:
		d.decodeScalar(sp, n, v, path)
	}
}

func (d *decoder) decodeList(sp *spec, n *cnode, v reflect.Value, path Path) {
	if sp.scalar && n.Kind == yamlsrc.Scalar {
		n = &cnode{Kind: yamlsrc.Sequence, Src: n.Src, Items: []*cnode{n}}
	}

	if isSetRef(sp, n) {
		if n = d.expandSet(sp, n, path); n == nil {
			return
		}
	}

	if n.Kind != yamlsrc.Sequence {
		d.report(CodeWrongType, path, n, "list")

		return
	}

	if !d.checkCount(sp, len(n.Items), path, n) {
		return
	}

	out := reflect.MakeSlice(v.Type(), len(n.Items), len(n.Items))
	scalars := sp.elem.kind != kStruct && sp.elem.kind != kList && sp.elem.kind != kMap
	start := len(d.leaves)

	for i, item := range n.Items {
		d.decodeValue(sp.elem, item, out.Index(i), path.Index(i))
	}

	v.Set(out)

	// A list of scalars is shown as one value.
	if scalars {
		parts := make([]string, 0, len(d.leaves)-start)
		typed := make([]any, 0, len(d.leaves)-start)

		for _, l := range d.leaves[start:] {
			parts = append(parts, l.Value)
			typed = append(typed, l.typed)
		}

		d.leaves = d.leaves[:start]
		d.leaf(sp, path, n, "["+strings.Join(parts, ", ")+"]", typed)
	}
}

func (d *decoder) decodeMap(sp *spec, n *cnode, v reflect.Value, path Path) {
	if n.Kind != yamlsrc.Mapping {
		d.report(CodeWrongType, path, n, "mapping of names")

		return
	}

	if !d.checkCount(sp, len(n.Keys), path, n) {
		return
	}

	out := reflect.MakeMapWithSize(v.Type(), len(n.Keys))

	for i, k := range n.Keys {
		name := k.Value
		if name == "" || hasControl(name) || len(name) > 255 {
			d.report(CodeEmptyName, path.Child(placeholderKey), k, "a non-empty name without control characters, at most 255 octets")

			continue
		}

		ev := reflect.New(v.Type().Elem()).Elem()
		d.decodeValue(sp.elem, n.Values[i], ev, path.Child(name))
		out.SetMapIndex(reflect.ValueOf(name).Convert(v.Type().Key()), ev)
	}

	v.Set(out)
}

func (d *decoder) checkCount(sp *spec, count int, path Path, n *cnode) bool {
	// Maps merge key by key, so one layer's map may be smaller than the
	// result; only its maximum can be checked before merging.
	lower := !d.partial || sp.kind != kMap

	if count == 0 && sp.nonempty && lower {
		d.report(CodeEmptyList, path, n, "at least one element")

		return false
	}

	if (lower && sp.min != nil && int64(count) < *sp.min) || (sp.max != nil && int64(count) > *sp.max) {
		d.report(CodeOutOfRange, path, n, rangeText(sp)+" elements")

		return false
	}

	return true
}

var decimal = regexp.MustCompile(`^-?(0|[1-9][0-9]{0,17})$`)

// submatchRef is a leading braced submatch reference of a regexp map
// value, the one ${…} form a value may start with.
var submatchRef = regexp.MustCompile(`^\$\{[A-Za-z0-9_]+\}`)

var fileRef = regexp.MustCompile(`^\$\{file:(/[^}\s]*)\}$`)

func (d *decoder) decodeScalar(sp *spec, n *cnode, v reflect.Value, path Path) {
	if n.Kind != yamlsrc.Scalar {
		d.report(CodeWrongType, path, n, kindName(sp))

		return
	}

	switch sp.kind {
	case kBool:
		if !n.Plain || (n.Value != "true" && n.Value != "false") {
			d.report(CodeWrongType, path, n, "true or false")

			return
		}

		v.SetBool(n.Value == "true")
		d.leaf(sp, path, n, n.Value, n.Value == "true")
	case kInt:
		d.decodeInt(sp, n, v, path)
	case kSecret:
		d.decodeSecret(sp, n, v, path)
	default:
		d.decodeText(sp, n, v, path)
	}
}

func (d *decoder) decodeInt(sp *spec, n *cnode, v reflect.Value, path Path) {
	if !n.Plain || !decimal.MatchString(n.Value) {
		d.report(CodeWrongType, path, n, "a decimal integer")

		return
	}

	i, err := strconv.ParseInt(n.Value, 10, 64)
	if err != nil || (sp.min != nil && i < *sp.min) || (sp.max != nil && i > *sp.max) {
		d.report(CodeOutOfRange, path, n, rangeText(sp))

		return
	}

	v.SetInt(i)
	d.leaf(sp, path, n, n.Value, i)
}

func (d *decoder) decodeSecret(sp *spec, n *cnode, v reflect.Value, path Path) {
	m := fileRef.FindStringSubmatch(n.Value)
	if m == nil {
		code := CodeProtectedInline
		if strings.HasPrefix(n.Value, "${") {
			code = CodeInvalidValue
		}

		d.report(code, path, n, `"${file:/absolute/path}"`)

		return
	}

	if p := m[1]; filepath.Clean(p) != p || hasControl(p) {
		d.report(CodeInvalidValue, path, n, "a clean absolute file path")

		return
	}

	if d.secrets == nil {
		d.secrets = map[string]string{}
	}

	d.secrets[path.String()] = m[1]
	v.Set(reflect.ValueOf(newSecret(m[1])))
	d.leaf(sp, path, n, redacted, nil)
}

// decodeText handles strings, enums, references and durations.
func (d *decoder) decodeText(sp *spec, n *cnode, v reflect.Value, path Path) {
	s := n.Value

	number := sp.format == "seconds" && (n.Tag == "!!int" || n.Tag == "!!float")

	if n.Plain && n.Tag != "!!str" && !number {
		d.report(CodeQuoteValue, path, n, kindName(sp)+" in quotes")

		return
	}

	if !d.plainText(sp, n, path) {
		return
	}

	switch {
	case sp.kind == kDuration:
		d.decodeDuration(sp, n, v, path)

		return
	case slices.Contains(sp.later, s):
		d.report(CodeValueNotImplemented, path, n, expectedText(sp))

		return
	case len(sp.enum) > 0 && !slices.Contains(sp.enum, s):
		d.report(CodeInvalidValue, path, n, expectedText(sp))

		return
	case sp.kind == kRef && s == "":
		d.report(CodeInvalidValue, path, n, "a name")

		return
	}

	if exp, ok := checkFormat(sp.format, s); !ok {
		d.report(CodeInvalidValue, path, n, exp)

		return
	}

	v.SetString(s)
	d.leaf(sp, path, n, strconv.Quote(s), s)
}

// plainText refuses substitutions, control characters and overlong text.
func (d *decoder) plainText(sp *spec, n *cnode, path Path) bool {
	s := n.Value

	// A regexp map value may start with a named submatch, ${name}.
	if strings.HasPrefix(s, "${") && (sp.format != "template" || !submatchRef.MatchString(s)) {
		code := CodeUnsupportedSubst
		if strings.HasPrefix(s, "${file:") {
			code = CodeFileRefNotAllowed
		}

		d.report(code, path, n, kindName(sp))

		return false
	}

	// A text value may break lines (format=text, M3.5 WP-5b report
	// bodies); every other control character stays refused.
	if sp.format == "text" {
		s = strings.ReplaceAll(s, "\n", "")
	}

	if len(n.Value) > sp.maxLen || hasControl(s) {
		d.report(CodeInvalidValue, path, n, kindName(sp)+" without control characters, at most "+strconv.Itoa(sp.maxLen)+" octets")

		return false
	}

	return true
}

func (d *decoder) decodeDuration(sp *spec, n *cnode, v reflect.Value, path Path) {
	// Zero is a value only where the field says so; elsewhere an omitted field
	// says the same more clearly.
	dur, ok := parseDuration(n.Value)
	if !ok || dur == 0 && !sp.zero {
		d.report(CodeInvalidValue, path, n, "a duration such as 30s, 5m or 1h30m")

		return
	}

	if (sp.min != nil && int64(dur) < *sp.min) || (sp.max != nil && int64(dur) > *sp.max) {
		d.report(CodeOutOfRange, path, n, durationRange(sp))

		return
	}

	v.SetInt(int64(dur))
	d.leaf(sp, path, n, dur.String(), dur.String())
}

func (d *decoder) leaf(sp *spec, path Path, n *cnode, value string, typed any) {
	l := Leaf{Path: path, Value: value, Source: d.src(n), Origin: "file", typed: typed, spec: sp}
	if n != nil {
		l.Displaced = n.Displaced
		if n.Origin != "" {
			l.Origin = n.Origin
		}
	}

	d.leaves = append(d.leaves, l)
}

func expectedText(sp *spec) string {
	if len(sp.enum) > 0 {
		return "one of " + strings.Join(sp.enum, ", ")
	}

	exp, _ := checkFormat(sp.format, "")
	if exp == "" {
		return kindName(sp)
	}

	return exp
}

func kindName(sp *spec) string {
	switch sp.kind {
	case kDuration:
		return "a duration"
	case kRef:
		return "a name"
	case kInt:
		return "a decimal integer"
	case kBool:
		return "true or false"
	case kStruct:
		return "mapping"
	case kList:
		return "list"
	case kMap:
		return "mapping of names"
	}

	if sp.format != "" {
		return "a " + sp.format
	}

	return "a string"
}

func durationRange(sp *spec) string {
	text := func(p *int64) string { return Duration(*p).String() }

	switch {
	case sp.min != nil && sp.max != nil:
		return text(sp.min) + " to " + text(sp.max)
	case sp.min != nil:
		return "at least " + text(sp.min)
	default:
		return "at most " + text(sp.max)
	}
}

func rangeText(sp *spec) string {
	switch {
	case sp.min != nil && sp.max != nil:
		return strconv.FormatInt(*sp.min, 10) + " to " + strconv.FormatInt(*sp.max, 10)
	case sp.min != nil:
		return "at least " + strconv.FormatInt(*sp.min, 10)
	case sp.max != nil:
		return "at most " + strconv.FormatInt(*sp.max, 10)
	}

	return "a 64-bit integer"
}

func hasControl(s string) bool {
	for _, r := range s {
		if unicode.IsControl(r) {
			return true
		}
	}

	return false
}

var hostnameLabel = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)

// validHostname accepts a DNS name of ASCII labels without a trailing dot.
func validHostname(s string) bool {
	if s == "" || len(s) > 253 {
		return false
	}

	for _, l := range strings.Split(s, ".") {
		if !hostnameLabel.MatchString(l) {
			return false
		}
	}

	return true
}

// checkFormat validates a string against a named format and returns the
// expected form for the diagnostic.
func checkFormat(format, s string) (string, bool) {
	switch format {
	case "", "text", "template":
		// A text value is checked by plainText (LF allowed).
		return "", true
	case "hostname":
		return "a DNS host name", validHostname(s)
	case "ip":
		a, err := netip.ParseAddr(s)

		return "an IP address without zone", err == nil && a.Zone() == ""
	case "abspath":
		return "a clean absolute path", filepath.IsAbs(s) && filepath.Clean(s) == s
	case "address":
		return "a mail address such as postmaster@example.org", validAddress(s)
	case "nexthop":
		return "host:port, unix:/absolute/path or mx", validRouteHop(s)
	case "hostport":
		return "host:port", !strings.HasPrefix(s, "unix:") && validNextHop(s)
	case "httpsurl":
		return "an https URL without user information or fragment", validHTTPSURL(s)
	}

	return checkValueFormat(format, s)
}

// checkValueFormat checks the formats of prefixes, digests and shares.
func checkValueFormat(format, s string) (string, bool) {
	switch format {
	case "ratio":
		v, err := strconv.ParseFloat(s, 64)

		return "a decimal number from 0 to 1", err == nil && v >= 0 && v <= 1 && strings.Trim(s, "0123456789.") == ""
	case "seconds":
		v, err := strconv.ParseFloat(s, 64)

		return "a positive decimal number of seconds", err == nil && v > 0 && strings.Trim(s, "0123456789.") == ""
	case "sha256":
		return "a SHA-256 fingerprint: 64 hex digits, optionally in colon-separated pairs", validSHA256(s)
	case "cidr":
		pr, err := netip.ParsePrefix(s)

		return "an IP prefix such as 10.42.0.0/16", err == nil && pr.Masked() == pr && pr.Addr().Zone() == ""
	}

	panic("config: unknown format " + format)
}

// validSHA256 accepts 64 hex digits, also as 32 colon-separated pairs.
func validSHA256(s string) bool {
	if len(s) == 95 {
		for i := 2; i < len(s); i += 3 {
			if s[i] != ':' {
				return false
			}
		}

		s = strings.ReplaceAll(s, ":", "")
	}

	if len(s) != 64 {
		return false
	}

	_, err := hex.DecodeString(s)

	return err == nil
}

// validRouteHop accepts a route's next hop: an endpoint, or mx.
func validRouteHop(s string) bool {
	return s == "mx" || validNextHop(s)
}

// validAddress accepts a bare ASCII mailbox local@domain with a DNS domain.
// net/mail is used rather than the smtp package so that roles without the
// SMTP library (cleanup, queue) can import the compiler.
func validAddress(s string) bool {
	a, err := mail.ParseAddress(s)
	if err != nil || a.Name != "" || a.Address != s || len(s) > 254 {
		return false
	}

	at := strings.LastIndexByte(s, '@')

	return at > 0 && at <= 64 && validHostname(s[at+1:]) && !hasNonASCII(s)
}

func validHTTPSURL(s string) bool {
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Fragment != "" || u.Opaque != "" {
		return false
	}

	host := u.Hostname()
	if a, err := netip.ParseAddr(host); err == nil {
		return a.Zone() == ""
	}

	return validHostname(host) && (u.Port() == "" || validPort(u.Port()))
}

func hasNonASCII(s string) bool {
	for i := range len(s) {
		if s[i] >= 0x80 {
			return true
		}
	}

	return false
}

// validNextHop accepts "unix:/absolute/path", "[IPv6]:port" or
// "host:port" with a DNS host name or an IPv4 address.
func validNextHop(s string) bool {
	if p, ok := strings.CutPrefix(s, "unix:"); ok {
		return filepath.IsAbs(p) && filepath.Clean(p) == p
	}

	i := strings.LastIndexByte(s, ':')
	if i <= 0 || !validPort(s[i+1:]) {
		return false
	}

	host := s[:i]

	if inner, ok := strings.CutPrefix(host, "["); ok {
		inner, ok = strings.CutSuffix(inner, "]")
		a, err := netip.ParseAddr(inner)

		return ok && err == nil && a.Is6() && !a.Is4In6() && a.Zone() == ""
	}

	if a, err := netip.ParseAddr(host); err == nil {
		return a.Is4()
	}

	// A name whose last label is numeric would be read as a broken address.
	last := host[strings.LastIndexByte(host, '.')+1:]

	return validHostname(host) && strings.Trim(last, "0123456789") != ""
}

func validPort(p string) bool {
	if p == "" || len(p) > 5 || p[0] == '0' || strings.Trim(p, "0123456789") != "" {
		return false
	}

	n, err := strconv.Atoi(p)

	return err == nil && n >= 1 && n <= 65535
}
