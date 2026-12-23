package config

import (
	"fmt"
	"reflect"
	"slices"
	"strconv"
	"strings"
)

// The schema is derived from the Go model by reflection, so the typed model,
// the validator and the output use one source. A model field carries a tag
//
//	cfg:"smtpd.port,required,min=1,max=65535,reload=restart,view=receive"
//
// Options:
//
//	required        the field must be present (after defaults)
//	nullable        an explicit null is a value that clears the field
//	draft           the field is proposed syntax; accepted and shown as such
//	nonempty        a list or map must have at least one element
//	scalar          a single scalar is accepted as a one-element list
//	min=N, max=N    integer range, element count for lists and maps, or a
//	                duration such as 10ms for durations
//	maxlen=N        longest accepted string in octets (default 1024)
//	enum=a|b        accepted string values
//	later=c|d       documented values not implemented in this build
//	default=V       value used when the field is absent, parsed like input
//	format=F        hostname, address, ip, abspath, nexthop, hostport,
//	                httpsurl, cidr, text (a string that may contain LF)
//	ref=T           a Ref naming a key of the free-name map T (see refTargets)
//	set=T           a selector list that may name a set of the type T
//	                (network or string) of core.condition_sets instead of
//	                its values, also under the key with the suffix _ref
//	reload=R        restart, next_session, next_transaction or next_attempt;
//	                parent takes the class of the containing field, for a
//	                type that several lists with different classes share
//	view=r1|r2      roles that receive the field; inherited by children
//
// Keys are canonical module keys ("module.field"). Free-name maps use
// Go maps with string keys; their keys are literal names.

type kind uint8

const (
	kString kind = iota
	kBool
	kInt
	kDuration
	kSecret
	kRef
	kStruct
	kList
	kMap
)

var (
	durationType = reflect.TypeFor[Duration]()
	secretType   = reflect.TypeFor[Secret]()
	refType      = reflect.TypeFor[Ref]()
)

// spec describes one model field or element.
type spec struct {
	key      string // canonical key; empty for list and map elements
	module   string
	index    []int // struct field index, through an embedded struct
	kind     kind
	required bool
	nullable bool
	draft    bool
	nonempty bool
	scalar   bool   // a scalar stands for a one-element list
	min, max *int64 // integers, element counts, or nanoseconds for durations
	minRaw   string
	maxRaw   string
	maxLen   int
	enum     []string
	later    []string
	def      *string
	format   string
	ref      string
	set      string // type of the condition sets a list may name
	reload   string
	views    []string
	elem     *spec   // list and map elements
	fields   []*spec // struct fields in declaration order
	byKey    map[string]*spec
	refKey   map[string]*spec // the _ref spelling of selector lists
	modules  map[string]bool  // modules with fields in this struct
	goType   reflect.Type     // the type this spec decodes into
	env      bool             // overridable by SWITCHPOST_<KEY>
	flag     string           // overridable by --<flag>
}

// knownModules lists every module of the configuration format, implemented
// or not. A key whose module is absent here is unknown.
var knownModules = map[string]bool{
	"admin": true, "bcc": true, "canonical": true, "cleanup": true, "core": true,
	"dkim2": true, "dns": true, "dsn": true, "forwarding": true, "grpc": true, "hooks": true,
	"jmap": true, "logging": true, "lookup": true, "lua": true, "metrics": true,
	"milter": true, "nauthilus": true, "otel": true, "policy": true,
	"ldap": true, "mysql": true, "postgresql": true, "prometheus": true, "queue": true, "redis": true,
	"routing": true, "smtp": true, "smtpd": true, "tls": true, "tlsrpt": true,
}

var reloadClasses = []string{"restart", "next_session", "next_transaction", "next_attempt"}

var roles = []string{"receive", "cleanup", "queue", "deliver", "tlsrpt", "lookup"}

// buildSpec derives the schema of a model type. It panics on an invalid
// tag: the schema is fixed at build time and covered by tests.
func buildSpec(t reflect.Type) *spec {
	root := &spec{kind: kStruct, goType: t}
	fillStruct(root, t, nil)
	checkOverrides(root, true)
	checkOverrideNames(root)

	return root
}

// checkOverrides allows env and flag only on top-level scalar fields that
// are not protected: an override addresses one fixed path, and a secret
// never comes from the environment or the command line.
func checkOverrides(sp *spec, top bool) {
	for _, f := range sp.fields {
		if f.env || f.flag != "" {
			if !top || f.kind == kStruct || f.kind == kList || f.kind == kMap || f.kind == kSecret {
				panic("config: " + f.key + " cannot be overridden")
			}
		}

		if f.kind == kStruct {
			checkOverrides(f, false)
		}

		if f.elem != nil && f.elem.kind == kStruct {
			checkOverrides(f.elem, false)
		}
	}
}

// checkOverrideNames requires distinct variable and option names.
func checkOverrideNames(root *spec) {
	envs := map[string]bool{EnvVariable: true}
	flags := map[string]bool{}

	for _, f := range root.fields {
		if f.env {
			if n := EnvName(f.key); envs[n] {
				panic("config: duplicate variable " + n)
			} else {
				envs[n] = true
			}
		}

		if f.flag != "" {
			if flags[f.flag] {
				panic("config: duplicate option " + f.flag)
			}

			flags[f.flag] = true
		}
	}
}

func fillStruct(sp *spec, t reflect.Type, inherited []string) {
	sp.byKey = map[string]*spec{}
	sp.refKey = map[string]*spec{}
	sp.modules = map[string]bool{}

	fillFields(sp, t, inherited, nil)
}

// fillFields adds the fields of t; those of an embedded struct count as its
// own.
func fillFields(sp *spec, t reflect.Type, inherited []string, at []int) {
	for i := range t.NumField() {
		f := t.Field(i)
		index := append(slices.Clone(at), i)

		if f.Anonymous {
			fillFields(sp, f.Type, inherited, index)

			continue
		}

		tag, ok := f.Tag.Lookup("cfg")
		if !ok {
			panic(fmt.Sprintf("config: %s.%s has no cfg tag", t.Name(), f.Name))
		}

		if tag == "-" {
			continue // decoder state, not a key
		}

		fs := parseTag(tag, inherited)
		fs.index = index

		if fs.reload == "parent" {
			fs.reload = sp.reload
		}

		if fs.reload == "" || fs.reload == "parent" {
			panic(fmt.Sprintf("config: %s has no reload class", fs.key))
		}

		dot := strings.IndexByte(fs.key, '.')
		if dot <= 0 || !knownModules[fs.key[:dot]] {
			panic(fmt.Sprintf("config: %s is not a module key", fs.key))
		}

		fs.module = fs.key[:dot]
		fillType(fs, f.Type)
		fs.finishBounds()

		if _, dup := sp.byKey[fs.key]; dup {
			panic("config: duplicate key " + fs.key)
		}

		sp.fields = append(sp.fields, fs)
		sp.byKey[fs.key] = fs

		// smtpd.client_ip_in: [...] or smtpd.client_ip_in_ref: "@network.x".
		if fs.set != "" && !strings.HasSuffix(fs.key, "_ref") {
			sp.refKey[fs.key+"_ref"] = fs
		}

		sp.modules[fs.module] = true
	}
}

func fillType(sp *spec, t reflect.Type) {
	sp.goType = t

	switch {
	case t == durationType:
		sp.kind = kDuration
	case t == secretType:
		sp.kind = kSecret
	case t == refType:
		sp.kind = kRef
	case t.Kind() == reflect.String:
		sp.kind = kString
	case t.Kind() == reflect.Bool:
		sp.kind = kBool
	case t.Kind() == reflect.Int64 || t.Kind() == reflect.Int:
		sp.kind = kInt
	case t.Kind() == reflect.Struct:
		sp.kind = kStruct
		fillStruct(sp, t, sp.views)
	case t.Kind() == reflect.Slice:
		sp.kind = kList
		sp.elem = elemSpec(sp, t.Elem())
	case t.Kind() == reflect.Map && t.Key().Kind() == reflect.String:
		sp.kind = kMap
		sp.elem = elemSpec(sp, t.Elem())
	default:
		panic(fmt.Sprintf("config: %s has unsupported type %s", sp.key, t))
	}
}

// elemSpec describes the elements of a list or map. Scalar constraints of
// the container apply to scalar elements; min and max count elements.
func elemSpec(parent *spec, t reflect.Type) *spec {
	e := &spec{
		key: parent.key, module: parent.module, maxLen: parent.maxLen, enum: parent.enum,
		later: parent.later, format: parent.format, ref: parent.ref, reload: parent.reload,
		views: parent.views, draft: parent.draft, scalar: parent.scalar,
	}
	fillType(e, t)

	return e
}

func parseTag(tag string, inherited []string) *spec { //nolint:gocyclo // one case per option
	parts := strings.Split(tag, ",")
	sp := &spec{key: parts[0], maxLen: 1024, views: inherited}

	for _, opt := range parts[1:] {
		name, val, hasVal := strings.Cut(opt, "=")

		if !hasVal {
			sp.setFlag(name)

			continue
		}

		switch name {
		case "min":
			sp.minRaw = val
		case "max":
			sp.maxRaw = val
		case "maxlen":
			sp.maxLen = mustLen(sp.key, val)
		case "enum":
			sp.enum = strings.Split(val, "|")
		case "later":
			sp.later = strings.Split(val, "|")
		case "default":
			v := val
			sp.def = &v
		case "format":
			sp.format = val
		case "ref":
			sp.ref = val
		case "flag":
			sp.flag = val
		case "set":
			sp.set = val
		case "reload":
			sp.reload = reloadClass(val)
		case "view":
			sp.views = strings.Split(val, "|")
			for _, r := range sp.views {
				oneOf(roles, r)
			}
		default:
			panic(fmt.Sprintf("config: %s has unknown option %q", sp.key, opt))
		}
	}

	return sp
}

func (sp *spec) setFlag(name string) {
	switch name {
	case "required":
		sp.required = true
	case "nullable":
		sp.nullable = true
	case "draft":
		sp.draft = true
	case "nonempty":
		sp.nonempty = true
	case "scalar":
		sp.scalar = true
	case "env":
		sp.env = true
	default:
		panic(fmt.Sprintf("config: %s has unknown option %q", sp.key, name))
	}
}

// oneOf returns v if it is one of allowed and panics otherwise.
func oneOf(allowed []string, v string) string {
	if !slices.Contains(allowed, v) {
		panic("config: unknown tag value " + v)
	}

	return v
}

// finishBounds converts min and max once the field's kind is known.
func (sp *spec) finishBounds() {
	conv := func(raw string) *int64 {
		if raw == "" {
			return nil
		}

		if sp.kind == kDuration {
			d, ok := parseDuration(raw)
			if !ok {
				panic(fmt.Sprintf("config: %s: bad duration bound %q", sp.key, raw))
			}

			n := int64(d)

			return &n
		}

		return mustInt(sp.key, raw)
	}

	sp.min, sp.max = conv(sp.minRaw), conv(sp.maxRaw)
}

// mustLen parses a positive length that fits an int on every platform.
func mustLen(key, s string) int {
	n, err := strconv.ParseInt(s, 10, 32)
	if err != nil || n < 1 {
		panic(fmt.Sprintf("config: %s: bad maxlen %q", key, s))
	}

	return int(n)
}

func mustInt(key, s string) *int64 {
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		panic(fmt.Sprintf("config: %s: bad number %q", key, s))
	}

	return &n
}

// implementedModules collects the modules that have at least one field
// anywhere in the schema.
func implementedModules(sp *spec, out map[string]bool) map[string]bool {
	if out == nil {
		out = map[string]bool{}
	}

	for _, f := range sp.fields {
		out[f.module] = true
		implementedModules(f, out)
	}

	if sp.elem != nil {
		implementedModules(sp.elem, out)
	}

	return out
}

func (sp *spec) inView(role string) bool {
	return role == "" || slices.Contains(sp.views, role)
}

// reloadClass checks a reload tag value; parent is resolved by fillStruct.
func reloadClass(val string) string {
	if val == "parent" {
		return val
	}

	return oneOf(reloadClasses, val)
}
