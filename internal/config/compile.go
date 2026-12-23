// Package config is SwitchPost's shared configuration compiler. Every role
// program and the command line use the same path: parse the YAML subset of
// internal/yamlsrc, canonicalize keys, decode into the typed model derived
// from the schema, validate references and conflicts, and return either a
// complete immutable Generation or diagnostics. Diagnostics never contain
// values; protected values are carried redacted.
package config

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"strconv"
	"sync"
	"time"

	"github.com/croessner/switchpost/internal/yamlsrc"
)

// Options select the candidate to compile.
type Options struct {
	// Path is the main configuration file.
	Path string
	// Offline reports file references that cannot be checked here (missing
	// or unreadable) as warnings instead of errors, for checks on a host
	// where secrets are not mounted. Startup never sets it.
	Offline bool
	// Candidate checks what nobody has signed or distributed yet: a manifest that
	// does not cover it is a warning.
	Candidate bool
	// Limits bound parsing of each file; zero values select the defaults.
	Limits yamlsrc.Limits
	// Getenv reads SWITCHPOST_ENV and the permitted override variables;
	// nil means os.Getenv.
	Getenv func(string) string
	// Set holds explicitly set command-line options by canonical key. Only
	// keys that Overrides lists with a Flag are permitted.
	Set map[string]string

	uncapped bool // tests: report every diagnostic
}

// MaxSecretFileBytes bounds a referenced protected file.
const MaxSecretFileBytes = 1 << 20

// Generation is a complete, validated configuration. It is immutable: View
// returns copies.
type Generation struct {
	model  Config
	leaves []Leaf
	files  []string // loaded files in reading order, relative to the main file
	// refs holds a digest of each protected file reference by leaf path,
	// so RestartChanges sees a changed reference without keeping the
	// path in the generation.
	refs map[string][sha256.Size]byte
	// signed is the manifest that covers the generation (admin.manifest).
	signed *signed
}

// Files returns the loaded configuration files in reading order, relative
// to the main file's directory. A missing optional include is absent.
func (g *Generation) Files() []string { return append([]string(nil), g.files...) }

var (
	schemaOnce sync.Once
	schema     *spec
)

func rootSpec() *spec {
	schemaOnce.Do(func() {
		schema = buildSpec(reflect.TypeFor[Config]())
	})

	return schema
}

// Compile loads and validates the candidate. It returns a Generation only
// when there is no error; warnings may accompany it.
func Compile(opts Options) (*Generation, Diagnostics) {
	return compileFrom(opts.Path, nil, opts)
}

// compileBytes compiles data as the main file name in the working
// directory; tests use it.
func compileBytes(name string, data []byte, opts Options) (*Generation, Diagnostics) {
	return compileFrom(name, data, opts)
}

func compileFrom(path string, data []byte, opts Options) (*Generation, Diagnostics) {
	sp := rootSpec()
	d := &decoder{file: filepath.Base(path)}
	l := &loader{d: d, sp: sp, opts: opts}

	merged := l.load(path, data)
	if l.fatal {
		return nil, d.diags.sorted(opts.uncapped)
	}

	var model Config

	d.loadSets(merged)
	d.decodeStruct(sp, merged, reflect.ValueOf(&model).Elem(), nil, merged)

	if !d.diags.HasErrors() {
		routingDefaults(d, &model)
		validate(d, &model)
		checkFileRefs(d, opts.Offline)
	}

	if !d.diags.HasErrors() {
		resolveInherited(d, &model)
	}

	diags := d.diags.sorted(opts.uncapped)
	if diags.HasErrors() {
		return nil, diags
	}

	leaves := d.leaves
	sort.SliceStable(leaves, func(i, j int) bool { return lessPath(leaves[i].Path, leaves[j].Path) })

	refs := make(map[string][sha256.Size]byte, len(d.secrets))
	for p, ref := range d.secrets {
		refs[p] = sha256.Sum256([]byte(ref))
	}

	readScripts(&model)

	g := &Generation{model: model, leaves: leaves, files: l.files, refs: refs}

	if g.checkManifest(path, d, opts.Offline || opts.Candidate); len(d.diags) > len(diags) {
		if diags = d.diags.sorted(opts.uncapped); diags.HasErrors() {
			return nil, diags
		}
	}

	return g, diags
}

// lessPath orders paths segment by segment; list indexes compare as
// numbers, so element 2 precedes element 10.
func lessPath(a, b Path) bool {
	for i := 0; i < len(a) && i < len(b); i++ {
		if a[i] == b[i] {
			continue
		}

		x, errA := strconv.Atoi(a[i])
		y, errB := strconv.Atoi(b[i])

		if errA == nil && errB == nil {
			return x < y
		}

		return a[i] < b[i]
	}

	return len(a) < len(b)
}

// checkFileRefs stats every protected file reference without reading it:
// symlinks are followed, the target must be a regular file within the
// size limit.
func checkFileRefs(d *decoder, offline bool) {
	for _, l := range d.leaves {
		if l.spec.kind != kSecret {
			continue
		}

		// The leaf value is redacted, so the reference is found again in the
		// decoded model through the path. A second walk keeps Leaf free of
		// the secret.
		p := secretAt(d, l.Path)
		if p == "" {
			continue
		}

		fi, err := os.Stat(p)

		level, code := LevelError, Code("")

		switch {
		case errors.Is(err, fs.ErrNotExist):
			code = CodeFileRefMissing
		case err != nil:
			level, code = LevelWarning, CodeFileRefNotVerified
		case !fi.Mode().IsRegular():
			code = CodeFileRefNotRegular
		case fi.Size() > MaxSecretFileBytes:
			code = CodeFileRefTooLarge
		}

		if code == "" {
			continue
		}

		if offline && code == CodeFileRefMissing {
			level, code = LevelWarning, CodeFileRefNotVerified
		}

		d.diags = append(d.diags, Diagnostic{Level: level, Code: code, Path: l.Path, Source: l.Source})
	}
}

// secretAt returns the file path of the protected value at path. The
// decoder keeps them aside so leaves never hold them.
func secretAt(d *decoder, path Path) string {
	return d.secrets[path.String()]
}

// String, GoString, Format and LogValue print a fixed summary: fmt does
// not call a field's own redaction through the unexported model, so a
// printed Generation would otherwise expose protected references.
func (g Generation) String() string { return "config.Generation{" + SchemaVersion + "}" }

// GoString implements fmt.GoStringer.
func (g Generation) GoString() string { return g.String() }

// Format implements fmt.Formatter for every verb.
func (g Generation) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte(g.String())) }

// LogValue implements slog.LogValuer.
func (g Generation) LogValue() slog.Value { return slog.StringValue(g.String()) }

// Revision names the settings of the generation, the same on every node and in
// every role that compiled the same ones, defaults included: twelve hexadecimal
// digits over each path and value and the Lua sources (M16.1). A protected value
// counts by its reference, never by its content, and a map file by its path.
func (g *Generation) Revision() string { return g.Digest()[:12] }

// ScrapeProfiles returns the TLS profile the scrape listeners serve, if
// prometheus.tls_profile_ref names one, keyed by its name. A role whose
// view has no TLS profiles, such as cleanup, gets this one profile only,
// never the others (M4.5 WP-4).
func (g *Generation) ScrapeProfiles() map[string]TLSProfile {
	ref := string(g.model.Prometheus.TLSProfile)
	if ref == "" {
		return nil
	}

	p, ok := g.model.TLS[ref]
	if !ok {
		return nil
	}

	return map[string]TLSProfile{ref: p}
}

// OTelProfiles returns the TLS profile OTLP export references, by name,
// so a role whose view holds no TLS profiles (cleanup) still exports
// over the configured profile (M4.5 WP-4d); nil without one.
func (g *Generation) OTelProfiles() map[string]TLSProfile {
	ref := string(g.model.OTelTLS.TLSProfile)
	if ref == "" {
		return nil
	}

	p, ok := g.model.TLS[ref]
	if !ok {
		return nil
	}

	return map[string]TLSProfile{ref: p}
}

// TLSProfile returns a profile by name, for an operator's client that names one
// no role's settings do.
func (g *Generation) TLSProfile(name string) (TLSProfile, bool) {
	p, ok := g.model.TLS[name]

	return p, ok
}

// View returns a copy of the model that holds only the settings of role;
// all other fields are zero. Protected references outside the view are not
// reachable through it. An unknown role is a programming error and panics,
// so a mistyped role never starts with an empty configuration.
func (g *Generation) View(role string) Config {
	if !slices.Contains(roles, role) {
		panic("config: unknown role " + role)
	}

	sp := rootSpec()

	var out Config

	copyView(sp, reflect.ValueOf(g.model), reflect.ValueOf(&out).Elem(), role)

	for name, in := range out.Instances {
		in.LuaDigests = g.model.Instances[name].LuaDigests
		in.UsesRoutes = RoutesUsed(g.model, g.model.Instances[name])
		out.Instances[name] = in
	}

	pruneHooks(&out, role)
	pruneProfiles(sp, &out)

	return out
}

// pruneHooks leaves a role the MTA Hooks registrations it calls: receive those
// for inbound stages, deliver those smtp.outbound_hooks names.
func pruneHooks(c *Config, role string) {
	for name, in := range c.Instances {
		in.HookRegistrations = maps.Clone(in.HookRegistrations)

		maps.DeleteFunc(in.HookRegistrations, func(reg string, h HookRegistration) bool {
			if role == "deliver" {
				return !slices.Contains(in.OutboundHooks, reg)
			}

			return subscribesOutbound(h)
		})

		c.Instances[name] = in
	}
}

// pruneProfiles leaves a role the TLS profiles its own view names: the others,
// with the paths of their keys, are nothing it needs.
func pruneProfiles(sp *spec, c *Config) {
	named := map[string]bool{}

	for _, f := range sp.fields {
		if f.key != "tls.profiles" {
			profileRefs(f, reflect.ValueOf(*c).FieldByIndex(f.index), named)
		}
	}

	c.TLS = maps.Clone(c.TLS)
	maps.DeleteFunc(c.TLS, func(name string, _ TLSProfile) bool { return !named[name] })
}

func profileRefs(sp *spec, v reflect.Value, named map[string]bool) {
	switch sp.kind {
	case kStruct:
		for _, f := range sp.fields {
			profileRefs(f, v.FieldByIndex(f.index), named)
		}
	case kList:
		for i := range v.Len() {
			profileRefs(sp.elem, v.Index(i), named)
		}
	case kMap:
		for _, k := range v.MapKeys() {
			profileRefs(sp.elem, v.MapIndex(k), named)
		}
	default:
		if sp.ref == "tls_profiles" {
			named[v.String()] = true
		}
	}
}

func copyView(sp *spec, src, dst reflect.Value, role string) {
	switch sp.kind {
	case kStruct:
		for _, f := range sp.fields {
			if f.kind == kStruct || f.kind == kList || f.kind == kMap || f.inView(role) {
				copyView(f, src.FieldByIndex(f.index), dst.FieldByIndex(f.index), role)
			}
		}
	case kList:
		if !src.IsNil() && sp.anyInView(role) {
			out := reflect.MakeSlice(src.Type(), src.Len(), src.Len())
			for i := range src.Len() {
				copyView(sp.elem, src.Index(i), out.Index(i), role)
			}

			dst.Set(out)
		}
	case kMap:
		if !src.IsNil() && sp.anyInView(role) {
			copyMapView(sp, src, dst, role)
		}
	default:
		if sp.inView(role) {
			dst.Set(src)
		}
	}
}

func copyMapView(sp *spec, src, dst reflect.Value, role string) {
	out := reflect.MakeMapWithSize(src.Type(), src.Len())
	iter := src.MapRange()

	for iter.Next() {
		ev := reflect.New(src.Type().Elem()).Elem()
		copyView(sp.elem, iter.Value(), ev, role)
		out.SetMapIndex(iter.Key(), ev)
	}

	dst.Set(out)
}

// anyInView reports whether the field or any descendant belongs to role.
func (sp *spec) anyInView(role string) bool {
	if sp.inView(role) {
		return true
	}

	if sp.elem != nil && sp.elem.anyInView(role) {
		return true
	}

	for _, f := range sp.fields {
		if f.anyInView(role) {
			return true
		}
	}

	return false
}

// ReloadBounds are the bounds on a change of the configuration and on what it
// replaces.
type ReloadBounds struct {
	Generations   int
	Reload, Drain time.Duration
}

// ReloadBounds returns the generation's own.
func (g *Generation) ReloadBounds() ReloadBounds {
	return ReloadBounds{Generations: int(g.model.MaxGenerations), Reload: g.model.ReloadTimeout.Std(), Drain: g.model.DrainTimeout.Std()}
}

// Leaves returns the compiled values visible to role ("" for all), sorted
// by path.
func (g *Generation) Leaves(role string) []Leaf {
	out := make([]Leaf, 0, len(g.leaves))

	for _, l := range g.leaves {
		if l.spec.inView(role) {
			out = append(out, l)
		}
	}

	return out
}

// ReloadClass returns when a change of the leaf takes effect.
func (l Leaf) ReloadClass() string { return l.spec.reload }

// Protected reports whether the leaf is a redacted protected value.
func (l Leaf) Protected() bool { return l.spec.kind == kSecret }

// Roles names the roles that receive the leaf.
func (l Leaf) Roles() []string { return append([]string(nil), l.spec.views...) }

// RestartChanges lists the paths of reload=restart leaves visible to role
// that differ between two generations, globally or under the instance;
// a leaf present in only one of them counts. A role that reloads refuses
// a candidate with such changes and keeps its active generation.
func RestartChanges(old, next *Generation, role, instance string) []string {
	return changes(old, next, role, instance, true)
}

// Changes lists the paths of role's view, within instance, whose values
// differ between old and next in any reload class: a role that applies
// only some values live refuses the others (M4.5 WP-1).
func Changes(old, next *Generation, role, instance string) []string {
	return changes(old, next, role, instance, false)
}

func changes(old, next *Generation, role, instance string, restartOnly bool) []string {
	index := func(g *Generation) map[string]string {
		m := map[string]string{}

		for _, l := range g.Leaves(role) {
			if (restartOnly && l.spec.reload != "restart") || (len(l.Path) > 1 && l.Path[0] == "core.instances" && l.Path[1] != instance) {
				continue
			}

			v := l.Value
			if d, ok := g.refs[l.Path.String()]; ok {
				v += hex.EncodeToString(d[:])
			}

			m[l.Path.String()] = v
		}

		return m
	}

	a, b := index(old), index(next)

	var out []string

	for p, v := range a {
		if w, ok := b[p]; !ok || w != v {
			out = append(out, p)
		}
	}

	for p := range b {
		if _, ok := a[p]; !ok {
			out = append(out, p)
		}
	}

	slices.Sort(out)

	return out
}

// SchemaLeaf is one scalar or list field of the schema in a role's view:
// its key path, with "*" for a map key or list index, and its effective
// reload class.
type SchemaLeaf struct {
	Path   string
	Reload string
}

// SchemaLeaves lists the implemented fields in role's view, so a role can
// check that it classifies every value a reload may change.
func SchemaLeaves(role string) []SchemaLeaf {
	root := rootSpec()

	var out []SchemaLeaf

	var walk func(s *spec, p string)

	walk = func(s *spec, p string) {
		if !s.inView(role) {
			return
		}

		switch {
		case s.kind == kStruct && len(s.fields) > 0:
			for _, f := range s.fields {
				walk(f, p+"/"+f.key)
			}
		case (s.kind == kMap || s.kind == kList) && s.elem != nil && s.elem.kind == kStruct:
			walk(s.elem, p+"/*")
		default:
			out = append(out, SchemaLeaf{Path: p, Reload: s.reload})
		}
	}

	for _, f := range root.fields {
		walk(f, f.key)
	}

	return out
}
