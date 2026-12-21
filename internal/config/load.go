package config

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"

	"github.com/croessner/switchpost/internal/yamlsrc"
)

// Loading limits (architecture "Loading the configuration", step 2).
const (
	// MaxIncludeDepth is the number of nested include levels below the
	// main file.
	MaxIncludeDepth = 8
	// MaxFiles counts every file read, the main file included.
	MaxFiles      = 64
	MaxTotalBytes = 16 << 20
)

// EnvVariable selects the include group when the main file has no
// core.env_ref. It is read once and is not a field override.
const EnvVariable = "SWITCHPOST_ENV"

// includes is the schema of core.includes in every file.
type includes struct {
	Required []string                `cfg:"core.required,maxlen=4096,reload=restart,view=receive|cleanup|queue|deliver"`
	Optional []string                `cfg:"core.optional,maxlen=4096,reload=restart,view=receive|cleanup|queue|deliver"`
	Env      map[string]includeGroup `cfg:"core.env,reload=restart,view=receive|cleanup|queue|deliver"`
}

type includeGroup struct {
	Required []string `cfg:"core.required,maxlen=4096,reload=restart,view=receive|cleanup|queue|deliver"`
	Optional []string `cfg:"core.optional,maxlen=4096,reload=restart,view=receive|cleanup|queue|deliver"`
}

var includesSpec = buildSpec(reflect.TypeFor[includes]())

var errNotRegular = errors.New("not a regular file")

// readRegular opens path once without blocking, requires a regular file on
// the open descriptor and reads at most limit+1 octets from it, so the
// parser can report an oversized file. Checking the descriptor rather than
// the name closes the gap between check and use, and a FIFO cannot stall
// the caller.
func readRegular(path string, lim yamlsrc.Limits) ([]byte, os.FileInfo, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0) //nolint:gosec // operator-named configuration files
	if err != nil {
		return nil, nil, err
	}

	defer func() { _ = f.Close() }()

	info, err := f.Stat()
	if err != nil {
		return nil, nil, err
	}

	if !info.Mode().IsRegular() {
		return nil, info, errNotRegular
	}

	limit := int64(lim.MaxBytes)
	if limit <= 0 {
		limit = 4 << 20
	}

	data, err := io.ReadAll(io.LimitReader(f, limit+1))

	return data, info, err
}

// loadedFile is one parsed and canonicalized file.
type loadedFile struct {
	name   string // relative to the main file's directory
	abs    string
	info   os.FileInfo // identity; nil for in-memory test input
	tree   *cnode
	loader map[string]*yamlsrc.Node
	c      *canonicalizer
}

// loader resolves the main file and its includes into merged layers.
type loader struct {
	d        *decoder
	sp       *spec
	opts     Options
	mainDir  string
	env      string
	envSrc   *Source // where the selector came from; nil for the variable
	declared map[string]bool
	loaded   []*loadedFile
	files    []string
	total    int
	ops      []patch
	nops     int
	removed  map[string]removal
	fatal    bool // some file failed; nothing may be merged or compiled
}

// load returns the merged canonical tree. It returns nil with fatal set
// when any file failed, so a partial set never compiles.
func (l *loader) load(mainPath string, mainData []byte) *cnode {
	abs, err := filepath.Abs(mainPath)
	if err != nil {
		abs = mainPath
	}

	l.mainDir = filepath.Dir(abs)
	l.declared = map[string]bool{}

	var info os.FileInfo

	if mainData == nil {
		mainData, info, err = readRegular(abs, l.opts.Limits)
		if err != nil {
			l.fail(readCode(err), nil, Source{File: filepath.Base(abs)})

			return nil
		}
	}

	main := l.readFile(abs, "", mainData, info)
	if main == nil {
		return nil
	}

	l.selectEnv(main)

	layers := l.expand(main, []*loadedFile{main})

	if l.d.diags.HasErrors() {
		// Every file is checked on its own first; merging a set with a bad
		// file could hide the error behind a later layer.
		l.fatal = true

		return nil
	}

	l.checkEnvironment()

	if l.d.diags.HasErrors() {
		l.fatal = true

		return nil
	}

	var merged *cnode

	for _, layer := range layers {
		merged = merge(merged, layer)
	}

	if len(l.ops) > 0 {
		l.removed = map[string]removal{}
		merged = l.apply(merged, l.ops)
		l.d.removed = l.removed
	}

	if !l.fatal {
		merged = l.applyOverrides(merged)
	}

	if l.fatal {
		return nil
	}

	return merged
}

func readCode(err error) Code {
	if errors.Is(err, errNotRegular) {
		return CodeFileRefNotRegular
	}

	return CodeFileUnreadable
}

func (l *loader) fail(code Code, path Path, src Source, related ...Source) {
	l.d.diags = append(l.d.diags, Diagnostic{Level: LevelError, Code: code, Path: path, Source: src, Related: related})
	l.fatal = true
}

// selectEnv reads core.env_ref from the main file, else the variable.
func (l *loader) selectEnv(main *loadedFile) {
	if v, ok := main.loader["core.env_ref"]; ok {
		src := main.c.src(v)
		if v == nil || v.Kind != yamlsrc.Scalar || !nameLike.MatchString(v.Value) {
			main.c.report(CodeInvalidValue, Path{"core.env_ref"}, v, "an environment name")

			return
		}

		l.env, l.envSrc = v.Value, &src

		return
	}

	getenv := l.opts.Getenv
	if getenv == nil {
		getenv = os.Getenv
	}

	if v := getenv(EnvVariable); v != "" {
		if !nameLike.MatchString(v) {
			l.d.diags = append(l.d.diags, Diagnostic{Level: LevelError, Code: CodeInvalidValue, Path: Path{"core.env_ref"}, Expected: EnvVariable + " holding an environment name"})

			return
		}

		l.env = v
	}
}

// checkEnvironment reports a selection that no file declares. It is an
// error when the main file names it, or when files declare environments
// and the variable matches none of them: the intended layer would be
// missing. With no environments at all, the variable is only noted.
func (l *loader) checkEnvironment() {
	if l.env == "" || l.declared[l.env] {
		return
	}

	d := Diagnostic{Level: LevelError, Code: CodeUnknownEnvironment, Path: Path{"core.env_ref"}}

	switch {
	case l.envSrc != nil:
		d.Source, d.Expected = *l.envSrc, "an environment declared under core.includes/core.env"
	case len(l.declared) > 0:
		d.Expected = EnvVariable + " naming an environment declared under core.includes/core.env"
	default:
		d.Level, d.Expected = LevelWarning, EnvVariable+" set, but no file declares environments"
	}

	l.d.diags = append(l.d.diags, d)
}

// readFile parses, canonicalizes and value-checks one file.
func (l *loader) readFile(abs, via string, data []byte, info os.FileInfo) *loadedFile {
	name := l.relName(abs)

	if l.total += len(data); l.total > MaxTotalBytes {
		l.fail(CodeIncludeSize, nil, Source{File: name, Via: via})

		return nil
	}

	l.files = append(l.files, name)
	f := &loadedFile{name: name, abs: abs, info: info, loader: map[string]*yamlsrc.Node{}}
	f.c = &canonicalizer{d: l.d, file: name, via: via, loader: f.loader, keys: map[string]*yamlsrc.Node{}}
	l.loaded = append(l.loaded, f)

	root, perrs := yamlsrc.Parse(data, l.opts.Limits)
	for _, e := range perrs {
		related := make([]Source, 0, len(e.Related))
		for _, r := range e.Related {
			related = append(related, Source{File: name, Line: r.Line, Column: r.Column, Via: via})
		}

		l.d.diags = append(l.d.diags, Diagnostic{
			Level: LevelError, Code: Code(e.Code),
			Source: Source{File: name, Line: e.Pos.Line, Column: e.Pos.Column, Via: via}, Related: related,
		})
	}

	switch {
	case len(perrs) > 0:
		l.fatal = true
	case root == nil || root.Kind == yamlsrc.Null:
	case root.Kind != yamlsrc.Mapping:
		f.c.report(CodeRootNotMapping, nil, root, "mapping")

		l.fatal = true
	default:
		f.tree = f.c.structNode(l.sp, root, nil, true)
		l.checkValues(f)
	}

	return f
}

// checkValues decodes one file's tree on its own: types, values, formats,
// null and protected forms. Defaults, required fields and cross-field
// checks apply only to the merged result.
func (l *loader) checkValues(f *loadedFile) {
	var scratch Config

	sub := &decoder{file: f.name, implemented: l.d.implemented, partial: true}
	sub.decodeStruct(l.sp, f.tree, reflect.ValueOf(&scratch).Elem(), nil, f.tree)
	l.d.diags = append(l.d.diags, sub.diags...)
}

func (l *loader) relName(abs string) string {
	if rel, err := filepath.Rel(l.mainDir, abs); err == nil {
		return filepath.ToSlash(rel)
	}

	return filepath.ToSlash(abs)
}

// expand returns the layers of f in merge order: each include (with its
// own includes first), then f itself. chain holds the files from the main
// file down to f.
func (l *loader) expand(f *loadedFile, chain []*loadedFile) []*cnode {
	if v, ok := f.loader["core.env_ref"]; ok && len(chain) > 1 {
		f.c.report(CodeSelectorNotInMain, Path{"core.env_ref"}, v, "core.env_ref only in the main file")
	}

	var layers []*cnode

	for _, inc := range l.includeList(f) {
		layers = append(layers, l.include(f, inc, chain)...)
	}

	// Patches run after the merge in the order of the layers, so the main
	// file's operations come last.
	l.ops = append(l.ops, l.patches(f)...)

	if f.tree != nil {
		layers = append(layers, f.tree)
	}

	return layers
}

// includeEntry is one file named by core.includes.
type includeEntry struct {
	file     string
	optional bool
	path     Path // configuration path of the list entry
	src      Source
}

// includeList decodes core.includes of f and returns its entries in the
// order of step 2: required, optional, then the selected environment's
// required and optional lists.
func (l *loader) includeList(f *loadedFile) []includeEntry {
	raw, ok := f.loader["core.includes"]
	if !ok {
		return nil
	}

	at := Path{"core.includes"}
	node := f.c.node(includesSpec, raw, at, false)

	var inc includes

	sub := &decoder{file: f.name, implemented: l.d.implemented}
	sub.decodeValue(includesSpec, node, reflect.ValueOf(&inc).Elem(), at)
	l.d.diags = append(l.d.diags, sub.diags...)

	if sub.diags.HasErrors() {
		l.fatal = true

		return nil
	}

	envs := child(node, "core.env")
	l.declare(envs, at.Child("core.env"))

	var out []includeEntry

	collect := func(list *cnode, p Path, optional bool) {
		if list == nil {
			return
		}

		for i, it := range list.Items {
			out = append(out, includeEntry{file: it.Value, optional: optional, path: p.Index(i), src: it.Src})
		}
	}

	collect(child(node, "core.required"), at.Child("core.required"), false)
	collect(child(node, "core.optional"), at.Child("core.optional"), true)

	if l.env != "" {
		gp := at.Child("core.env").Child(l.env)
		group := child(envs, l.env)
		collect(child(group, "core.required"), gp.Child("core.required"), false)
		collect(child(group, "core.optional"), gp.Child("core.optional"), true)
	}

	return out
}

// declare records the environment names of a core.env mapping. A name
// that could never be selected is an error.
func (l *loader) declare(envs *cnode, at Path) {
	if envs == nil {
		return
	}

	for _, k := range envs.Keys {
		if !nameLike.MatchString(k.Value) {
			l.fail(CodeInvalidValue, at.Child(placeholderKey), k.Src)

			continue
		}

		l.declared[k.Value] = true
	}
}

// child returns the value of key in a mapping node, or nil.
func child(n *cnode, key string) *cnode {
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

// include loads one entry relative to the declaring file. Paths resolve
// lexically: "../x.yaml" in a file reached through a symbolic link names
// the sibling of the link, not of its target.
func (l *loader) include(f *loadedFile, inc includeEntry, chain []*loadedFile) []*cnode {
	report := func(code Code, related ...Source) []*cnode {
		l.fail(code, inc.path, inc.src, related...)

		return nil
	}

	p := inc.file
	if p == "" || hasControl(p) {
		return report(CodeInvalidValue)
	}

	if !filepath.IsAbs(p) {
		p = filepath.Join(filepath.Dir(f.abs), p)
	}

	p = filepath.Clean(p)

	// Only a missing directory entry counts as absent; a dangling link
	// or an unreadable directory is a broken deployment.
	_, err := os.Lstat(p) //nolint:gosec // an include the operator named, resolved and cleaned above

	switch {
	case errors.Is(err, fs.ErrNotExist) && inc.optional:
		return nil
	case errors.Is(err, fs.ErrNotExist):
		return report(CodeIncludeMissing)
	case err != nil:
		return report(CodeFileUnreadable)
	case len(chain) > MaxIncludeDepth:
		return report(CodeIncludeDepth)
	case len(l.files) >= MaxFiles:
		return report(CodeIncludeCount)
	}

	data, info, err := readRegular(p, l.opts.Limits)
	if err != nil {
		return report(readCode(err))
	}

	if related, code := l.identity(info, chain); code != "" {
		return report(code, related)
	}

	names := make([]string, len(chain))
	for i, c := range chain {
		names[i] = c.name
	}

	next := l.readFile(p, strings.Join(names, " > "), data, info)
	if next == nil {
		return nil
	}

	return l.expand(next, append(append([]*loadedFile(nil), chain...), next))
}

// identity refuses a file that is already in the chain (a cycle) or was
// loaded before (it would apply twice). Identity is the file itself, so
// symbolic and hard links count as the same file.
func (l *loader) identity(info os.FileInfo, chain []*loadedFile) (Source, Code) {
	for _, c := range chain {
		if c.info != nil && os.SameFile(c.info, info) {
			return Source{File: c.name, Via: c.c.via}, CodeIncludeCycle
		}
	}

	for _, seen := range l.loaded {
		if seen.info != nil && os.SameFile(seen.info, info) {
			return Source{File: seen.name, Via: seen.c.via}, CodeIncludeRepeated
		}
	}

	return Source{}, ""
}
