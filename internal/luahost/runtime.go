// Package luahost runs the Lua bindings of one role: it loads the bound
// scripts below lua.root, starts the supervised switchpost-lua worker
// pools and offers the pieces every role needs to build a call and take
// its header changes (ARCHITECTURE "SwitchPost Lua policy API v1").
// Fields of a stage stay with the role that owns the stage.
package luahost

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/lookup"
	"github.com/croessner/switchpost/internal/luaapi"
	"github.com/croessner/switchpost/internal/luareg"
	"github.com/croessner/switchpost/internal/timing"
)

// Program finds the worker program: switchpost-lua next to the running
// executable (ARCHITECTURE "Isolation and failure contract"). Tests
// replace it.
var Program = func() (string, error) {
	self, err := os.Executable()
	if err != nil {
		return "", err
	}

	return filepath.Join(filepath.Dir(self), "switchpost-lua"), nil
}

// generations numbers the worker pools of this process; a worker refuses
// frames of another generation.
var generations atomic.Uint64

// Runtime is the Lua runtime of one role, instance and generation.
type Runtime struct {
	// MaxCalls and MaxTime are lua.max_message_calls and
	// lua.max_message_cpu.
	MaxCalls int64
	MaxTime  time.Duration
	// Bindings are the role's bindings as the pools run them.
	Bindings map[string]luaapi.Binding
	// pools run the enforced and the observed bindings apart, so an
	// observed binding cannot spend the workers or restarts the
	// enforced ones need.
	pools      map[string]*luaapi.Pool
	maps       map[string]config.LookupMap
	patterns   map[string]*lookup.Regexp // compiled regexp maps
	files      map[string]*lookup.File   // the lmdb maps the bindings may ask
	instance   string
	generation uint64
	calls      atomic.Uint64
}

// Open loads every script bound at a stage of one of roles below
// lua.root and starts the pools; a missing, unsafe or changed script
// fails the generation. files are the generation's open map files. Without such a binding it returns nil.
func Open(instance string, ic config.Instance, files *lookup.Files, roles ...string) (*Runtime, error) {
	own := map[string]config.LuaBinding{}

	for name, b := range ic.LuaBindings {
		if row, ok := luareg.Lookup(b.Stage); ok && slices.Contains(roles, row.Role) {
			own[name] = b
		}
	}

	if len(own) == 0 {
		return nil, nil //nolint:nilnil // no Lua bindings: no runtime
	}

	program, err := Program()
	if err != nil {
		return nil, fmt.Errorf("lua worker program: %w", err)
	}

	rt := &Runtime{
		Bindings: map[string]luaapi.Binding{}, maps: ic.Maps, patterns: regexpMaps(ic.Maps), instance: instance, generation: generations.Add(1),
		MaxCalls: ic.LuaPlatform.MaxMessageCalls, MaxTime: time.Duration(ic.LuaPlatform.MaxMessageCPU),
	}

	sources, err := loadSources(ic, own)
	if err != nil {
		return nil, err
	}

	if err := rt.openFiles(files, own); err != nil {
		rt.Close()

		return nil, err
	}

	for name, b := range own {
		rt.Bindings[name] = Binding(name, b, ic.LuaBudget, time.Duration(ic.LuaPlatform.CPUTimeout), sources[b.File].Digest)
	}

	list := make([]luaapi.Source, 0, len(sources))
	for _, s := range sources {
		list = append(list, s)
	}

	rt.pools = map[string]*luaapi.Pool{}

	for _, b := range rt.Bindings {
		if rt.pools[b.Mode] != nil {
			continue
		}

		pool, err := newPool(ic, program, instance, rt.generation, list, b.Mode)
		if err != nil {
			rt.Close()

			return nil, fmt.Errorf("lua: %w", err)
		}

		rt.pools[b.Mode] = pool
	}

	return rt, nil
}

// newPool starts the workers of one mode; the observed bindings get half
// the processes, at least one.
func newPool(ic config.Instance, program, instance string, generation uint64, sources []luaapi.Source, mode string) (*luaapi.Pool, error) {
	w, pf := ic.LuaWorker, ic.LuaPlatform

	processes := int(w.Processes)
	if mode == "observe" {
		processes = max(processes/2, 1)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second+time.Duration(w.CompileTimeout)*time.Duration(len(sources)))
	defer cancel()

	return luaapi.NewPool(ctx, luaapi.PoolConfig{
		Program: program, Instance: instance, Generation: generation, Sources: sources,
		Processes: processes, MaxWaiting: int(w.MaxWaiting), Memory: w.MemoryBytes,
		MaxIPC: int(pf.MaxIPCBytes), MaxSource: int(w.MaxSourceBytes), MaxCode: int(pf.MaxCodeBytes),
		CompileTimeout: time.Duration(w.CompileTimeout), Grace: time.Duration(pf.WorkerGrace),
		MaxRestarts: int(w.MaxRestarts), RestartWindow: time.Duration(w.RestartWindow),
		CallStack: int(pf.StackFrames), Registry: int(pf.Registers), JIT: pf.JIT,
		OnRestart: func(took time.Duration, err error) {
			result := "ok"
			if err != nil {
				result = "failed"
			}

			timing.Observe(timing.LuaRestart, took, mode, result)
		},
	})
}

// Processes is the number of live workers of a mode's pool; 0 without one.
func (rt *Runtime) Processes(mode string) int {
	if rt == nil || rt.pools[mode] == nil {
		return 0
	}

	return rt.pools[mode].Live()
}

// Close stops the workers.
func (rt *Runtime) Close() {
	if rt == nil {
		return
	}

	for _, p := range rt.pools {
		p.Close()
	}

	for _, f := range rt.files {
		f.Close()
	}
}

// openFiles opens the lmdb maps the bindings are allowed to ask.
func (rt *Runtime) openFiles(files *lookup.Files, own map[string]config.LuaBinding) error {
	if files == nil {
		files = &lookup.Files{} // the runtime is the only consumer
	}

	rt.files = map[string]*lookup.File{}

	for _, b := range own {
		for _, name := range b.Maps {
			// A list map reads the files of its members.
			for _, ref := range append([]string{name}, rt.maps[name].MapsRef...) {
				if !rt.maps[ref].File() || rt.files[ref] != nil {
					continue
				}

				f, err := files.Open(rt.maps[ref].Type, rt.maps[ref].Path)
				if err != nil {
					return fmt.Errorf("lookup map %s: %w", ref, err)
				}

				rt.files[ref] = f
			}
		}
	}

	return nil
}

// Call runs the binding in the pool of its mode with lookup.get over the
// instance's static maps; the duration is the worker's execution time.
func (rt *Runtime) Call(ctx context.Context, b luaapi.Binding, in map[string]any) (any, time.Duration, error) {
	start := time.Now()
	ctx, op := timing.Start(ctx, timing.Lua, b.Stage, b.Mode)
	raw, spent, err := rt.pools[b.Mode].Call(ctx, b, in, rt.lookup)
	result := "ok"

	var ce *luaapi.CallError
	if errors.As(err, &ce) {
		result = ce.Class
	} else if err != nil {
		result = "failed"
	}

	// The span holds the whole call; the metrics tell the wait for a worker
	// from its execution.
	op.Took(spent).End(result)
	timing.Observe(timing.LuaWait, time.Since(start)-spent, b.Stage, b.Mode, result)

	return raw, spent, err
}

func (rt *Runtime) lookupList(ctx context.Context, m config.LookupMap, key string) (string, string, string) {
	for _, ref := range m.MapsRef {
		if rt.maps[ref].List() {
			return "error", "", "unavailable"
		}

		if outcome, value, code := rt.lookup(ctx, ref, key); outcome != "miss" {
			return outcome, value, code
		}
	}

	return "miss", "", ""
}

// lookup answers lookup.get from the instance's static maps; the pool
// has already refused a map the binding does not list. Several values
// are joined with a comma.
func (rt *Runtime) lookup(ctx context.Context, mapName, key string) (string, string, string) {
	m, ok := rt.maps[mapName]
	if !ok || m.ConnectionRef != "" {
		return "error", "", "unavailable"
	}

	// The first member that does not miss answers; no member is a list.
	if m.List() {
		return rt.lookupList(ctx, m, key)
	}

	if m.File() {
		f := rt.files[mapName]
		if f == nil {
			return "error", "", "unavailable"
		}

		switch res := f.Lookup(ctx, key); res.Kind {
		case lookup.Hit:
			return "hit", string(res.Value), ""
		case lookup.Miss:
			return "miss", "", ""
		default:
			return "error", "", "unavailable"
		}
	}

	if m.Regexp() {
		re := rt.patterns[mapName]
		if re == nil {
			return "error", "", "unavailable"
		}

		switch res := re.Lookup(ctx, key); res.Kind {
		case lookup.Hit:
			return "hit", strings.Join(res.List, ","), ""
		case lookup.Miss:
			return "miss", "", ""
		default: // a substitution that yields no value
			return "error", "", "unavailable"
		}
	}

	v, ok := m.Entries[key]
	if !ok {
		return "miss", "", ""
	}

	return "hit", strings.Join(v, ","), ""
}

// regexpMaps compiles the regexp maps; the load checks compiled them
// already, so a failure leaves only that map unavailable.
func regexpMaps(maps map[string]config.LookupMap) map[string]*lookup.Regexp {
	out := map[string]*lookup.Regexp{}

	for name, m := range maps {
		if !m.Regexp() {
			continue
		}

		ps := make([]lookup.Pattern, len(m.Patterns))
		for i, p := range m.Patterns {
			ps[i] = lookup.Pattern(p)
		}

		if re, err := lookup.NewRegexp(ps); err == nil {
			out[name] = re
		}
	}

	return out
}

// Meta is ctx.meta for a call of b; sessionID may be empty.
func (rt *Runtime) Meta(ctx context.Context, b luaapi.Binding, sessionID string, observe bool) map[string]any {
	meta := map[string]any{
		"api_version": int64(1), "stage": b.Stage, "instance": rt.instance,
		"generation": strconv.FormatUint(rt.generation, 10), "binding_id": b.ID,
		"call_id": strconv.FormatUint(rt.calls.Add(1), 10), "mode": b.Mode,
		"time_utc": time.Now().UTC().Format(time.RFC3339), "remaining_ms": b.Timeout,
	}

	if dl, ok := ctx.Deadline(); ok {
		meta["remaining_ms"] = min(b.Timeout, max(time.Until(dl).Milliseconds(), 0))
	}

	if sessionID != "" {
		meta["session_id"] = sessionID
	}

	if observe {
		meta["mode"] = "observe"
	}

	return meta
}

// IDs name what a call is about; an empty one is unknown.
type IDs struct {
	Session, Queue string
	Attempt        int64
}

// Mark adds the IDs to a call's meta.
func (i IDs) Mark(meta map[string]any) {
	if i.Session != "" {
		meta["session_id"] = i.Session
	}

	if i.Queue != "" {
		meta["queue_id"] = i.Queue
	}

	if i.Attempt > 0 {
		meta["attempt_id"] = strconv.FormatInt(i.Attempt, 10)
	}
}

// loadSources reads each bound file through an os.Root, so neither ..
// nor a symbolic link leaves lua.root. A script must be a regular file
// that only its owner can write, within lua.max_source_bytes and, when
// configured, match lua.sha256.
func loadSources(ic config.Instance, bindings map[string]config.LuaBinding) (map[string]luaapi.Source, error) {
	if st, err := os.Stat(ic.LuaRoot); err != nil || !st.IsDir() || !Trusted(st) {
		return nil, fmt.Errorf("lua.root %s: a directory that only its owner, root or the role's user, can write", ic.LuaRoot)
	}

	root, err := os.OpenRoot(ic.LuaRoot)
	if err != nil {
		return nil, fmt.Errorf("lua.root: %w", err)
	}
	defer root.Close()

	out := map[string]luaapi.Source{}

	for name, b := range bindings {
		s, ok := out[b.File]
		if !ok {
			text, err := texts.read(root, b.File, ic.LuaWorker.MaxSourceBytes, ic.LuaDigests[b.File])
			if err != nil {
				return nil, fmt.Errorf("lua binding %s: %w", name, err)
			}

			s = luaapi.Source{Name: b.File, Text: string(text), Digest: luaapi.Digest(text)}
		}

		if b.SHA256 != "" && b.SHA256 != s.Digest {
			return nil, fmt.Errorf("lua binding %s: %s does not match lua.sha256", name, b.File)
		}

		if !slices.Contains(s.Stages, b.Stage) {
			s.Stages = append(s.Stages, b.Stage)
		}

		out[b.File] = s
	}

	return out, nil
}

// Trusted accepts a file or directory owned by root or the role's user
// and writable by its owner only.
func Trusted(st os.FileInfo) bool {
	sys, ok := st.Sys().(*syscall.Stat_t)

	return ok && (sys.Uid == 0 || int(sys.Uid) == os.Geteuid()) && st.Mode().Perm()&0o022 == 0
}

func readFile(root *os.Root, name string, maxBytes int64) ([]byte, error) {
	for dir := filepath.Dir(name); dir != "."; dir = filepath.Dir(dir) {
		if st, err := root.Stat(dir); err != nil || !Trusted(st) {
			return nil, fmt.Errorf("%s: directory not trusted", dir)
		}
	}

	f, err := root.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	st, err := f.Stat()

	switch {
	case err != nil:
		return nil, err
	case !st.Mode().IsRegular():
		return nil, fmt.Errorf("%s is not a regular file", name)
	case !Trusted(st):
		return nil, fmt.Errorf("%s must be owned by root or the role's user and writable by its owner only", name)
	case st.Size() > maxBytes:
		return nil, fmt.Errorf("%s exceeds lua.max_source_bytes", name)
	}

	text, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err == nil && int64(len(text)) > maxBytes {
		err = fmt.Errorf("%s exceeds lua.max_source_bytes", name)
	}

	return text, err
}

// Binding is the binding as the pool runs it: the binding's budget where
// it lowers the instance's, and parameters typed by their schema.
func Binding(name string, b config.LuaBinding, inst config.LuaBudget, cpu time.Duration, digest string) luaapi.Binding {
	lower := func(v, base int64) int64 {
		if v > 0 {
			return v
		}

		return base
	}

	timeout := time.Duration(inst.Timeout)
	if b.Budget.Timeout > 0 {
		timeout = time.Duration(b.Budget.Timeout)
	}

	// The wall deadline also bounds the call's CPU time (lua.cpu_timeout).
	if cpu > 0 {
		timeout = min(timeout, cpu)
	}

	lookups := inst.MaxLookups
	if b.Budget.MaxLookups >= 0 {
		lookups = b.Budget.MaxLookups
	}

	return luaapi.Binding{
		ID: name, Stage: b.Stage, Mode: b.Mode, OnError: b.OnError, Digest: digest, Source: b.File,
		Read: b.Read, Required: b.Required, Actions: b.Actions, ReplyKeys: b.ReplyKeys, ReasonKeys: b.ReasonKeys,
		Operations: b.Operations, ReadHeaders: b.ReadHeaders, HeaderNames: b.HeaderNames, Maps: b.Maps, Routes: b.Routes, Params: params(b),
		Findings: b.Findings, Explanations: b.Explanations, Classes: b.Classes, RetryProfiles: b.RetryProfile, Categories: b.Categories,
		Timeout:  max(timeout.Milliseconds(), 1),
		MaxInput: lower(b.Budget.MaxInputBytes, inst.MaxInputBytes), MaxOutput: lower(b.Budget.MaxOutputBytes, inst.MaxOutputBytes),
		MaxDepth: lower(b.Budget.MaxDepth, inst.MaxDepth), MaxLookup: lookups,
	}
}

// params types the validated parameter strings by their schema.
func params(b config.LuaBinding) map[string]any {
	out := map[string]any{}

	for name, vals := range b.Params {
		typ := b.ParamSchema[name].Type

		conv := make([]any, len(vals))

		for i, v := range vals {
			switch strings.TrimSuffix(typ, "s") {
			case "integer":
				n, _ := strconv.ParseInt(v, 10, 64)
				conv[i] = n
			case "boolean":
				conv[i] = v == "true"
			default:
				conv[i] = v
			}
		}

		if strings.HasSuffix(typ, "s") {
			out[name] = conv
		} else {
			out[name] = conv[0]
		}
	}

	return out
}

// Unreadable is the digest Digests reports for a script it cannot read.
const Unreadable = "unreadable"

// Digests returns the SHA-256 of every bound script of the instance as it
// is below lua.root now, by binding name, so a configuration review sees
// a changed script under an unchanged lua.file. It
// starts nothing; a script it cannot read is Unreadable.
func Digests(ic config.Instance) map[string]string {
	out := make(map[string]string, len(ic.LuaBindings))
	if len(ic.LuaBindings) == 0 {
		return out
	}

	root, err := os.OpenRoot(ic.LuaRoot)
	if err != nil {
		for name := range ic.LuaBindings {
			out[name] = Unreadable
		}

		return out
	}
	defer root.Close()

	files := map[string]string{}

	for name, b := range ic.LuaBindings {
		d, ok := files[b.File]
		if !ok {
			d = Unreadable
			if text, err := readFile(root, b.File, ic.LuaWorker.MaxSourceBytes); err == nil {
				d = luaapi.Digest(text)
			}

			files[b.File] = d
		}

		out[name] = d
	}

	return out
}
