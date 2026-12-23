package config

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/croessner/switchpost/internal/manifest"
)

// Manifest is admin.manifest: a configuration is taken only with a manifest that a
// trusted key signed for it (M16.3).
type Manifest struct {
	// File is the manifest, relative to the main configuration file.
	File string `cfg:"admin.manifest_file,maxlen=4096,reload=next_session"`
	// Keys are the Ed25519 public keys, in base64, that may sign one.
	Keys []string `cfg:"admin.manifest_keys,max=8,maxlen=64,reload=next_session"`
}

func (m Manifest) keys() ([]ed25519.PublicKey, error) {
	out := make([]ed25519.PublicKey, 0, len(m.Keys))

	for _, k := range m.Keys {
		p, err := manifest.ParseKey(k)
		if err != nil {
			return nil, err
		}

		out = append(out, p)
	}

	return out, nil
}

// signed is the manifest of a generation as its file has it.
type signed struct {
	raw []byte
	m   manifest.Manifest
}

// checkManifest reads the manifest the candidate names and holds the candidate
// against it: a file changed on one node only, or only half distributed, is no valid
// configuration there.
func (g *Generation) checkManifest(path string, d *decoder, offline bool) {
	c := g.model.Manifest
	if c.File == "" && len(c.Keys) == 0 {
		return
	}

	at := Path{"admin.manifest", "admin.manifest_file"}

	if c.File == "" || len(c.Keys) == 0 {
		d.diags = append(d.diags, Diagnostic{Level: LevelError, Code: CodeRequired, Path: Path{"admin.manifest"}, Expected: "admin.manifest_file and admin.manifest_keys together"})

		return
	}

	keys, err := c.keys()
	if err != nil {
		d.diags = append(d.diags, Diagnostic{Level: LevelError, Code: CodeInvalidValue, Path: Path{"admin.manifest", "admin.manifest_keys"}, Expected: err.Error()})

		return
	}

	file := c.File
	if !filepath.IsAbs(file) {
		file = filepath.Join(filepath.Dir(path), file)
	}

	s, err := openManifest(file, keys)
	if err == nil {
		err = s.m.Covers(g.Digest(), g.Scripts())
	}

	if err == nil {
		g.signed = s

		return
	}

	// A candidate is checked before somebody signs it.
	level := LevelError
	if offline {
		level = LevelWarning
	}

	d.diags = append(d.diags, Diagnostic{Level: level, Code: CodeManifest, Path: at, Expected: err.Error()})
}

func openManifest(file string, keys []ed25519.PublicKey) (*signed, error) {
	f, err := os.Open(file) //nolint:gosec // the operator names the file
	if err != nil {
		return nil, errors.New("the manifest cannot be read")
	}

	defer func() { _ = f.Close() }()

	raw, err := io.ReadAll(io.LimitReader(f, manifest.MaxBytes+1))
	if err != nil || len(raw) > manifest.MaxBytes {
		return nil, errors.New("the manifest cannot be read or is too large")
	}

	m, err := manifest.Open(raw, keys)

	return &signed{raw: raw, m: m}, err
}

// Digest is the SHA-256 over the settings and scripts that Revision abbreviates.
func (g *Generation) Digest() string {
	h := sha256.New()

	for _, l := range g.leaves {
		_, _ = fmt.Fprintf(h, "%s=%s\n", l.Path, l.Value)
	}

	scripts := g.Scripts()
	for _, p := range slices.Sorted(maps.Keys(scripts)) {
		_, _ = fmt.Fprintf(h, "%s sha256=%s\n", p, scripts[p])
	}

	return hex.EncodeToString(h.Sum(nil))
}

// Scripts are the digests of the Lua sources of every instance by path; an
// unreadable one has none.
func (g *Generation) Scripts() map[string]string {
	out := map[string]string{}

	for _, ic := range g.model.Instances {
		for file, d := range ic.LuaDigests {
			out[filepath.Join(ic.LuaRoot, file)] = d
		}
	}

	return out
}

// readScripts notes what the bound sources are now.
func readScripts(c *Config) {
	for name, ic := range c.Instances {
		if len(ic.LuaBindings) == 0 {
			continue
		}

		ic.LuaDigests = map[string]string{}

		for _, b := range ic.LuaBindings {
			ic.LuaDigests[b.File] = digestOf(filepath.Join(ic.LuaRoot, b.File))
		}

		c.Instances[name] = ic
	}
}

func digestOf(path string) string {
	f, err := os.Open(path) //nolint:gosec // the configuration names the file
	if err != nil {
		return ""
	}

	defer func() { _ = f.Close() }()

	h := sha256.New()
	if n, err := io.Copy(h, io.LimitReader(f, MaxSecretFileBytes+1)); err != nil || n > MaxSecretFileBytes {
		return ""
	}

	return hex.EncodeToString(h.Sum(nil))
}

// AllowsNext refuses a candidate that the active generation g does not trust: where
// g asks for a manifest, the candidate's has to be signed by a key g names, be no
// older than the one g runs under, and not have expired. A rollback to a generation
// this process has run is no candidate.
func (g *Generation) AllowsNext(next *Generation, now time.Time) error {
	if g == nil || len(g.model.Manifest.Keys) == 0 {
		return nil
	}

	keys, err := g.model.Manifest.keys()
	if err != nil {
		return err
	}

	if next == nil || next.signed == nil {
		return errors.New("the active configuration takes none without a signed manifest")
	}

	m, err := manifest.Open(next.signed.raw, keys)

	switch {
	case err != nil:
		return err
	case now.After(m.Expires):
		return fmt.Errorf("the manifest expired at %s", m.Expires.UTC().Format(time.RFC3339))
	case g.signed != nil && m.Sequence < g.signed.m.Sequence:
		return fmt.Errorf("the manifest's sequence %d is older than the active %d", m.Sequence, g.signed.m.Sequence)
	}

	return nil
}
