package config

import (
	"crypto/ed25519"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/manifest"
)

// TestManifest (M16.3): a configuration with admin.manifest is valid only as it was
// signed, and the active one takes only a newer, unexpired one of a key it trusts.
func TestManifest(t *testing.T) {
	h := newSigning(t)
	write, compile, sign, now := h.write, h.compile, h.sign, h.now

	pub, key, _ := ed25519.GenerateKey(nil)
	newPub, newKey, _ := ed25519.GenerateKey(nil)

	write("2525", pub)

	if g, diags := compile(); g != nil || !hasDiag(diags, CodeManifest, "admin.manifest/admin.manifest_file") {
		t.Errorf("without a manifest: %v", diags)
	}

	active := sign(key, 5, time.Hour)

	write("2526", pub)

	if g, diags := compile(); g != nil || !hasDiag(diags, CodeManifest, "admin.manifest/admin.manifest_file") {
		t.Errorf("changed after the signature: %v", diags)
	}

	if g, diags := Compile(Options{Path: h.main, Getenv: noEnv, Candidate: true}); g == nil || !hasDiag(diags, CodeManifest, "admin.manifest/admin.manifest_file") {
		t.Errorf("a check before the signature: %v", diags)
	}

	if err := active.AllowsNext(sign(key, 6, time.Hour), now); err != nil {
		t.Errorf("a newer one: %v", err)
	}

	if err := active.AllowsNext(sign(key, 4, time.Hour), now); err == nil || !strings.Contains(err.Error(), "older") {
		t.Errorf("an older one: %v", err)
	}

	if err := active.AllowsNext(sign(key, 7, -time.Minute), now); err == nil || !strings.Contains(err.Error(), "expired") {
		t.Errorf("an expired one: %v", err)
	}

	// Who changes the keys too needs a signature the active configuration trusts.
	write("2526", newPub, pub)

	if err := active.AllowsNext(sign(newKey, 8, time.Hour), now); err == nil {
		t.Error("a key of its own")
	}

	both := sign(key, 8, time.Hour)
	if err := active.AllowsNext(both, now); err != nil {
		t.Errorf("a new key beside the old one: %v", err)
	}

	h.unsigned(active)
}

// unsigned takes the demand for a manifest away, which active does not allow.
func (h *signing) unsigned(active *Generation) {
	t := h.t
	t.Helper()
	h.write("2526")

	plain, diags := h.compile()
	if plain == nil {
		t.Fatal(diags)
	}

	if err := active.AllowsNext(plain, h.now); err == nil {
		t.Error("the demand for a manifest was taken away without one")
	}

	if plain.AllowsNext(active, h.now) != nil || (*Generation)(nil).AllowsNext(plain, h.now) != nil {
		t.Error("nothing asks for a manifest")
	}
}

// signing is a configuration on disk that gets signed.
type signing struct {
	t               *testing.T
	raw, main, file string
	now             time.Time
}

func newSigning(t *testing.T) *signing {
	t.Helper()

	raw, err := os.ReadFile(filepath.Join("testdata", "valid.yaml"))
	if err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()

	return &signing{t: t, raw: string(raw), main: filepath.Join(dir, "main.yaml"), file: filepath.Join(dir, "manifest.json"), now: time.Now()}
}

func (h *signing) write(port string, keys ...ed25519.PublicKey) {
	h.t.Helper()

	text := strings.Replace(h.raw, "smtpd.port: 2525", "smtpd.port: "+port, 1)

	if len(keys) > 0 {
		text += "\nadmin.manifest:\n  admin.manifest_file: manifest.json\n  admin.manifest_keys:\n"
		for _, k := range keys {
			text += "    - \"" + base64.StdEncoding.EncodeToString(k) + "\"\n"
		}
	}

	if err := os.WriteFile(h.main, []byte(text), 0o600); err != nil {
		h.t.Fatal(err)
	}
}

func (h *signing) compile() (*Generation, Diagnostics) { return Compile(Options{Path: h.main}) }

func (h *signing) sign(k ed25519.PrivateKey, sequence int64, until time.Duration) *Generation {
	h.t.Helper()

	g, diags := Compile(Options{Path: h.main, Offline: true})
	if g == nil {
		h.t.Fatal(diags)
	}

	data, err := manifest.Sign(manifest.Manifest{Sequence: sequence, Created: h.now.Add(-time.Hour), Expires: h.now.Add(until), Settings: []string{g.Digest()}}, k)
	if err != nil {
		h.t.Fatal(err)
	}

	if err := os.WriteFile(h.file, data, 0o600); err != nil {
		h.t.Fatal(err)
	}

	if g, diags = h.compile(); g == nil {
		h.t.Fatal(diags)
	}

	return g
}
