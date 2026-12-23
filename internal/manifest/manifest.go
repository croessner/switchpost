// Package manifest signs and checks the description of a configuration that several
// nodes are to run (M16.3; ARCHITECTURE "Operations, rollout and qualification"):
// which settings, which scripts, and that it is no older than what runs. It holds no
// setting and no secret.
package manifest

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"
)

// Manifest describes one configuration.
type Manifest struct {
	Version int `json:"version"`
	// Sequence orders manifests: a node takes none below the one it runs.
	Sequence int64     `json:"sequence"`
	Created  time.Time `json:"created"`
	// Expires ends the time in which a node may take the configuration. One that
	// runs already goes on, across restarts too.
	Expires time.Time `json:"expires"`
	// Settings are the digests of the compiled settings (config.Generation.Digest),
	// one for each kind of node.
	Settings []string `json:"settings"`
	// Scripts are the digests of the Lua sources by path.
	Scripts map[string]string `json:"scripts,omitempty"`
}

// envelope is the file: the exact bytes signed, and who signed them.
type envelope struct {
	Payload   []byte `json:"payload"`
	Key       []byte `json:"key"`
	Signature []byte `json:"signature"`
}

// MaxBytes bounds a manifest file.
const MaxBytes = 1 << 20

const (
	version = 1
	context = "switchpost configuration manifest v1\n"
)

// ErrUntrusted refuses a manifest that no trusted key signed.
var ErrUntrusted = errors.New("the manifest is not signed by a trusted key")

// Sign returns the file for m.
func Sign(m Manifest, key ed25519.PrivateKey) ([]byte, error) {
	m.Version = version
	if err := m.valid(); err != nil {
		return nil, err
	}

	payload, err := json.Marshal(m)
	if err != nil {
		return nil, err
	}

	pub, ok := key.Public().(ed25519.PublicKey)
	if !ok {
		return nil, errors.New("not an Ed25519 key")
	}

	out, err := json.MarshalIndent(envelope{Payload: payload, Key: pub, Signature: ed25519.Sign(key, append([]byte(context), payload...))}, "", "  ")

	return append(out, '\n'), err
}

// Open checks that one of keys signed data and returns the manifest in it.
func Open(data []byte, keys []ed25519.PublicKey) (Manifest, error) {
	var e envelope

	if err := strict(data, &e); err != nil {
		return Manifest{}, fmt.Errorf("manifest: %w", err)
	}

	trusted := slices.ContainsFunc(keys, func(k ed25519.PublicKey) bool {
		return len(k) == ed25519.PublicKeySize && k.Equal(ed25519.PublicKey(e.Key)) && ed25519.Verify(k, append([]byte(context), e.Payload...), e.Signature)
	})
	if !trusted {
		return Manifest{}, ErrUntrusted
	}

	var m Manifest
	if err := strict(e.Payload, &m); err != nil {
		return Manifest{}, fmt.Errorf("manifest: %w", err)
	}

	return m, m.valid()
}

func strict(data []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()

	if err := dec.Decode(v); err != nil {
		return err
	}

	if dec.More() {
		return errors.New("more than one value")
	}

	return nil
}

func (m Manifest) valid() error {
	switch {
	case m.Version != version:
		return fmt.Errorf("manifest: version %d is not known", m.Version)
	case m.Sequence <= 0:
		return errors.New("manifest: the sequence must be above 0")
	case len(m.Settings) == 0:
		return errors.New("manifest: no settings")
	case !m.Expires.After(m.Created):
		return errors.New("manifest: it expires before it was made")
	}

	for _, d := range m.Settings {
		if b, err := hex.DecodeString(d); err != nil || len(b) != 32 {
			return errors.New("manifest: a settings digest is not SHA-256")
		}
	}

	return nil
}

// ParseKey reads a public key in base64.
func ParseKey(s string) (ed25519.PublicKey, error) {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(b) != ed25519.PublicKeySize {
		return nil, errors.New("not an Ed25519 public key in base64")
	}

	return b, nil
}

// Covers reports what of a configuration the manifest does not describe: its
// settings, or a script that differs or is not named.
func (m Manifest) Covers(settings string, scripts map[string]string) error {
	if !slices.Contains(m.Settings, settings) {
		return errors.New("the manifest is for other settings")
	}

	for path, d := range scripts {
		if signed, ok := m.Scripts[path]; !ok || signed != d {
			return fmt.Errorf("the manifest is for another %s", path)
		}
	}

	return nil
}
