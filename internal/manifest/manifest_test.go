package manifest

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"
)

func sample() Manifest {
	at := time.Date(2026, 12, 23, 5, 0, 0, 0, time.UTC)

	return Manifest{Sequence: 7, Created: at, Expires: at.Add(time.Hour), Settings: []string{strings.Repeat("ab", 32)}, Scripts: map[string]string{"/s/a.lua": "d1"}}
}

// TestManifest (M16.3): only what a trusted key signed opens, byte for byte, and
// a key reads as it was written.
func TestManifest(t *testing.T) {
	pub, key, _ := ed25519.GenerateKey(nil)
	other, otherKey, _ := ed25519.GenerateKey(nil)

	data, err := Sign(sample(), key)
	if err != nil {
		t.Fatal(err)
	}

	m, err := Open(data, []ed25519.PublicKey{other, pub})
	if err != nil || m.Sequence != 7 || !m.Expires.Equal(sample().Expires) {
		t.Fatalf("%+v %v", m, err)
	}

	forged, _ := Sign(sample(), otherKey)

	for name, tc := range map[string]struct {
		data []byte
		keys []ed25519.PublicKey
	}{
		"nobody trusted":  {data, nil},
		"other key":       {data, []ed25519.PublicKey{other}},
		"forged":          {forged, []ed25519.PublicKey{pub}},
		"changed payload": {[]byte(strings.Replace(string(data), `"payload": "ey`, `"payload": "ez`, 1)), []ed25519.PublicKey{pub}},
	} {
		if _, err := Open(tc.data, tc.keys); !errors.Is(err, ErrUntrusted) {
			t.Errorf("%s: %v", name, err)
		}
	}

	for _, junk := range []string{"", "{}", string(data) + "{}", `{"payload":"","key":"","signature":"","more":1}`} {
		if _, err := Open([]byte(junk), []ed25519.PublicKey{pub}); err == nil {
			t.Errorf("%q opened", junk)
		}
	}

	if p, err := ParseKey(base64.StdEncoding.EncodeToString(pub)); err != nil || !p.Equal(pub) {
		t.Errorf("key: %v", err)
	}

	if _, err := ParseKey("AAAA"); err == nil {
		t.Error("a short key")
	}
}

// TestCovers (M16.3): a manifest describes exactly its settings and scripts.
func TestCovers(t *testing.T) {
	m := sample()

	settings := m.Settings[0]
	if err := m.Covers(settings, map[string]string{"/s/a.lua": "d1"}); err != nil {
		t.Error(err)
	}

	if m.Covers(strings.Repeat("cd", 32), nil) == nil || m.Covers(settings, map[string]string{"/s/a.lua": "d2"}) == nil || m.Covers(settings, map[string]string{"/s/b.lua": ""}) == nil {
		t.Error("it covers what it does not describe")
	}
}

// TestSignRefuses (M16.3): a manifest that says too little is not signed.
func TestSignRefuses(t *testing.T) {
	_, key, _ := ed25519.GenerateKey(nil)

	for name, edit := range map[string]func(*Manifest){
		"sequence": func(m *Manifest) { m.Sequence = 0 }, "settings": func(m *Manifest) { m.Settings = nil },
		"digest": func(m *Manifest) { m.Settings = []string{"ab"} }, "expiry": func(m *Manifest) { m.Expires = m.Created },
	} {
		m := sample()
		edit(&m)

		if _, err := Sign(m, key); err == nil {
			t.Errorf("%s: signed", name)
		}
	}
}
