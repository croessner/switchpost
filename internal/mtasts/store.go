package mtasts

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"time"
)

// Store keeps the policies in force across restarts and processes
// (RFC 8461 §5.1: a sender caches a policy until max_age; ARCHITECTURE
// release gate 18). Only valid, fetched policies are stored; a failed
// fetch never touches a stored one.
type Store interface {
	// Load returns the stored policy of domain; ok is false when none is
	// stored. An error means the record exists but cannot be used.
	Load(domain string) (s Stored, ok bool, err error)
	Save(domain string, s Stored) error
}

// Stored is a policy with the times that bound it.
type Stored struct {
	Policy  Policy
	Fetched time.Time
	Expires time.Time
}

// storedVersion is the record format; a record of another version is
// treated as corrupt, so it is fetched again rather than misread.
const storedVersion = 1

type storedRecord struct {
	Version int       `json:"v"`
	Domain  string    `json:"domain"`
	Mode    string    `json:"mode"`
	MX      []string  `json:"mx"`
	MaxAge  int64     `json:"max_age"`
	ID      string    `json:"id"`
	Fetched time.Time `json:"fetched"`
	Expires time.Time `json:"expires"`
}

// maxRecordBytes bounds a stored record; a policy is at most 64 KiB.
const maxRecordBytes = 128 << 10

// DirStore keeps one file per policy domain in Dir, written atomically
// (temporary file, fsync, rename, directory fsync), so processes of one
// instance on one host share it and a crash leaves the old or the new
// record. File names are digests of the domain, never the domain.
type DirStore struct {
	Dir string
}

// OpenDirStore creates dir (mode 0700) if needed.
func OpenDirStore(dir string) (*DirStore, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("mtasts: state directory: %w", err)
	}

	return &DirStore{Dir: dir}, nil
}

func (d *DirStore) path(domain string) string {
	sum := sha256.Sum256([]byte(domain))

	return filepath.Join(d.Dir, hex.EncodeToString(sum[:16])+".json")
}

// ErrCorrupt reports a stored record that cannot be used.
var ErrCorrupt = errors.New("mtasts: corrupt stored policy")

// Load reads the record of domain.
func (d *DirStore) Load(domain string) (Stored, bool, error) {
	b, err := os.ReadFile(d.path(domain))

	switch {
	case errors.Is(err, os.ErrNotExist):
		return Stored{}, false, nil
	case err != nil:
		return Stored{}, false, err
	case len(b) > maxRecordBytes:
		return Stored{}, false, ErrCorrupt
	}

	var r storedRecord
	if err := json.Unmarshal(b, &r); err != nil || r.Version != storedVersion || r.Domain != domain || !validStored(r) {
		return Stored{}, false, ErrCorrupt
	}

	return Stored{
		Policy:  Policy{Mode: r.Mode, MX: r.MX, MaxAge: time.Duration(r.MaxAge) * time.Second, ID: r.ID, ageSet: true},
		Fetched: r.Fetched,
		Expires: r.Expires,
	}, true, nil
}

// validStored checks a record as Parse would check its policy, and that
// its expiry is max_age after its fetch.
func validStored(r storedRecord) bool {
	if !slices.Contains([]string{ModeEnforce, ModeTesting, ModeNone}, r.Mode) || r.MaxAge < 0 || time.Duration(r.MaxAge)*time.Second > MaxAge || !validID(r.ID) {
		return false
	}

	if r.Mode != ModeNone && len(r.MX) == 0 {
		return false
	}

	for _, p := range r.MX {
		if !validPattern(p) {
			return false
		}
	}

	return r.Expires.Equal(r.Fetched.Add(time.Duration(r.MaxAge) * time.Second))
}

// Save writes the record of domain atomically.
func (d *DirStore) Save(domain string, s Stored) error {
	b, err := json.Marshal(storedRecord{
		Version: storedVersion, Domain: domain, Mode: s.Policy.Mode, MX: s.Policy.MX,
		MaxAge: int64(s.Policy.MaxAge / time.Second), ID: s.Policy.ID, Fetched: s.Fetched.UTC(), Expires: s.Expires.UTC(),
	})
	if err != nil {
		return err
	}

	f, err := os.CreateTemp(d.Dir, ".tmp-*")
	if err != nil {
		return err
	}

	tmp := f.Name()

	defer func() { _ = os.Remove(tmp) }()

	if _, err := f.Write(b); err != nil {
		_ = f.Close()

		return err
	}

	if err := f.Sync(); err != nil {
		_ = f.Close()

		return err
	}

	if err := f.Close(); err != nil {
		return err
	}

	if err := os.Rename(tmp, d.path(domain)); err != nil {
		return err
	}

	dir, err := os.Open(d.Dir)
	if err != nil {
		return err
	}

	defer func() { _ = dir.Close() }()

	return dir.Sync()
}
