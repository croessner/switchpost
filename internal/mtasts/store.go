package mtasts

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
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
	// Save stores s unless a policy fetched later is stored, and returns
	// the policy stored afterwards: s, or the later one.
	Save(domain string, s Stored) (Stored, error)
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
// record. Writers take an exclusive lock on Dir/.lock, so a policy
// fetched earlier never replaces one fetched later. Expired records are
// reclaimed at open and, at most once a minute, when MaxEntries records
// are stored; a new domain is then not stored, as in the memory cache. File names are
// digests of the domain, never the domain.
type DirStore struct {
	Dir string
	// MaxEntries defaults to 100000.
	MaxEntries int
	// Now defaults to time.Now; it decides what has expired.
	Now func() time.Time

	mu        sync.Mutex
	reclaimed time.Time // this process's last reclaim
}

// OpenDirStore creates dir (mode 0700) if needed and reclaims expired
// records.
func OpenDirStore(dir string) (*DirStore, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("mtasts: state directory: %w", err)
	}

	d := &DirStore{Dir: dir}

	return d, d.locked(d.reclaim)
}

func (d *DirStore) path(domain string) string {
	sum := sha256.Sum256([]byte(domain))

	return filepath.Join(d.Dir, hex.EncodeToString(sum[:16])+".json")
}

// ErrFull reports a new domain not stored because the store holds
// MaxEntries records; the policy applies in memory only.
var ErrFull = errors.New("mtasts: policy state directory full")

// ErrCorrupt reports a stored record that cannot be used.
var ErrCorrupt = errors.New("mtasts: corrupt stored policy")

// Load reads the record of domain.
func (d *DirStore) Load(domain string) (Stored, bool, error) {
	path := d.path(domain)

	r, ok, err := readRecord(path)
	if err == nil && ok && r.Domain != domain {
		err = ErrCorrupt
	}

	switch {
	case errors.Is(err, ErrCorrupt) && d.stale(path):
		// Written longer than the longest max_age ago: it cannot hold a
		// policy in force.
		return Stored{}, false, nil
	case err != nil || !ok:
		return Stored{}, false, err
	}

	return r.stored(), true, nil
}

// stale reports whether the file at path was last written more than
// MaxAge ago. A record is written after its fetch, so a policy in it has
// expired by then.
func (d *DirStore) stale(path string) bool {
	fi, err := os.Stat(path)

	return err == nil && !d.now().Before(fi.ModTime().Add(MaxAge))
}

// readRecord reads at most maxRecordBytes of a record and checks it.
func readRecord(path string) (storedRecord, bool, error) {
	f, err := os.Open(path) //nolint:gosec // a digest name inside the configured state directory

	switch {
	case errors.Is(err, os.ErrNotExist):
		return storedRecord{}, false, nil
	case err != nil:
		return storedRecord{}, false, err
	}

	defer func() { _ = f.Close() }()

	b, err := io.ReadAll(io.LimitReader(f, maxRecordBytes+1))
	if err != nil {
		return storedRecord{}, false, err
	}

	r, ok := parseRecord(b)
	if !ok {
		return storedRecord{}, false, ErrCorrupt
	}

	return r, true, nil
}

func parseRecord(b []byte) (storedRecord, bool) {
	var r storedRecord
	if len(b) > maxRecordBytes || json.Unmarshal(b, &r) != nil || r.Version != storedVersion || !validStored(r) {
		return storedRecord{}, false
	}

	return r, true
}

// Encode is the record of a policy for another store; Decode reads it for the
// same domain and returns ErrCorrupt for anything it cannot use.
func Encode(domain string, s Stored) ([]byte, error) { return json.Marshal(newRecord(domain, s)) }

// Decode reads a record Encode made.
func Decode(domain string, b []byte) (Stored, error) {
	r, ok := parseRecord(b)
	if !ok || r.Domain != domain {
		return Stored{}, ErrCorrupt
	}

	return r.stored(), nil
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

// Save writes the record of domain atomically, unless the stored record
// was fetched later, and returns the record stored afterwards. A new
// domain is not stored while MaxEntries live records are.
func (d *DirStore) Save(domain string, s Stored) (Stored, error) {
	kept := s

	err := d.locked(func() error {
		path := d.path(domain)

		old, ok, err := readRecord(path)
		if err != nil && !errors.Is(err, ErrCorrupt) {
			return err
		}

		if ok && old.Domain == domain && old.Fetched.After(s.Fetched) {
			kept = old.stored()

			return nil
		}

		if !ok && err == nil {
			// A new domain; a corrupt record is already counted.
			if room, err := d.room(); err != nil || !room {
				return cmp.Or(err, ErrFull)
			}
		}

		return d.write(path, domain, s)
	})

	return kept, err
}

func (r storedRecord) stored() Stored {
	return Stored{
		Policy:  Policy{Mode: r.Mode, MX: r.MX, MaxAge: time.Duration(r.MaxAge) * time.Second, ID: r.ID, ageSet: true},
		Fetched: r.Fetched,
		Expires: r.Expires,
	}
}

// room reports whether a new domain fits and, if so, counts it; the
// lock is held. The count of records is shared by all processes in the
// file countName, rewritten under the lock; at the limit expired
// records are reclaimed at most once a minute per process.
func (d *DirStore) room() (bool, error) {
	n, err := d.readCount()
	if err != nil {
		return false, err
	}

	limit := d.limit()
	if n >= limit {
		if now := d.now(); now.Sub(d.reclaimed) < time.Minute {
			return false, nil
		}

		if err := d.reclaim(); err != nil {
			return false, err
		}

		if n, err = d.readCount(); err != nil || n >= limit {
			return false, err
		}
	}

	return true, d.writeCount(n + 1)
}

// countName is the file of the shared count of records.
const countName = ".mtasts-count"

// readCount reads the shared count, or counts the record files when it
// is missing or damaged.
func (d *DirStore) readCount() (int, error) {
	b, err := os.ReadFile(filepath.Join(d.Dir, countName))
	if err == nil {
		if n, err := strconv.Atoi(strings.TrimSpace(string(b))); err == nil && n >= 0 {
			return n, nil
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return 0, err
	}

	return d.count()
}

// writeCount replaces the shared count. A crash may leave it one short
// of the files; the next reclaim counts them again.
func (d *DirStore) writeCount(n int) error {
	tmp := filepath.Join(d.Dir, tempPrefix+"count")
	if err := os.WriteFile(tmp, []byte(strconv.Itoa(n)+"\n"), 0o600); err != nil {
		return err
	}

	return os.Rename(tmp, filepath.Join(d.Dir, countName))
}

// count counts the record files.
func (d *DirStore) count() (int, error) {
	names, err := os.ReadDir(d.Dir)
	if err != nil {
		return 0, err
	}

	n := 0

	for _, e := range names {
		if recordName(e.Name()) {
			n++
		}
	}

	return n, nil
}

func (d *DirStore) limit() int {
	if d.MaxEntries > 0 {
		return d.MaxEntries
	}

	return 100000
}

// recordName reports whether name is a record file: 32 lower-case hex
// digits and ".json".
func recordName(name string) bool {
	hexPart, ok := strings.CutSuffix(name, ".json")
	if !ok || len(hexPart) != 32 {
		return false
	}

	for _, c := range hexPart {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}

	return true
}

func newRecord(domain string, s Stored) storedRecord {
	return storedRecord{
		Version: storedVersion, Domain: domain, Mode: s.Policy.Mode, MX: s.Policy.MX,
		MaxAge: int64(s.Policy.MaxAge / time.Second), ID: s.Policy.ID, Fetched: s.Fetched.UTC(), Expires: s.Expires.UTC(),
	}
}

func (d *DirStore) write(path, domain string, s Stored) error {
	b, err := Encode(domain, s)
	if err != nil {
		return err
	}

	f, err := os.CreateTemp(d.Dir, tempPrefix+"*")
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

	if err := os.Rename(tmp, path); err != nil {
		return err
	}

	return syncDir(d.Dir)
}

// tempPrefix starts the store's temporary files.
const tempPrefix = ".mtasts-tmp-"

// reclaim removes expired records, unusable ones that are stale and left-over temporary
// files of the store, never another file, and counts the live records;
// the lock is held.
func (d *DirStore) reclaim() error {
	names, err := os.ReadDir(d.Dir)
	if err != nil {
		return err
	}

	now, live := d.now(), 0

	for _, n := range names {
		name := n.Name()
		path := filepath.Join(d.Dir, name)

		switch {
		case strings.HasPrefix(name, tempPrefix):
			_ = os.Remove(path)
		case recordName(name):
			if d.reclaimable(path, now) && os.Remove(path) == nil {
				continue
			}

			live++
		}
	}

	d.reclaimed = now

	return d.writeCount(live)
}

// reclaimable reports whether the record file at path holds no policy
// in force: an intact record of its own domain that has expired, or an
// unusable one (corrupt, or of another domain) that is stale. A file
// that cannot be read stays.
func (d *DirStore) reclaimable(path string, now time.Time) bool {
	r, ok, err := readRecord(path)

	switch {
	case ok && d.path(r.Domain) == path:
		return !now.Before(r.Expires)
	case ok || errors.Is(err, ErrCorrupt):
		return d.stale(path)
	}

	return false
}

// locked runs fn under the process mutex and the directory lock.
func (d *DirStore) locked(fn func() error) error {
	d.mu.Lock()
	defer d.mu.Unlock()

	l, err := os.OpenFile(filepath.Join(d.Dir, ".lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}

	defer func() { _ = l.Close() }()

	if err := syscall.Flock(int(l.Fd()), syscall.LOCK_EX); err != nil {
		return err
	}

	defer func() { _ = syscall.Flock(int(l.Fd()), syscall.LOCK_UN) }()

	return fn()
}

func (d *DirStore) now() time.Time {
	if d.Now != nil {
		return d.Now()
	}

	return time.Now()
}

func syncDir(dir string) error {
	f, err := os.Open(dir) //nolint:gosec // the configured state directory
	if err != nil {
		return err
	}

	defer func() { _ = f.Close() }()

	return f.Sync()
}
