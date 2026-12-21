package mtasts

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestStoreRestart (release gate 18): a policy in force survives a
// restart and a move to another process sharing the directory while its
// host is offline, keeps its original expiry and refresh time, and then
// lapses; a failed fetch never touches the stored policy.
func TestStoreRestart(t *testing.T) {
	dir := t.TempDir()
	now := time.Now().UTC().Truncate(time.Second)
	src := &fakeSource{txt: []string{"v=STSv1; id=one"}, policy: Policy{Mode: ModeEnforce, MX: []string{"mx.example.test", "*.mx.example.test"}, MaxAge: time.Hour}}

	open := func() *Cache {
		st, err := OpenDirStore(dir)
		if err != nil {
			t.Fatal(err)
		}

		// The store reclaims expired records by its own clock.
		st.Now = func() time.Time { return now }

		return &Cache{Source: src, Now: func() time.Time { return now }, Store: st, StoreError: func(_ string, err error) { t.Errorf("store: %v", err) }}
	}

	if r := open().Lookup(t.Context(), "example.test"); !r.Found || src.fetches != 1 {
		t.Fatalf("first: %+v", r)
	}

	// Restart with the policy host offline and a new id announced.
	now = now.Add(20 * time.Minute)
	src.txt, src.fetchErr = []string{"v=STSv1; id=two"}, errors.New("offline")

	c := open()
	if r := c.Lookup(t.Context(), "Example.test"); !r.Found || r.Policy.ID != "one" || r.Policy.Mode != ModeEnforce || len(r.Policy.MX) != 2 || !Matches(r.Policy.MX[1], "a.mx.example.test") {
		t.Fatalf("after a restart: %+v", r)
	}

	// The same id below half the lifetime is not fetched again.
	src.txt, src.fetchErr = []string{"v=STSv1; id=one"}, nil
	fetches := src.fetches

	if r := open().Lookup(t.Context(), "example.test"); !r.Found || src.fetches != fetches {
		t.Fatalf("restart, same id: %+v fetches %d", r, src.fetches-fetches)
	}

	// The original expiry holds: offline after the hour, nothing applies.
	now = now.Add(41 * time.Minute)
	src.txt, src.fetchErr = []string{"v=STSv1; id=two"}, errors.New("offline")

	if r := open().Lookup(t.Context(), "example.test"); r.Found {
		t.Fatalf("past max_age: %+v", r)
	}
}

// TestStoreCorrupt: a damaged record affects its own domain only; it is
// reported and replaced by the next fetched policy.
func TestStoreCorrupt(t *testing.T) {
	dir := t.TempDir()
	now := time.Now().UTC().Truncate(time.Second)
	src := &fakeSource{txt: []string{"v=STSv1; id=one"}, policy: Policy{Mode: ModeEnforce, MX: []string{"mx.example.test"}, MaxAge: time.Hour}}
	st, _ := OpenDirStore(dir)

	var reported []string

	c := &Cache{Source: src, Now: func() time.Time { return now }, Store: st, StoreError: func(d string, _ error) { reported = append(reported, d) }}
	c.Lookup(t.Context(), "a.test")
	c.Lookup(t.Context(), "b.test")

	if err := os.WriteFile(st.path("a.test"), []byte(`{"v":1,"domain":"a.test","mode":"enforce"`), 0o600); err != nil {
		t.Fatal(err)
	}

	// A record whose expiry was moved is refused too.
	rec, _ := os.ReadFile(st.path("b.test"))
	if err := os.WriteFile(st.path("c.test"), rec, 0o600); err != nil {
		t.Fatal(err)
	}

	src.fetchErr = errors.New("offline")
	c = &Cache{Source: src, Now: func() time.Time { return now }, Store: st, StoreError: func(d string, _ error) { reported = append(reported, d) }}

	unknown(t, c, "a.test")

	if r := c.Lookup(t.Context(), "b.test"); !r.Found {
		t.Fatalf("intact record lost: %+v", r)
	}

	unknown(t, c, "c.test")

	// A record whose expiry no longer follows its max_age is refused.
	moveExpiry(t, st, "b.test", rec)

	unknown(t, &Cache{Source: src, Now: func() time.Time { return now }, Store: st, StoreError: func(d string, _ error) { reported = append(reported, d) }}, "b.test")

	if len(reported) != 3 || reported[0] != "a.test" || reported[1] != "c.test" || reported[2] != "b.test" {
		t.Fatalf("reported %v", reported)
	}

	now = now.Add(6 * time.Minute)
	src.fetchErr = nil

	if r := c.Lookup(t.Context(), "a.test"); !r.Found {
		t.Fatalf("not fetched again: %+v", r)
	}

	if s, ok, err := st.Load("a.test"); !ok || err != nil || !s.Expires.Equal(now.Add(time.Hour)) {
		t.Fatalf("not replaced: %+v %v %v", s, ok, err)
	}
}

// moveExpiry writes rec, the record of domain, with its expiry a year
// later.
func moveExpiry(t *testing.T, st *DirStore, domain string, rec []byte) {
	t.Helper()

	var r storedRecord
	if err := json.Unmarshal(rec, &r); err != nil {
		t.Fatal(err)
	}

	old, _ := json.Marshal(r.Expires)
	later, _ := json.Marshal(r.Expires.AddDate(1, 0, 0))

	moved := bytes.Replace(rec, append([]byte(`"expires":`), old...), append([]byte(`"expires":`), later...), 1)
	if bytes.Equal(moved, rec) {
		t.Fatalf("record layout changed: %s", rec)
	}

	if err := os.WriteFile(st.path(domain), moved, 0o600); err != nil {
		t.Fatal(err)
	}
}

// unknown checks that a lookup of domain neither uses nor dismisses its
// unusable record.
func unknown(t *testing.T, c *Cache, domain string) {
	t.Helper()

	if r := c.Lookup(t.Context(), domain); r.Found || !r.StateUnknown {
		t.Fatalf("%s: unusable record used or taken as absent: %+v", domain, r)
	}
}

// TestStoreProfiles: separate directories per resolver profile share
// nothing, and no file name reveals a domain.
func TestStoreProfiles(t *testing.T) {
	root := t.TempDir()
	now := time.Now().UTC().Truncate(time.Second)
	src := &fakeSource{txt: []string{"v=STSv1; id=one"}, policy: Policy{Mode: ModeEnforce, MX: []string{"mx.example.test"}, MaxAge: time.Hour}}
	a, _ := OpenDirStore(filepath.Join(root, "public"))
	b, _ := OpenDirStore(filepath.Join(root, "split"))

	(&Cache{Source: src, Now: func() time.Time { return now }, Store: a}).Lookup(t.Context(), "example.test")

	if _, ok, _ := b.Load("example.test"); ok {
		t.Fatal("policy visible in another profile")
	}

	names, _ := filepath.Glob(filepath.Join(root, "public", "*.json"))
	for _, n := range names {
		if filepath.Base(n) == "example.test" || len(filepath.Base(n)) != 37 {
			t.Fatalf("file name %s", filepath.Base(n))
		}
	}
}

// TestStoreShared: two caches active at once share the store. A newer
// policy one of them fetched replaces the other's older one when the
// other cannot refresh; a policy fetched earlier but published later
// never replaces it on disk.
func TestStoreShared(t *testing.T) {
	dir := t.TempDir()
	now := time.Now().UTC().Truncate(time.Second)
	clock := func() time.Time { return now }
	st, _ := OpenDirStore(dir)
	srcA := &fakeSource{txt: []string{"v=STSv1; id=one"}, policy: Policy{Mode: ModeTesting, MX: []string{"mx.example.test"}, MaxAge: 2 * time.Hour}}
	srcB := &fakeSource{txt: []string{"v=STSv1; id=one"}, policy: srcA.policy}
	a := &Cache{Source: srcA, Now: clock, Store: st}
	b := &Cache{Source: srcB, Now: clock, Store: st}

	a.Lookup(t.Context(), "example.test")
	b.Lookup(t.Context(), "example.test")

	// B fetches the successor in enforce mode.
	now = now.Add(10 * time.Minute)
	srcB.txt, srcB.policy = []string{"v=STSv1; id=two"}, Policy{Mode: ModeEnforce, MX: []string{"mx.example.test"}, MaxAge: 2 * time.Hour}

	if r := b.Lookup(t.Context(), "example.test"); r.Policy.Mode != ModeEnforce {
		t.Fatalf("b: %+v", r)
	}

	// A sees the new id but cannot fetch: it takes B's newer policy.
	srcA.txt, srcA.fetchErr = []string{"v=STSv1; id=two"}, errors.New("offline")

	if r := a.Lookup(t.Context(), "example.test"); !r.Found || r.Policy.Mode != ModeEnforce || r.Policy.ID != "two" {
		t.Fatalf("a after b's refresh: %+v", r)
	}

	// A fetch that started before B's but completes later is not stored.
	old := Stored{Policy: Policy{Mode: ModeTesting, MX: []string{"mx.example.test"}, MaxAge: 2 * time.Hour, ID: "one"}, Fetched: now.Add(-5 * time.Minute)}
	old.Expires = old.Fetched.Add(2 * time.Hour)

	if kept, err := st.Save("example.test", old); err != nil || kept.Policy.ID != "two" {
		t.Fatalf("save of a stale policy returned %+v, %v", kept, err)
	}

	if s, _, _ := st.Load("example.test"); s.Policy.ID != "two" {
		t.Fatalf("stale publication replaced the newer policy: %+v", s)
	}
}

// TestStoreReclaim: expired, corrupt and oversized records leave the
// directory, live ones stay, and a full store keeps known domains while
// it refuses new ones.
func TestStoreReclaim(t *testing.T) {
	dir := t.TempDir()
	now := time.Now().UTC().Truncate(time.Second)
	st, _ := OpenDirStore(dir)
	st.Now, st.MaxEntries = func() time.Time { return now }, 2

	put := func(domain string, age time.Duration) {
		t.Helper()

		s := Stored{Policy: Policy{Mode: ModeEnforce, MX: []string{"mx.example.test"}, MaxAge: age, ID: "one"}, Fetched: now}
		s.Expires = now.Add(age)

		if _, err := st.Save(domain, s); err != nil && !errors.Is(err, ErrFull) {
			t.Fatal(err)
		}
	}

	put("short.test", time.Minute)
	put("long.test", time.Hour)

	if err := os.WriteFile(st.path("big.test"), make([]byte, maxRecordBytes+10), 0o600); err != nil {
		t.Fatal(err)
	}

	foreign := []string{"settings.json", ".tmp-other", strings.Repeat("A", 32) + ".json"}
	writeFiles(t, dir, foreign)

	if _, _, err := st.Load("big.test"); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("oversized record: %v", err)
	}

	// A corrupt record written longer than the longest max_age ago cannot
	// hold a policy in force: it reads as absent and is reclaimed.
	old := now.Add(-MaxAge - time.Hour)
	if err := os.WriteFile(st.path("old.test"), []byte("{"), 0o600); err != nil || os.Chtimes(st.path("old.test"), old, old) != nil {
		t.Fatal(err)
	}

	if _, ok, err := st.Load("old.test"); ok || err != nil {
		t.Fatalf("stale corrupt record: %v %v", ok, err)
	}

	now = now.Add(2 * time.Minute)

	if err := st.locked(st.reclaim); err != nil {
		t.Fatal(err)
	}

	for d, want := range map[string]bool{"short.test": false, "long.test": true, "big.test": true, "old.test": false} {
		if _, err := os.Stat(st.path(d)); (err == nil) != want {
			t.Errorf("%s kept %v, want %v", d, err == nil, want)
		}
	}

	for _, name := range foreign {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Errorf("reclaim removed a file the store does not own: %s", name)
		}
	}
}

func writeFiles(t *testing.T, dir string, names []string) {
	t.Helper()

	for _, name := range names {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// TestStoreFull: a full store keeps known domains up to date and
// refuses new ones until its records expire.
func TestStoreFull(t *testing.T) {
	dir := t.TempDir()
	now := time.Now().UTC().Truncate(time.Second)
	st, _ := OpenDirStore(dir)
	st.Now, st.MaxEntries = func() time.Time { return now }, 2

	put := func(domain string, age time.Duration) error {
		s := Stored{Policy: Policy{Mode: ModeEnforce, MX: []string{"mx.example.test"}, MaxAge: age, ID: "one"}, Fetched: now}
		s.Expires = now.Add(age)
		_, err := st.Save(domain, s)

		return err
	}

	for _, d := range []string{"long.test", "second.test"} {
		if err := put(d, time.Hour); err != nil {
			t.Fatal(err)
		}
	}

	if err := put("third.test", time.Hour); !errors.Is(err, ErrFull) {
		t.Fatalf("a new domain in a full store: %v", err)
	}

	if err := put("long.test", 2*time.Hour); err != nil {
		t.Fatalf("a known domain in a full store: %v", err)
	}

	if s, ok, _ := st.Load("long.test"); !ok || s.Policy.MaxAge != 2*time.Hour {
		t.Errorf("a known domain was not updated in a full store: %+v", s)
	}

	// Once the stored policies expire, new domains fit again.
	now = now.Add(3 * time.Hour)

	if err := put("fourth.test", time.Hour); err != nil {
		t.Errorf("a full store did not take a new domain after its records expired: %v", err)
	}
}

// TestStoreUnreadable: a read error other than a corrupt record leaves
// the policy unknown, not absent, unless a fetch finds one.
func TestStoreUnreadable(t *testing.T) {
	src := &fakeSource{txtErr: errors.New("timeout")}
	c := &Cache{Source: src, Store: failStore{}}

	if r := c.Lookup(t.Context(), "example.test"); r.Found || !r.StateUnknown || r.Err == nil {
		t.Fatalf("unreadable: %+v", r)
	}

	src.txtErr, src.txt = nil, []string{"v=STSv1; id=one"}
	src.policy = Policy{Mode: ModeEnforce, MX: []string{"mx.example.test"}, MaxAge: time.Hour}

	if r := c.Lookup(t.Context(), "example.test"); !r.Found || r.StateUnknown {
		t.Fatalf("fetched: %+v", r)
	}
}

type failStore struct{}

func (failStore) Load(string) (Stored, bool, error) {
	return Stored{}, false, errors.New("permission denied")
}
func (failStore) Save(_ string, s Stored) (Stored, error) { return s, nil }

// hookSource runs during before it answers a fetch.
type hookSource struct {
	fakeSource

	during func()
}

func (h *hookSource) FetchPolicy(ctx context.Context, domain string) (Policy, error) {
	if h.during != nil {
		h.during()
	}

	return h.fakeSource.FetchPolicy(ctx, domain)
}

// TestStoreRace: a lookup whose fetch completes after another process
// stored a policy it fetched later answers with that later policy, in
// memory too.
func TestStoreRace(t *testing.T) {
	st, _ := OpenDirStore(t.TempDir())
	now := time.Now().UTC().Truncate(time.Second)
	enforce := Policy{Mode: ModeEnforce, MX: []string{"mx.example.test"}, MaxAge: time.Hour}
	b := &Cache{Source: &fakeSource{txt: []string{"v=STSv1; id=two"}, policy: enforce}, Now: func() time.Time { return now }, Store: st}
	slow := &hookSource{fakeSource: fakeSource{txt: []string{"v=STSv1; id=one"}, policy: Policy{Mode: ModeTesting, MX: []string{"mx.example.test"}, MaxAge: time.Hour}}}
	a := &Cache{Source: slow, Now: func() time.Time { return now }, Store: st}

	slow.during = func() {
		now = now.Add(time.Second)

		b.Lookup(t.Context(), "example.test")
	}

	if r := a.Lookup(t.Context(), "example.test"); r.Policy.Mode != ModeEnforce || r.Policy.ID != "two" {
		t.Fatalf("a answered %+v", r)
	}

	slow.during = nil

	if e := a.get("example.test", now); e.p.ID != "two" {
		t.Fatalf("a keeps %+v", e.p)
	}
}

// flipStore fails reads once broken is set.
type flipStore struct {
	*DirStore

	broken bool
}

func (f *flipStore) Load(domain string) (Stored, bool, error) {
	if f.broken {
		return Stored{}, false, errors.New("input/output error")
	}

	return f.DirStore.Load(domain)
}

// TestStoreUnreadableBackoff: a policy that expires during the backoff
// after a failed fetch leaves the state unknown when the store cannot be
// read.
func TestStoreUnreadableBackoff(t *testing.T) {
	dir, _ := OpenDirStore(t.TempDir())
	st := &flipStore{DirStore: dir}
	now := time.Now().UTC().Truncate(time.Second)
	src := &fakeSource{txt: []string{"v=STSv1; id=one"}, policy: Policy{Mode: ModeEnforce, MX: []string{"mx.example.test"}, MaxAge: 10 * time.Minute}}
	c := &Cache{Source: src, Now: func() time.Time { return now }, Store: st, FailureBackoff: time.Hour}

	c.Lookup(t.Context(), "example.test")

	now = now.Add(9 * time.Minute)
	src.txt, src.fetchErr = []string{"v=STSv1; id=two"}, errors.New("offline")

	c.Lookup(t.Context(), "example.test")

	now = now.Add(2 * time.Minute)
	st.broken = true

	if r := c.Lookup(t.Context(), "example.test"); r.Found || !r.StateUnknown {
		t.Fatalf("expired during backoff: %+v", r)
	}
}

// TestStoreSharedLimit: two stores opened on one directory, as two
// processes, share its limit.
func TestStoreSharedLimit(t *testing.T) {
	dir := t.TempDir()
	now := time.Now().UTC().Truncate(time.Second)
	one, _ := OpenDirStore(dir)
	two, _ := OpenDirStore(dir)

	for _, st := range []*DirStore{one, two} {
		st.Now, st.MaxEntries = func() time.Time { return now }, 3
	}

	for i, st := range []*DirStore{one, two, one, two, one, two} {
		s := Stored{Policy: Policy{Mode: ModeEnforce, MX: []string{"mx.example.test"}, MaxAge: time.Hour, ID: "one"}, Fetched: now, Expires: now.Add(time.Hour)}
		if _, err := st.Save(fmt.Sprintf("d%d.test", i), s); err != nil && !errors.Is(err, ErrFull) {
			t.Fatal(err)
		}
	}

	if n, _ := one.count(); n != 3 {
		t.Fatalf("%d records stored under a shared limit of 3", n)
	}
}

// TestPutOrder: within one process an entry fetched earlier never
// replaces one fetched later; a failure recorded meanwhile stays with
// the later policy.
func TestPutOrder(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	c := &Cache{Now: func() time.Time { return now }}
	later := entry{p: Policy{Mode: ModeEnforce, ID: "two"}, valid: true, fetched: now, expires: now.Add(time.Hour)}
	earlier := entry{p: Policy{Mode: ModeTesting, ID: "one"}, valid: true, fetched: now.Add(-time.Minute), expires: now.Add(time.Hour)}

	c.put("example.test", later)
	c.put("example.test", earlier)

	if e := c.get("example.test", now); e.p.ID != "two" {
		t.Fatalf("earlier fetch replaced the later one: %+v", e.p)
	}

	c.put("example.test", entry{failedID: "three", retry: now.Add(time.Minute)})

	if e := c.get("example.test", now); e.p.ID != "two" || e.failedID != "three" {
		t.Fatalf("failure state: %+v", e)
	}
}

// TestStoreReclaimUnusable: reclaim keeps a recent unusable record,
// counts it against the limit, and does not trust the expiry of a record
// filed under another domain's name.
func TestStoreReclaimUnusable(t *testing.T) {
	dir := t.TempDir()
	now := time.Now().UTC().Truncate(time.Second)
	st, _ := OpenDirStore(dir)
	st.Now, st.MaxEntries = func() time.Time { return now }, 3

	s := Stored{Policy: Policy{Mode: ModeEnforce, MX: []string{"mx.example.test"}, MaxAge: time.Minute, ID: "one"}, Fetched: now, Expires: now.Add(time.Minute)}
	if _, err := st.Save("valid.test", s); err != nil {
		t.Fatal(err)
	}

	// An expired record of valid.test filed as foreign.test, and a
	// corrupt record; both written just now.
	rec, _ := os.ReadFile(st.path("valid.test"))
	if err := os.WriteFile(st.path("foreign.test"), rec, 0o600); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(st.path("corrupt.test"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}

	now = now.Add(2 * time.Minute)

	reopened, err := OpenDirStore(dir)
	if err != nil {
		t.Fatal(err)
	}

	reopened.Now, reopened.MaxEntries = st.Now, 2

	if err := reopened.locked(reopened.reclaim); err != nil {
		t.Fatal(err)
	}

	for d, want := range map[string]bool{"valid.test": false, "foreign.test": true, "corrupt.test": true} {
		if _, err := os.Stat(st.path(d)); (err == nil) != want {
			t.Errorf("%s kept %v, want %v", d, err == nil, want)
		}
	}

	if _, err := reopened.Save("new.test", s); !errors.Is(err, ErrFull) {
		t.Fatalf("retained unusable records not counted: %v", err)
	}
}
