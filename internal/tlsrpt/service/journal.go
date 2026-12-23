// Package service is the TLS reporting service (switchpost-tlsrpt, M3.4
// WP-7b, ARCHITECTURE "Separate TLS-RPT service"). It accepts the
// partial aggregates of the organizations' delivery processes over mutual
// TLS, stores the deduplication record and the counter update together
// before acknowledging, merges them per policy domain and UTC day, and
// after a follow-up for late batches fixes and sends each day's report
// (RFC 8460). The mail path never waits for it.
package service

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/croessner/switchpost/internal/tlsrpt"
)

// Report delivery states of a policy domain and day.
const (
	StatusPending   = "pending"   // fixed, not yet delivered
	StatusDelivered = "delivered" // an endpoint accepted the report
	StatusNoRecord  = "no_record" // the domain publishes no usable TLSRPT record
	StatusNoHTTPS   = "no_https"  // no target of an admitted kind
	StatusFailed    = "failed"    // the retry window ended
)

// Accept results.
const (
	Accepted  = "accepted"
	Duplicate = "duplicate"
	Conflict  = "conflict"
)

type record struct {
	T        string        `json:"t"`
	ID       string        `json:"id,omitempty"`
	Sum      string        `json:"sum,omitempty"`
	At       time.Time     `json:"at,omitzero"`
	Batch    *tlsrpt.Batch `json:"batch,omitempty"`
	Day      string        `json:"day,omitempty"`
	Domain   string        `json:"domain,omitempty"`
	ReportID string        `json:"report_id,omitempty"`
	Status   string        `json:"status,omitempty"`
	Next     time.Time     `json:"next,omitzero"`
	// Delivered lists the targets that accepted the report in this
	// attempt.
	Delivered []string `json:"delivered,omitempty"`
}

// Store is the durable state of one organization's reports.
type Store interface {
	// Accept stores a batch once per ID before it returns; late counts its
	// sessions for days already fixed.
	Accept(ctx context.Context, b tlsrpt.Batch) (res string, late int64, err error)
	// Fix makes the reports final of every day that ended at least followUp
	// ago.
	Fix(ctx context.Context, followUp time.Duration, reportID func(day, domain string) string) error
	// Next claims a report that was due at asOf. It is the caller's alone
	// until it records an outcome or claimTime has passed; false means that
	// nothing is left.
	Next(ctx context.Context, asOf time.Time) (Day, bool, error)
	// Record stores the outcome of one attempt for the report's claim, or
	// returns ErrClaimLost and changes nothing when another one took over.
	Record(ctx context.Context, d Day, status string, next time.Time, delivered []string) error
	// Compact drops what is older than the retention and has been reported.
	Compact(ctx context.Context) error
	Close() error
}

// claimTime is how long a report belongs to the worker that claimed it. An
// attempt takes attemptTime at most, and submissionReply more for the mail
// server's last answer.
const (
	claimTime       = 30 * time.Minute
	attemptTime     = 10 * time.Minute
	submissionReply = 2 * time.Minute
)

// ErrClaimLost reports an outcome that came after the claim had ended and
// another worker had the report.
var ErrClaimLost = errors.New("tlsrpt: another worker has the report")

// ErrUnavailable wraps the failures of a shared database: they pass, and the
// service goes on.
var ErrUnavailable = errors.New("tlsrpt: the report database is not usable")

// Day is the state of one policy domain on one UTC day.
type Day struct {
	Day, Domain string
	Policies    map[string]*tlsrpt.PolicyCount
	// Fixed: the report content is final; later batches count as late.
	Fixed    bool
	ReportID string
	Status   string
	First    time.Time
	Attempts int
	Next     time.Time
	// Delivered holds the report targets that accepted the report; a
	// retry goes only to the others.
	Delivered map[string]bool

	// claim names the worker's claim and claimed when it ends.
	claim   string
	claimed time.Time
}

// ended reports a day with nothing left to do.
func (d *Day) ended() bool { return d.Fixed && d.Status != StatusPending }

type dayKey struct{ day, domain string }

// Journal is the durable state of one organization: an append-only file
// of JSON records, synced before Accept returns, owned exclusively
// through a lock file. It is rewritten without expired days at open.
type Journal struct {
	dir       string
	retention time.Duration
	now       func() time.Time

	mu   sync.Mutex
	lock *os.File
	f    *os.File
	seen map[string]string // batch ID -> content sum
	days map[dayKey]*Day
	late int64
	lost int64
	// broken: a write or sync failed, so the file's state is unknown;
	// the journal takes no more records until it is reopened.
	broken error
	// compacted is the UTC day of the last compaction.
	compacted string
	// Torn counts the torn last lines dropped at the last replay.
	Torn int
	// lastLate holds the late sessions of the batch just applied.
	lastLate int64
}

const journalName = "journal.jsonl"

// OpenJournal opens or creates the journal in dir, replays it and drops
// the days older than retention.
func OpenJournal(dir string, retention time.Duration, now func() time.Time) (*Journal, error) {
	if now == nil {
		now = time.Now
	}

	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, err
	}

	lock, err := lockDir(dir)
	if err != nil {
		return nil, err
	}

	j := &Journal{dir: dir, retention: retention, now: now, lock: lock, seen: map[string]string{}, days: map[dayKey]*Day{}}

	kept, err := j.replay()
	if err == nil {
		err = j.rewrite(kept)
	}

	if err != nil {
		_ = lock.Close()

		return nil, err
	}

	j.compacted = now().UTC().Format(time.DateOnly)

	return j, nil
}

// lockDir makes this process the owner of a directory until the file closes.
func lockDir(dir string) (*os.File, error) {
	lock, err := os.OpenFile(filepath.Join(dir, "lock"), os.O_CREATE|os.O_RDWR, 0o600) //nolint:gosec // a configured directory
	if err != nil {
		return nil, err
	}

	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = lock.Close()

		return nil, fmt.Errorf("tlsrpt: directory %s is owned by another process: %w", dir, err)
	}

	return lock, nil
}

// Compact rewrites the journal without the days beyond the retention,
// once per UTC day; the counters keep their totals.
func (j *Journal) Compact(context.Context) error {
	j.mu.Lock()
	defer j.mu.Unlock()

	today := j.now().UTC().Format(time.DateOnly)
	if j.broken != nil || j.compacted == today {
		return j.broken
	}

	late, lost := j.late, j.lost

	if err := j.f.Close(); err != nil {
		j.broken = err

		return err
	}

	before := j.days

	kept, err := j.replay()
	if err == nil {
		err = j.rewrite(kept)
	}

	// Claims live in memory only.
	for k, d := range j.days {
		if old := before[k]; old != nil {
			d.claim, d.claimed = old.claim, old.claimed
		}
	}

	if err != nil {
		j.broken = fmt.Errorf("tlsrpt: journal compaction failed, reopen required: %w", err)

		return j.broken
	}

	j.late, j.lost, j.compacted = late, lost, today

	return nil
}

// Close releases the journal.
func (j *Journal) Close() error {
	j.mu.Lock()
	defer j.mu.Unlock()

	err := j.f.Close()
	_ = j.lock.Close()

	return err
}

func (j *Journal) cutoff() string {
	return j.now().UTC().Add(-j.retention).Format(time.DateOnly)
}

// replay applies the records of retained days and returns them. A day beyond
// the retention stays whole while one of its reports is still open: without
// its other records a reported domain would look unreported.
func (j *Journal) replay() ([]record, error) {
	all, err := j.read()
	if err != nil {
		return nil, err
	}

	j.applyAll(all)

	cut, open := j.cutoff(), map[string]bool{}

	for k, d := range j.days {
		if !d.ended() {
			open[k.day] = true
		}
	}

	kept := slices.DeleteFunc(all, func(r record) bool { return recordDay(r) < cut && !open[recordDay(r)] })
	j.applyAll(kept)

	return kept, nil
}

func (j *Journal) applyAll(rs []record) {
	j.seen, j.days = map[string]string{}, map[dayKey]*Day{}
	j.late, j.lost = 0, 0

	for _, r := range rs {
		j.apply(r)
	}
}

func (j *Journal) read() ([]record, error) {
	f, err := os.Open(filepath.Join(j.dir, journalName))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}

	if err != nil {
		return nil, err
	}

	defer func() { _ = f.Close() }()

	var all []record

	rd := bufio.NewReaderSize(f, 64<<10)

	for n := 1; ; n++ {
		line, err := rd.ReadBytes('\n')
		if errors.Is(err, io.EOF) {
			// A last line without its newline is a write torn by a
			// crash before the sync, never acknowledged; a complete line that does not parse is corruption.
			if len(line) > 0 {
				j.Torn++
			}

			return all, nil
		}

		if err != nil {
			return nil, err
		}

		var r record
		if err := json.Unmarshal(line, &r); err != nil {
			return nil, fmt.Errorf("tlsrpt: journal line %d: %w", n, err)
		}

		all = append(all, r)
	}
}

func recordDay(r record) string {
	if r.Batch != nil {
		return r.Batch.Day
	}

	return r.Day
}

// rewrite replaces the journal by the kept records atomically.
func (j *Journal) rewrite(kept []record) error {
	tmp := filepath.Join(j.dir, journalName+".tmp")

	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600) //nolint:gosec // configured journal directory
	if err != nil {
		return err
	}

	w := bufio.NewWriter(f)
	enc := json.NewEncoder(w)

	for _, r := range kept {
		if err := enc.Encode(r); err != nil {
			_ = f.Close()

			return err
		}
	}

	if err := w.Flush(); err != nil {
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

	if err := os.Rename(tmp, filepath.Join(j.dir, journalName)); err != nil {
		return err
	}

	if err := syncDir(j.dir); err != nil {
		return err
	}

	j.f, err = os.OpenFile(filepath.Join(j.dir, journalName), os.O_APPEND|os.O_WRONLY, 0o600)

	return err
}

func syncDir(dir string) error {
	d, err := os.Open(dir) //nolint:gosec // configured journal directory
	if err != nil {
		return err
	}

	defer func() { _ = d.Close() }()

	return d.Sync()
}

// append writes and syncs records, then applies them.
func (j *Journal) append(rs ...record) error {
	if j.broken != nil {
		return j.broken
	}

	if len(rs) == 0 {
		return nil
	}

	var raw []byte

	for _, r := range rs {
		line, err := json.Marshal(r)
		if err != nil {
			return err
		}

		raw = append(append(raw, line...), '\n')
	}

	// After a failed write or sync the record may or may not be on
	// disk (a failed fsync can drop dirty pages); the journal stops
	// until a reopen replays what is there. A retried batch then finds
	// its record or is stored once, since replay applies an ID once.
	if _, err := j.f.Write(raw); err != nil {
		j.broken = fmt.Errorf("tlsrpt: journal write failed, reopen required: %w", err)

		return j.broken
	}

	if err := j.f.Sync(); err != nil {
		j.broken = fmt.Errorf("tlsrpt: journal sync failed, reopen required: %w", err)

		return j.broken
	}

	for _, r := range rs {
		j.apply(r)
	}

	return nil
}

func (j *Journal) apply(r record) {
	switch r.T {
	case "batch":
		if _, dup := j.seen[r.ID]; dup {
			return
		}

		j.seen[r.ID] = r.Sum
		j.lost += r.Batch.Lost
		j.lastLate = 0

		for _, p := range r.Batch.Policies {
			k := dayKey{r.Batch.Day, strings.ToLower(p.Policy.Domain)}

			d := j.days[k]
			if d == nil {
				d = &Day{Day: k.day, Domain: k.domain, Policies: map[string]*tlsrpt.PolicyCount{}}
				j.days[k] = d
			}

			if d.Fixed {
				j.late += p.Success + p.Failure
				j.lastLate += p.Success + p.Failure

				continue
			}

			tlsrpt.Merge(d.Policies, p)
		}
	case "fix":
		if d := j.days[dayKey{r.Day, r.Domain}]; d != nil {
			d.Fixed, d.ReportID, d.Status = true, r.ReportID, StatusPending
		}
	case "attempt":
		if d := j.days[dayKey{r.Day, r.Domain}]; d != nil {
			if d.First.IsZero() {
				d.First = r.At
			}

			d.Attempts++
			d.Status, d.Next = r.Status, r.Next

			for _, t := range r.Delivered {
				if d.Delivered == nil {
					d.Delivered = map[string]bool{}
				}

				d.Delivered[t] = true
			}
		}
	}
}

// Sum is the content identity of a batch: its canonical encoding.
func Sum(b tlsrpt.Batch) (string, error) {
	raw, err := json.Marshal(b)
	if err != nil {
		return "", err
	}

	s := sha256.Sum256(raw)

	return hex.EncodeToString(s[:]), nil
}

// Accept stores a batch and its deduplication record together, synced,
// before it reports Accepted. The same ID with the same content is a
// Duplicate, with other content a Conflict (ARCHITECTURE "Process
// asynchronously").
// late counts the batch's sessions for days already fixed.
func (j *Journal) Accept(_ context.Context, b tlsrpt.Batch) (res string, late int64, err error) {
	sum, err := Sum(b)
	if err != nil {
		return "", 0, err
	}

	j.mu.Lock()
	defer j.mu.Unlock()

	if old, ok := j.seen[b.ID]; ok {
		if old == sum {
			return Duplicate, 0, nil
		}

		return Conflict, 0, nil
	}

	if b.Day < j.cutoff() {
		// Older than the retention: its deduplication record would be
		// dropped at once, so it cannot be accepted idempotently.
		return Conflict, 0, nil
	}

	if err := j.append(record{T: "batch", ID: b.ID, Sum: sum, At: j.now().UTC(), Batch: &b}); err != nil {
		return "", 0, err
	}

	return Accepted, j.lastLate, nil
}

// Fix implements Store.
func (j *Journal) Fix(_ context.Context, followUp time.Duration, reportID func(day, domain string) string) error {
	j.mu.Lock()
	defer j.mu.Unlock()

	now := j.now().UTC()

	var fix []record

	for _, d := range j.sortedDays() {
		if d.Fixed {
			continue
		}

		day, err := time.Parse(time.DateOnly, d.Day)
		if err != nil || now.Before(day.Add(24*time.Hour+followUp)) {
			continue
		}

		fix = append(fix, record{T: "fix", Day: d.Day, Domain: d.Domain, ReportID: reportID(d.Day, d.Domain)})
	}

	// One write and one sync for the whole step, so fixing many domains
	// holds the journal briefly.
	return j.append(fix...)
}

// Next implements Store.
func (j *Journal) Next(_ context.Context, asOf time.Time) (Day, bool, error) {
	j.mu.Lock()
	defer j.mu.Unlock()

	if j.broken != nil {
		return Day{}, false, j.broken
	}

	now := j.now()

	for _, d := range j.sortedDays() {
		if d.Fixed && d.Status == StatusPending && !asOf.Before(d.Next) && !now.Before(d.claimed) {
			d.claim, d.claimed = rand.Text(), now.Add(claimTime)

			return j.copyDay(d), true, nil
		}
	}

	return Day{}, false, nil
}

func (j *Journal) copyDay(d *Day) Day {
	c := *d
	c.Delivered = maps.Clone(d.Delivered)
	c.Policies = make(map[string]*tlsrpt.PolicyCount, len(d.Policies))

	for k, p := range d.Policies {
		cp := *p
		cp.Details = append([]tlsrpt.FailureDetail(nil), p.Details...)
		c.Policies[k] = &cp
	}

	return c
}

func (j *Journal) sortedDays() []*Day {
	out := make([]*Day, 0, len(j.days))
	for _, d := range j.days {
		out = append(out, d)
	}

	slicesSortDays(out)

	return out
}

// Record implements Store.
func (j *Journal) Record(_ context.Context, d Day, status string, next time.Time, delivered []string) error {
	j.mu.Lock()
	defer j.mu.Unlock()

	cur := j.days[dayKey{d.Day, d.Domain}]
	if cur == nil || cur.claim == "" || cur.claim != d.claim {
		return ErrClaimLost
	}

	cur.claim, cur.claimed = "", time.Time{}

	return j.append(record{T: "attempt", Day: d.Day, Domain: d.Domain, Status: status, Next: next, At: j.now().UTC(), Delivered: delivered})
}

// Get returns the state of a day, for tests and diagnostics.
func (j *Journal) Get(day, domain string) (Day, bool) {
	j.mu.Lock()
	defer j.mu.Unlock()

	d, ok := j.days[dayKey{day, strings.ToLower(domain)}]
	if !ok {
		return Day{}, false
	}

	return j.copyDay(d), true
}

// Counters returns the sessions that arrived after their day was fixed
// and the losses the sources reported.
func (j *Journal) Counters() (late, lost int64) {
	j.mu.Lock()
	defer j.mu.Unlock()

	return j.late, j.lost
}

func slicesSortDays(ds []*Day) {
	slices.SortFunc(ds, func(a, b *Day) int {
		if c := strings.Compare(a.Day, b.Day); c != 0 {
			return c
		}

		return strings.Compare(a.Domain, b.Domain)
	})
}
