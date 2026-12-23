// Package filestore is the FileQueueStore: the queue store for a single
// host (ARCHITECTURE §5 "FileQueueStore for a single host").
//
// One process owns the store directory, proven by an exclusive lock.
// Content files are immutable once published. Every state change is one
// journal record, appended and synced before the change becomes visible or
// is acknowledged. An fsync failure stops the store: every later call fails
// with queue.ErrFailed, and recovery at the next start decides. Recovery
// loads the last checkpoint, replays the journal, cuts off a torn tail and
// refuses to start on any other damage.
package filestore

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/croessner/switchpost/internal/failpoint"

	"github.com/croessner/switchpost/internal/clock"
	"github.com/croessner/switchpost/internal/diskfree"
	"github.com/croessner/switchpost/internal/queue"
)

// Config configures a store.
type Config struct {
	// Dir is the store directory (queue.directory).
	Dir   string
	Clock clock.Clock
	Retry queue.RetryPolicy
	// MaxMessages and MaxBytes bound the jobs whose content is held.
	MaxMessages int64
	MaxBytes    int64
	// Tuning are the limits and terms of queue.store and queue.lease (M15.1);
	// FreeBytes reads the free space of Dir, nil the file system.
	Tuning    queue.Tuning
	FreeBytes func(dir string) (int64, error)
	// Rand is the jitter source; nil means queue.DefaultRand.
	Rand func() float64
	// Sync makes a file durable; nil means (*os.File).Sync. Tests inject
	// failures here.
	Sync func(*os.File) error
	// SegmentBytes starts a new journal segment, with a checkpoint, once the
	// current one is larger. Zero means 64 MiB.
	SegmentBytes int64
	// Quotas are the instance's admission quotas, charged with each
	// release (M3.4 WP-8b).
	Quotas []queue.QuotaProfile
	// Hold bounds the messages held at acceptance (M13.1).
	Hold queue.HoldLimits
	// CopyEnded, when set, learns of every automatic copy that Expire
	// ends (ARCHITECTURE "Archive copies and role-specific controls");
	// it is called after Expire released the store's lock.
	CopyEnded func(queue.EndedCopy)

	// moving: opened by a move; fill: as its target, unless it says why not
	// (move.go).
	moving bool
	fill   func(queue.MovePhase) error
}

// Store is a FileQueueStore. Its methods are safe for concurrent use; state
// changes are serialized.
type Store struct {
	cfg Config
	// schedule is the retry schedule a reload set (SetRetry).
	schedule atomic.Pointer[queue.RetryPolicy]
	mu       sync.Mutex
	// split caches the split origins of job splitQID, computed once per
	// batch of results; under mu.
	split    map[int]bool
	splitQID string
	// ended collects the copies Expire ended, told to CopyEnded after
	// the lock is released; under mu.
	ended []queue.EndedCopy
	st    *state
	lock  *os.File
	seg   *os.File
	seq   uint64
	size  int64
	// failed is set after a failed sync, and by Close: the durable state
	// is unknown, so nothing is answered from memory any more.
	failed bool
	// reserved counts content bytes of prepared acceptances, charged
	// against MaxBytes while they are written.
	reserved int64
	// leftover are the queue IDs whose aborted content could not be removed yet.
	leftover map[string]bool
	// parts tracks content written for prepared acceptances; it is not
	// journaled: a part file is only trusted after Publish.
	parts map[string]*part
}

type part struct {
	writing  bool
	dropped  bool // aborted or swept while a write was in flight
	len      int64
	sum      string
	reserved int64
	report   bool // a generated report's content (M3.5 WP-4b)
}

const (
	// maxPrepare bounds a prepared acceptance's deadline, and an abort
	// lock's: at least DATA timeout, handoff and clarify window.
	maxPrepare = 6 * time.Hour
	// maxAbortLocks bounds abort records for IDs the store never saw.
	maxAbortLocks = 100000
	// maxRecipients bounds a job's recipients (cleanup.max_final_recipients).
	maxRecipients = 100000
)

const (
	dirContent = "content"
	dirJournal = "journal"
	checkpoint = "checkpoint.json"
)

func (s *Store) contentPath(qid string) string { return filepath.Join(s.cfg.Dir, dirContent, qid) }
func (s *Store) partPath(qid string) string    { return s.contentPath(qid) + ".part" }

func (cfg Config) withDefaults() Config {
	if cfg.Clock == nil {
		cfg.Clock = clock.System{}
	}

	cfg.Tuning = cfg.Tuning.WithDefaults()

	if cfg.FreeBytes == nil {
		cfg.FreeBytes = diskfree.Bytes
	}

	if cfg.Rand == nil {
		cfg.Rand = queue.DefaultRand
	}

	if cfg.Sync == nil {
		cfg.Sync = (*os.File).Sync
	}

	if cfg.SegmentBytes <= 0 {
		cfg.SegmentBytes = 64 << 20
	}

	return cfg
}

// Open takes the store lock, recovers the state and opens a new journal
// segment.
func Open(cfg Config) (*Store, error) {
	cfg = cfg.withDefaults()

	if err := cfg.Retry.Validate(); err != nil {
		return nil, fmt.Errorf("filestore: %w", err)
	}

	for _, d := range []string{cfg.Dir, filepath.Join(cfg.Dir, dirContent), filepath.Join(cfg.Dir, dirJournal)} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return nil, fmt.Errorf("filestore: %w", err)
		}
	}

	lock, err := os.OpenFile(filepath.Join(cfg.Dir, "lock"), os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, fmt.Errorf("filestore: %w", err)
	}

	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = lock.Close()

		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, queue.ErrLocked
		}

		return nil, fmt.Errorf("filestore: lock: %w", err)
	}

	s := &Store{cfg: cfg, lock: lock, parts: map[string]*part{}}

	err = s.moved()
	if err == nil {
		err = s.recover()
	}

	if err == nil {
		err = s.settle()
	}

	if err != nil {
		if s.seg != nil {
			_ = s.seg.Close()
		}

		_ = lock.Close()

		return nil, err
	}

	return s, nil
}

// Close checkpoints and releases the lock.
func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	var err error
	if !s.failed {
		err = s.rotate()
	}

	if s.seg != nil {
		_ = s.seg.Close()
	}

	_ = s.lock.Close()
	s.failed = true

	return err
}

// commit appends one record, syncs it and applies it. A sync failure stops
// the store.
func (s *Store) commit(r *record) error {
	if s.failed {
		return queue.ErrFailed
	}

	b, err := encodeRecord(r)
	if err != nil {
		return err
	}

	if _, err := s.seg.Write(b); err != nil {
		s.failed = true

		return fmt.Errorf("%w: journal write: %w", queue.ErrFailed, err)
	}

	if err := s.cfg.Sync(s.seg); err != nil {
		// Never retry a failed fsync on the same descriptor: the outcome
		// is unknown until recovery reads the journal again.
		s.failed = true

		return fmt.Errorf("%w: journal sync: %w", queue.ErrFailed, err)
	}

	s.size += int64(len(b))

	if err := s.st.apply(r); err != nil {
		s.failed = true

		return err
	}

	if s.size >= s.cfg.SegmentBytes {
		return s.rotate()
	}

	return nil
}

// fail marks the store failed after a sync of content or a directory.
func (s *Store) fail(err error) error {
	s.failed = true

	return fmt.Errorf("%w: %w", queue.ErrFailed, err)
}

func (s *Store) now() time.Time { return s.cfg.Clock.Now() }

func envSum(env *queue.Envelope) string {
	// Advice may differ at a repetition; the first class stands.
	plain := *env
	plain.Class, plain.Trace = "", ""

	// A report's is made from its original's record, which may end meanwhile.
	if env.Report != nil {
		plain.Provenance = ""
	}

	b, _ := json.Marshal(plain)
	h := sha256.Sum256(b)

	return hex.EncodeToString(h[:])
}

// Prepare reserves a queue ID for an acceptance before its content arrives.
// It is idempotent. deadline bounds how long the acceptance may stay
// unpublished; recovery and Sweep abort it afterwards.
func (s *Store) Prepare(acc queue.AcceptanceID, deadline time.Time) (queue.QueueID, error) {
	return s.prepare(acc, "", deadline, false)
}

// PrepareAs is Prepare under a queue ID the receiver chose (M13.2).
func (s *Store) PrepareAs(acc queue.AcceptanceID, qid queue.QueueID, deadline time.Time) (queue.QueueID, error) {
	if qid != "" && !queue.ValidID(string(qid)) {
		return "", queue.ErrConflict
	}

	return s.prepare(acc, string(qid), deadline, false)
}

// PrepareReport is Prepare for a generated report or alert, which may use
// the report headroom (M3.5 WP-4b).
func (s *Store) PrepareReport(acc queue.AcceptanceID, deadline time.Time) (queue.QueueID, error) {
	return s.prepare(acc, "", deadline, true)
}

// prepared answers a repeated preparation.
func (a *Acceptance) prepared(qid string, report bool) (queue.QueueID, error) {
	switch {
	case a.QID != "" && (qid != "" && qid != a.QID || report != a.Report):
		return "", queue.ErrConflict
	case a.State == queue.ClarifyAborted:
		return "", queue.ErrAborted
	case a.State == queue.ClarifyReleased:
		return queue.QueueID(a.QID), queue.ErrReleased
	}

	return queue.QueueID(a.QID), nil
}

func (s *Store) prepare(acc queue.AcceptanceID, qid string, deadline time.Time, report bool) (queue.QueueID, error) {
	if !queue.ValidID(string(acc)) {
		return "", queue.ErrUnknownAcceptance
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.failed {
		return "", queue.ErrFailed
	}

	if a := s.st.Accs[string(acc)]; a != nil {
		return a.prepared(qid, report)
	}

	// The ID may be one that ended and was forgotten.
	if s.now().After(deadline.Add(s.cfg.Tuning.OrphanGrace)) {
		return "", queue.ErrAborted
	}

	if limit := s.cfg.MaxMessages; limit > 0 && s.live() >= limit+headroom(report, limit) {
		return "", queue.ErrFull
	}

	if !report && s.short() {
		return "", queue.ErrFull
	}

	if qid == "" {
		qid = string(queue.NewAcceptanceID())
	}

	// The ID names the content's file and the job; a file still to be removed keeps it.
	if s.st.taken(qid) || s.leftover[qid] {
		return "", queue.ErrConflict
	}

	if err := s.commit(&record{T: recPrepare, Acc: string(acc), QID: qid, Deadline: s.clamp(deadline), Report: report}); err != nil {
		return "", err
	}

	return queue.QueueID(qid), nil
}

// short reports less free space than the store keeps for its own work; space it
// cannot read counts as short.
func (s *Store) short() bool {
	if s.cfg.Tuning.ReserveBytes <= 0 {
		return false
	}

	free, err := s.cfg.FreeBytes(s.cfg.Dir)

	return err != nil || free < s.cfg.Tuning.ReserveBytes
}

// Occupancy is queue.Store's.
func (s *Store) Occupancy() (queue.Occupancy, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.failed {
		return queue.Occupancy{}, queue.ErrFailed
	}

	return queue.Occupancy{Messages: s.live(), Bytes: s.st.Bytes + s.reserved, Staged: s.reserved}, nil
}

// headroom is the report headroom beyond limit for a report, else zero.
func headroom(report bool, limit int64) int64 {
	if !report {
		return 0
	}

	return queue.ReportHeadroom(limit)
}

// live counts prepared acceptances and jobs that hold content.
func (s *Store) live() int64 {
	var n int64

	for _, a := range s.st.Accs {
		if a.State == queue.ClarifyPrepared {
			n++
		}
	}

	for _, j := range s.st.Jobs {
		if !j.ContentReleased {
			n++
		}
	}

	return n
}

// WriteContent stores the content of a prepared acceptance and returns its
// length and SHA-256. The store computes both itself; Publish compares them
// with the caller's. Writing again after a complete write is idempotent for
// identical bytes and queue.ErrConflict for different ones (the contract
// shared with PostgreSQLQueueStore).
func (s *Store) WriteContent(acc queue.AcceptanceID, r io.Reader) (int64, string, error) {
	qid, p, complete, err := s.startPart(acc)
	if err != nil {
		return 0, "", err
	}

	if complete {
		return s.rewrite(p, r)
	}

	n, sum, werr := s.writePart(qid, p, r)

	s.mu.Lock()
	defer s.mu.Unlock()

	p.writing = false

	if p.dropped && werr == nil {
		werr = queue.ErrAborted
	}

	if werr != nil {
		// A failed or abandoned write leaves nothing publishable behind.
		s.release(p)

		if s.parts[string(acc)] == p {
			delete(s.parts, string(acc))
		}

		_ = os.Remove(s.partPath(qid))

		return 0, "", werr
	}

	p.len, p.sum = n, sum

	return n, sum, nil
}

// rewrite compares a repeated content stream with the complete part
// without storing it.
func (s *Store) rewrite(p *part, r io.Reader) (int64, string, error) {
	h := sha256.New()

	n, err := io.Copy(h, r)
	if err != nil {
		return 0, "", err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	switch {
	case s.failed:
		return 0, "", queue.ErrFailed
	case p.dropped:
		return 0, "", queue.ErrAborted
	case n != p.len || sumHex(h) != p.sum:
		return 0, "", queue.ErrConflict
	}

	return p.len, p.sum, nil
}

// startPart starts writing a part, or reports that a complete part exists.
func (s *Store) startPart(acc queue.AcceptanceID) (qid string, p *part, complete bool, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.failed {
		return "", nil, false, queue.ErrFailed
	}

	a := s.st.Accs[string(acc)]

	switch {
	case a == nil:
		return "", nil, false, queue.ErrUnknownAcceptance
	case a.State == queue.ClarifyAborted:
		return "", nil, false, queue.ErrAborted
	case a.State == queue.ClarifyReleased:
		return "", nil, false, queue.ErrReleased
	}

	p = s.parts[string(acc)]
	if p == nil {
		p = &part{report: a.Report}
		s.parts[string(acc)] = p
	}

	if p.writing {
		return "", nil, false, queue.ErrConflict
	}

	if p.sum != "" {
		return a.QID, p, true, nil
	}

	s.release(p)
	p.writing = true

	return a.QID, p, false, nil
}

// writePart writes the content outside the store lock. Every chunk is
// charged against MaxBytes before it is written.
func (s *Store) writePart(qid string, p *part, r io.Reader) (int64, string, error) {
	f, err := os.OpenFile(s.partPath(qid), os.O_WRONLY|os.O_CREATE|os.O_TRUNC|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return 0, "", err
	}

	h := sha256.New()

	n, err := io.Copy(io.MultiWriter(reserveWriter{s, p, f}, h), r)
	if err == nil {
		if serr := s.cfg.Sync(f); serr != nil {
			err = serr
		}
	}

	if cerr := f.Close(); err == nil {
		err = cerr
	}

	return n, sumHex(h), err
}

// reserveWriter charges each write against MaxBytes, counting published
// jobs and every reservation of prepared acceptances.
type reserveWriter struct {
	s *Store
	p *part
	w io.Writer
}

func (rw reserveWriter) Write(b []byte) (int, error) {
	s := rw.s

	s.mu.Lock()

	if rw.p.dropped {
		s.mu.Unlock()

		return 0, queue.ErrAborted
	}

	if limit := s.cfg.MaxBytes; limit > 0 && s.st.Bytes+s.reserved+int64(len(b)) > limit+headroom(rw.p.report, limit) {
		s.mu.Unlock()

		return 0, queue.ErrFull
	}

	if limit := s.cfg.Tuning.MaxStagedBytes; limit > 0 && s.reserved+int64(len(b)) > limit+headroom(rw.p.report, limit) {
		s.mu.Unlock()

		return 0, queue.ErrFull
	}

	s.reserved += int64(len(b))
	rw.p.reserved += int64(len(b))
	s.mu.Unlock()

	return rw.w.Write(b)
}

// release returns a part's reservation.
func (s *Store) release(p *part) {
	s.reserved -= p.reserved
	p.reserved = 0
}

// clamp bounds a caller's deadline to [now, now+maxPrepare].
func (s *Store) clamp(d time.Time) time.Time {
	now := s.now()

	switch {
	case d.Before(now):
		return now
	case d.After(now.Add(maxPrepare)):
		return now.Add(maxPrepare)
	default:
		return d
	}
}

func sumHex(h hash.Hash) string { return hex.EncodeToString(h.Sum(nil)) }

// Publish releases a prepared acceptance as a job. The content must have
// been written with exactly this length and checksum. Publishing the same
// data again returns the queue ID; different data is queue.ErrConflict. An
// aborted or unknown acceptance is refused. On success the release is
// durable before Publish returns.
func (s *Store) Publish(acc queue.AcceptanceID, env queue.Envelope, length int64, sum string, policy queue.RetryPolicy) (queue.QueueID, error) {
	if err := policy.Validate(); err != nil {
		return "", err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.failed {
		return "", queue.ErrFailed
	}

	a := s.st.Accs[string(acc)]
	if a == nil || a.State != queue.ClarifyPrepared {
		return republish(a, &env, length, sum)
	}

	now := s.now()
	p := s.parts[string(acc)]

	if err := s.releasable(a, p, &env, length, sum, now); err != nil {
		return "", err
	}

	if first, err := s.replayed(env.Copy, now); err != nil {
		return first, err
	}

	if first, err := s.st.submission(env.Submission, now); err != nil {
		return first, err
	}

	if !s.holdable(&env, length) {
		return "", queue.ErrHoldFull
	}

	charges, err := s.admit(env, now)
	if err != nil {
		return "", err
	}

	r := &record{
		T: recRelease, Acc: string(acc), QID: a.QID, Env: &env, Len: length, Sum: sum,
		AcceptedAt: now, Expires: now.Add(policy.MaxAge), MaxAttempt: policy.MaxAttempts, Charges: charges,
		Expand: slices.Sorted(maps.Keys(env.ExpandedOrigins())),
	}

	// A record that cannot be written is refused before the rename, so
	// the part stays and a corrected Publish can follow.
	if _, err := encodeRecord(r); err != nil {
		return "", queue.ErrConflict
	}

	if err := os.Rename(s.partPath(a.QID), s.contentPath(a.QID)); err != nil {
		return "", err
	}

	if err := syncDir(filepath.Join(s.cfg.Dir, dirContent), s.cfg.Sync); err != nil {
		return "", s.fail(err)
	}

	failpoint.Hit(failpoint.QueueBeforeReleaseRecord)

	if err := s.commit(r); err != nil {
		return "", err
	}

	s.release(p)
	delete(s.parts, string(acc))

	if err := s.reported(env.Report); err != nil {
		return "", err
	}

	return queue.QueueID(a.QID), nil
}

// holdable reports room in the hold area for a message held at acceptance.
// s.mu is held.
func (s *Store) holdable(env *queue.Envelope, length int64) bool {
	if env.Hold == nil {
		return true
	}

	var messages, bytes int64

	for _, j := range s.st.Jobs {
		if slices.ContainsFunc(j.Rcpts, RecipientInfo.Held) {
			messages++
			bytes += j.Len
		}
	}

	return s.cfg.Hold.Admits(messages, bytes, length)
}

// replayed answers a prepared copy that has a receipt. A later expiry is
// journaled before the answer. s.mu is held.
func (s *Store) replayed(c *queue.Copy, now time.Time) (queue.QueueID, error) {
	first, err := s.st.copyReceipt(c, now)
	if !errors.Is(err, queue.ErrReplayed) {
		return first, err
	}

	if until := c.Expires.Add(queue.CopyReceiptSlack); until.After(s.st.Receipts[c.ID].Expires) {
		if cerr := s.commit(&record{T: recReceipt, Receipt: c.ID, Expires: until}); cerr != nil {
			return "", cerr
		}
	}

	return first, err
}

// releasable checks a publication against its prepared acceptance. An
// acceptance prepared with the report headroom publishes only a report.
// s.mu is held.
func (s *Store) releasable(a *Acceptance, p *part, env *queue.Envelope, length int64, sum string, now time.Time) error {
	switch {
	case !p.publishable(length, sum) || len(env.Recipients) == 0 || len(env.Recipients) > maxRecipients || !s.reportable(env.Report) || a.Report && env.Report == nil:
		return queue.ErrConflict
	case now.After(a.Deadline):
		return queue.ErrAborted // what nobody published in time is not published late
	}

	return nil
}

// reported lets the original's content go once its last report is
// stored. s.mu is held.
func (s *Store) reported(r *queue.ReportOf) error {
	if r == nil {
		return nil
	}

	if j := s.st.Jobs[string(r.QueueID)]; j != nil {
		return s.releaseContent(j)
	}

	return nil
}

// settle drops an obligation an older binary recorded for a recipient
// that owes no report (an automatic copy, or NOTIFY without FAILURE on
// every visible path) and releases the content it kept. The change follows from the journal alone, so it is made again
// at every recovery and recorded by the next checkpoint.
func (s *Store) settle() error {
	for _, qid := range sortedKeys(s.st.Jobs) {
		j := s.st.Jobs[qid]
		dropped := false

		for i := range j.Rcpts {
			if j.Rcpts[i].ReportPending && j.Rcpts[i].State == queue.StateFailed && !j.Env.OwesFailureReport(i) {
				j.Rcpts[i].ReportPending, dropped = false, true
			}
		}

		if dropped && !j.ContentReleased {
			if err := s.releaseContent(j); err != nil {
				return err
			}
		}
	}

	return nil
}

// reportable reports whether a report's link names recipients of an
// existing job that each still owe a report; nil (no report) passes.
// s.mu is held.
func (s *Store) reportable(r *queue.ReportOf) bool {
	if r == nil {
		return true
	}

	j := s.st.Jobs[string(r.QueueID)]
	if j == nil || !queue.ValidReportOf(r, len(j.Rcpts)) {
		return false
	}

	for _, i := range r.Recipients {
		// A delay notice covers open recipients that owe one, any other
		// report recipients with a final obligation (M3.5 WP-3b).
		owed := j.Rcpts[i].ReportPending

		switch {
		case r.Delayed:
			owed = j.Rcpts[i].DelayPending && !j.Rcpts[i].State.Final()
		case r.Expanded:
			owed = j.Rcpts[i].ExpandPending
		}

		if !owed {
			return false
		}
	}

	return true
}

// admit computes the publication's quota charges and checks them
// together against the recorded ones: all fit, or none is recorded
// (ARCHITECTURE "Acceptance and concurrency"). s.mu is held, so no other
// publication sees the counters in between.
func (s *Store) admit(env queue.Envelope, now time.Time) ([]queue.Charge, error) {
	charges := queue.Charges(s.cfg.Quotas, env)

	// A charge no wait admits decides before one that only has to wait.
	for _, c := range charges {
		if queue.Exceeds(s.cfg.Quotas, c) {
			return nil, queue.ErrRateLimitExceeded
		}
	}

	for _, c := range charges {
		ev := s.st.Quota[c.Key]
		if !queue.Admits(s.cfg.Quotas, c, func(w time.Duration) queue.Usage { return queue.UsageOf(ev, w, now) }) {
			return nil, queue.ErrRateLimited
		}
	}

	return charges, nil
}

// republish answers Publish for an acceptance that is not prepared.
func republish(a *Acceptance, env *queue.Envelope, length int64, sum string) (queue.QueueID, error) {
	switch {
	case a == nil:
		return "", queue.ErrUnknownAcceptance
	case a.State == queue.ClarifyAborted:
		return "", queue.ErrAborted
	case a.Len == length && a.Sum == sum && a.EnvSum == envSum(env):
		return queue.QueueID(a.QID), nil
	default:
		return "", queue.ErrConflict
	}
}

// Abort makes an acceptance permanently unpublishable and removes its
// content. It refuses a released acceptance; an unknown one is locked too.
func (s *Store) Abort(acc queue.AcceptanceID, deadline time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.failed {
		return queue.ErrFailed
	}

	a := s.st.Accs[string(acc)]
	if a != nil {
		switch a.State {
		case queue.ClarifyReleased:
			return queue.ErrReleased
		case queue.ClarifyAborted:
			return nil
		}
	}

	if a == nil && !queue.ValidID(string(acc)) {
		return queue.ErrUnknownAcceptance
	}

	if a == nil && s.abortLocks() >= maxAbortLocks {
		return queue.ErrFull
	}

	if err := s.commit(&record{T: recAbort, Acc: string(acc), Deadline: s.clamp(deadline)}); err != nil {
		return err
	}

	if a != nil {
		s.removeContent(a.QID)
	}

	s.dropPart(string(acc))

	return nil
}

func (s *Store) abortLocks() int {
	n := 0

	for _, a := range s.st.Accs {
		if a.State == queue.ClarifyAborted {
			n++
		}
	}

	return n
}

// dropPart forgets a part and returns its reservation.
func (s *Store) dropPart(acc string) {
	if p := s.parts[acc]; p != nil {
		s.release(p)
		p.dropped = true

		delete(s.parts, acc)
	}
}

// removeContent deletes what an aborted acceptance wrote. What cannot be removed
// now is tried again by every sweep, and at the next start as an unknown file.
func (s *Store) removeContent(qid string) {
	for _, p := range []string{s.partPath(qid), s.contentPath(qid)} {
		if err := os.Remove(p); err != nil && !errors.Is(err, fs.ErrNotExist) {
			if s.leftover == nil {
				s.leftover = map[string]bool{}
			}

			s.leftover[qid] = true

			return
		}
	}

	delete(s.leftover, qid)
}

// Clarify reports the durable state of an acceptance. For a released one a
// non-empty sum must match.
func (s *Store) Clarify(acc queue.AcceptanceID, sum string) (queue.Clarification, queue.QueueID, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.failed {
		return queue.ClarifyUnknown, "", queue.ErrFailed
	}

	a := s.st.Accs[string(acc)]
	if a == nil {
		return queue.ClarifyUnknown, "", nil
	}

	if a.State == queue.ClarifyReleased && sum != "" && sum != a.Sum {
		return queue.ClarifyUnknown, "", queue.ErrConflict
	}

	return a.State, queue.QueueID(a.QID), nil
}

// Sweep aborts prepared acceptances past their deadline and forgets
// acceptance records OrphanGrace after their deadline.
//
// A released acceptance is kept as long as its job lives, so a late Abort
// is refused and never mistaken for a discard; it is forgotten together
// with the job once every recipient is final, no report is pending and the
// content is gone.
func (s *Store) Sweep() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.failed {
		return queue.ErrFailed
	}

	for qid := range s.leftover {
		s.removeContent(qid)
	}

	now := s.now()

	for _, acc := range sortedKeys(s.st.Accs) {
		a := s.st.Accs[acc]
		if a.State == queue.ClarifyPrepared && now.After(a.Deadline) {
			if err := s.commit(&record{T: recAbort, Acc: acc, Deadline: a.Deadline}); err != nil {
				return err
			}

			s.removeContent(a.QID)
			s.dropPart(acc)

			continue
		}

		if !now.After(a.Deadline.Add(s.cfg.Tuning.OrphanGrace)) {
			continue
		}

		var r *record

		switch {
		case a.State == queue.ClarifyAborted:
			r = &record{T: recForget, Acc: acc}
		case a.State == queue.ClarifyReleased && s.done(a.QID):
			r = &record{T: recForget, Acc: acc, QID: a.QID, At: now}
		}

		if r != nil {
			if err := s.commit(r); err != nil {
				return err
			}
		}
	}

	return nil
}

// done reports a job that needs nothing more: every recipient final, no
// report pending, content released.
func (s *Store) done(qid string) bool {
	j := s.st.Jobs[qid]
	if j == nil {
		return true
	}

	if !j.ContentReleased || s.st.Pending[qid] != nil {
		return false
	}

	for _, r := range j.Rcpts {
		if !r.State.Final() || r.ReportPending || r.ExpandPending {
			return false
		}
	}

	return true
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}

	sort.Strings(keys)

	return keys
}

// rotate writes a checkpoint and starts a new segment; older segments are
// removed only after the checkpoint is durable.
func (s *Store) rotate() error {
	next := s.seq + 1

	s.st.pruneQuota(s.now())
	s.st.pruneReceipts(s.now())
	s.st.pruneSubmissions(s.now())

	snap, err := json.Marshal(struct {
		Seq   uint64 `json:"seq"`
		State *state `json:"state"`
	}{next, s.st})
	if err != nil {
		return err
	}

	if err := s.openSegment(next); err != nil {
		return err
	}

	if err := writeFileSynced(filepath.Join(s.cfg.Dir, checkpoint), snap, s.cfg.Sync); err != nil {
		return s.fail(err)
	}

	seqs, _ := segments(filepath.Join(s.cfg.Dir, dirJournal))
	for _, q := range seqs {
		if q < next {
			_ = os.Remove(filepath.Join(s.cfg.Dir, dirJournal, segmentName(q)))
		}
	}

	return nil
}

// openSegment creates segment seq and makes its directory entry durable
// before any record in it is acknowledged.
func (s *Store) openSegment(seq uint64) error {
	f, err := os.OpenFile(filepath.Join(s.cfg.Dir, dirJournal, segmentName(seq)), os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return s.fail(err)
	}

	if err := syncDir(filepath.Join(s.cfg.Dir, dirJournal), s.cfg.Sync); err != nil {
		_ = f.Close()

		return s.fail(err)
	}

	if s.seg != nil {
		_ = s.seg.Close()
	}

	s.seg, s.seq, s.size = f, seq, 0

	return nil
}

// recover loads the checkpoint, replays the journal and opens a new
// segment.
func (s *Store) recover() error {
	s.st = newState()

	var (
		start    uint64
		hasCheck bool
	)

	if b, err := readAll(filepath.Join(s.cfg.Dir, checkpoint)); err == nil {
		var snap struct {
			Seq   uint64 `json:"seq"`
			State *state `json:"state"`
		}

		if err := json.Unmarshal(b, &snap); err != nil || snap.State == nil {
			return fmt.Errorf("%w: checkpoint", ErrCorrupt)
		}

		snap.State.upgrade()
		s.st, start, hasCheck = snap.State, snap.Seq, true
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}

	if err := s.replay(start, hasCheck); err != nil {
		return err
	}

	if !s.st.Routes {
		s.st.bindAttempted()
	}

	if err := s.rotate(); err != nil {
		return err
	}

	return s.recoverContent()
}

// replay applies the segments from the checkpoint's on. They must exist
// and be contiguous: a missing segment would silently lose acknowledged
// records.
func (s *Store) replay(start uint64, hasCheck bool) error {
	jdir := filepath.Join(s.cfg.Dir, dirJournal)

	seqs, err := segments(jdir)
	if err != nil {
		return err
	}

	s.seq = start

	if err := contiguous(seqs, start, hasCheck); err != nil {
		return err
	}

	// A journal without a checkpoint may come from an older build.
	if !hasCheck && len(seqs) > 0 {
		s.st.Routes = false
	}

	for k, seq := range seqs {
		if seq < start {
			continue
		}

		path := filepath.Join(jdir, segmentName(seq))

		data, err := readAll(path)
		if err != nil {
			return err
		}

		last := k == len(seqs)-1

		recs, tail, err := readSegment(data, last)
		if err != nil {
			return err
		}

		for i := range recs {
			if err := s.st.apply(&recs[i]); err != nil {
				return err
			}
		}

		if tail < len(data) {
			if err := s.truncate(path, tail); err != nil {
				return err
			}
		}

		s.seq = seq
	}

	return nil
}

// contiguous checks the segments from start on: with a checkpoint,
// segment start must exist; without one, the first segment is 1. No
// sequence number may be skipped.
func contiguous(seqs []uint64, start uint64, hasCheck bool) error {
	want := start
	if !hasCheck {
		want = 1
	}

	found := false

	for _, seq := range seqs {
		if seq < start {
			continue
		}

		if seq != want {
			return fmt.Errorf("%w: journal segment %d missing", ErrCorrupt, want)
		}

		found = true
		want++
	}

	if hasCheck && !found {
		return fmt.Errorf("%w: journal segment %d missing", ErrCorrupt, start)
	}

	return nil
}

// truncate cuts a torn tail and makes the cut durable before anything is
// appended.
func (s *Store) truncate(path string, size int) error {
	f, err := os.OpenFile(path, os.O_WRONLY, 0o600) //nolint:gosec // store directory
	if err != nil {
		return err
	}

	if err := f.Truncate(int64(size)); err != nil {
		_ = f.Close()

		return err
	}

	if err := s.cfg.Sync(f); err != nil {
		_ = f.Close()

		return err
	}

	if err := f.Close(); err != nil {
		return err
	}

	return syncDir(filepath.Dir(path), s.cfg.Sync)
}

// recoverContent removes part files and content without a job, checks that
// every job that holds content has its file, and expires prepared
// acceptances past their deadline.
func (s *Store) recoverContent() error {
	cdir := filepath.Join(s.cfg.Dir, dirContent)

	ents, err := os.ReadDir(cdir)
	if err != nil {
		return err
	}

	known := map[string]bool{}
	for _, a := range s.st.Accs {
		known[a.QID] = true
	}

	for _, e := range ents {
		name := e.Name()
		qid, isPart := strings.CutSuffix(name, ".part")

		switch j := s.st.Jobs[name]; {
		case j != nil && (!j.ContentReleased || s.st.Pending[name] != nil):
			continue // published, or left to the reclaimer
		case isPart || j != nil || known[qid]:
			// A part file, released content, or content renamed by a
			// Publish whose release record never became durable.
			_ = os.Remove(filepath.Join(cdir, name))
		default:
			// Unknown to the journal: keep it for the operator.
			if err := s.quarantine(name); err != nil {
				return err
			}
		}
	}

	for _, qid := range sortedKeys(s.st.Jobs) {
		j := s.st.Jobs[qid]
		if j.ContentReleased {
			continue
		}

		if fi, err := os.Stat(s.contentPath(qid)); err != nil || fi.Size() != j.Len {
			return fmt.Errorf("%w: content of a published job is missing or truncated", ErrCorrupt)
		}
	}

	return s.sweepLocked()
}

// quarantine moves a content file the journal does not know out of the
// content directory.
func (s *Store) quarantine(name string) error {
	qdir := filepath.Join(s.cfg.Dir, "quarantine")
	if err := os.MkdirAll(qdir, 0o700); err != nil {
		return err
	}

	// Never replace an earlier quarantined file of the same name.
	dst := filepath.Join(qdir, name)
	for i := 1; ; i++ {
		if _, err := os.Lstat(dst); errors.Is(err, os.ErrNotExist) {
			break
		} else if err != nil {
			return err
		}

		dst = filepath.Join(qdir, fmt.Sprintf("%s.%d", name, i))
	}

	return os.Rename(filepath.Join(s.cfg.Dir, dirContent, name), dst)
}

func (s *Store) sweepLocked() error {
	now := s.now()

	for _, acc := range sortedKeys(s.st.Accs) {
		a := s.st.Accs[acc]
		if a.State == queue.ClarifyPrepared && now.After(a.Deadline) {
			if err := s.commit(&record{T: recAbort, Acc: acc, Deadline: a.Deadline}); err != nil {
				return err
			}
		}
	}

	return nil
}

// publishable reports a finished part with exactly these values.
func (p *part) publishable(length int64, sum string) bool {
	return p != nil && !p.writing && p.len == length && validSum(sum) && p.sum == sum
}

// validSum reports whether sum is a lower-case hex SHA-256.
func validSum(sum string) bool {
	if len(sum) != 2*sha256.Size {
		return false
	}

	for i := range len(sum) {
		if c := sum[i]; (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}

	return true
}
