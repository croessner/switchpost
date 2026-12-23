package filestore

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"

	"github.com/croessner/switchpost/internal/queue"
)

// The file store's side of a move (M15.5). The phase is a file of its own, which
// Open looks at first.
const phaseFile = "phase"

// Phase is the move phase of the store in dir.
func Phase(dir string) (queue.MovePhase, error) {
	b, err := os.ReadFile(filepath.Join(dir, phaseFile)) //nolint:gosec // the operator's directory
	if errors.Is(err, fs.ErrNotExist) {
		return queue.MovePhase{}, nil
	}

	return queue.ParseMovePhase(string(b)), err
}

func (s *Store) setPhase(p queue.MovePhase) error {
	if p.Phase == "" {
		if err := os.Remove(filepath.Join(s.cfg.Dir, phaseFile)); err != nil {
			return err
		}

		return syncDir(s.cfg.Dir, s.cfg.Sync)
	}

	return writeFileSynced(filepath.Join(s.cfg.Dir, phaseFile), []byte(p.String()+"\n"), s.cfg.Sync)
}

type target struct{ contract }

// Source opens the store to be moved.
func Source(cfg Config) (queue.Movable, error) {
	s, err := Open(cfg)
	if err != nil {
		return nil, err
	}

	return target{contract{s}}, nil
}

// Target opens an empty store to be filled. What an unfinished move or one that
// led away from here left is removed; a queue in use never is.
func Target(cfg Config, from, discard string) (queue.MoveTarget, error) {
	cfg.moving = true
	cfg.fill = func(p queue.MovePhase) error { return p.Fillable(from, discard) }

	s, err := Open(cfg)
	if err != nil {
		return nil, err
	}

	s.st.pruneSubmissions(s.now())

	// A submission's record protects against a second delivery without its job.
	if len(s.st.Jobs) > 0 || len(s.st.Accs) > 0 || len(s.st.Submissions) > 0 {
		_ = s.Close()

		return nil, fmt.Errorf("%s holds a queue already", cfg.Dir)
	}

	// The phase comes first: from here on the directory is worthless.
	if err := s.setPhase(queue.MovePhase{Phase: queue.PhaseImporting}); err != nil {
		_ = s.Close()

		return nil, err
	}

	return target{contract{s}}, nil
}

// clear removes what a target held before: nothing that is still needed.
func (s *Store) clear() error {
	if err := os.Remove(filepath.Join(s.cfg.Dir, checkpoint)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}

	for _, d := range []string{dirJournal, dirContent} {
		d = filepath.Join(s.cfg.Dir, d)
		if err := errors.Join(os.RemoveAll(d), os.Mkdir(d, 0o700)); err != nil {
			return err
		}
	}

	return syncDir(s.cfg.Dir, s.cfg.Sync)
}

// Activate opens a complete target for service.
func Activate(cfg Config) error {
	cfg.moving = true

	s, err := Open(cfg)
	if err != nil {
		return err
	}

	return errors.Join(s.setPhase(queue.MovePhase{}), s.Close())
}

func (t target) Retire(_ context.Context, id string) error {
	return t.s.setPhase(queue.MovePhase{Phase: queue.PhaseMoved, ID: id})
}

func (t target) MovedContent(_ context.Context, qid queue.QueueID) (io.ReadCloser, error) {
	return os.Open(t.s.contentPath(string(qid)))
}

func (t target) MovedJobs(_ context.Context, after queue.QueueID, limit int) ([]queue.MovedJob, error) {
	s := t.s

	s.mu.Lock()
	defer s.mu.Unlock()

	var out []queue.MovedJob

	for _, qid := range sortedKeys(s.st.Jobs) {
		if qid <= string(after) {
			continue
		}

		if len(out) == limit {
			break
		}

		m := queue.MovedJob{Job: *s.st.Jobs[qid]}
		if a := s.st.Accs[m.Job.Acc]; a != nil {
			m.Deadline = a.Deadline
		}

		for _, r := range slices.Sorted(maps.Keys(s.st.Events[qid])) {
			m.Events = append(m.Events, s.st.Events[qid][r]...)
		}

		out = append(out, m)
	}

	return out, nil
}

func (t target) Ledger(context.Context) (queue.Ledger, error) {
	st := t.s.st
	l := queue.Ledger{Cursor: st.Cursor, Attempt: st.Attempt, Copies: slices.Clone(st.Copies)}

	for _, acc := range sortedKeys(st.Accs) {
		// Nobody can finish a prepared one any more.
		if a := st.Accs[acc]; a.State != queue.ClarifyReleased {
			l.Aborted = append(l.Aborted, queue.MovedAbort{Acc: acc, Deadline: a.Deadline})
		}
	}

	for _, id := range slices.Sorted(maps.Keys(st.Receipts)) {
		r := st.Receipts[id]
		l.Receipts = append(l.Receipts, queue.MovedReceipt{ID: id, Binding: r.Binding, QID: r.QID, Expires: r.Expires})
	}

	for _, id := range slices.Sorted(maps.Keys(st.Submissions)) {
		l.Submissions = append(l.Submissions, *st.Submissions[id])
	}

	for _, key := range slices.Sorted(maps.Keys(st.Quota)) {
		for _, e := range st.Quota[key] {
			l.Charges = append(l.Charges, queue.MovedCharge{Key: key, Event: e})
		}
	}

	return l, nil
}

func (t target) TakeJob(_ context.Context, m queue.MovedJob, content io.Reader) error {
	s, j := t.s, m.Job

	if content != nil {
		if err := s.takeContent(j, content); err != nil {
			return err
		}

		s.st.Bytes += j.Len
	}

	s.st.Jobs[j.QID] = &j
	s.st.Accs[j.Acc] = &Acceptance{State: queue.ClarifyReleased, QID: j.QID, Deadline: m.Deadline, Len: j.Len, Sum: j.Sum, EnvSum: envSum(&j.Env)}

	if len(m.Events) > 0 && s.st.Events == nil {
		s.st.Events = map[string]map[int][]queue.Event{}
	}

	for _, e := range m.Events {
		if s.st.Events[j.QID] == nil {
			s.st.Events[j.QID] = map[int][]queue.Event{}
		}

		s.st.Events[j.QID][e.Recipient] = append(s.st.Events[j.QID][e.Recipient], e)
	}

	return nil
}

func (s *Store) takeContent(j queue.Job, content io.Reader) error {
	f, err := os.OpenFile(s.contentPath(j.QID), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}

	n, err := io.Copy(f, content)
	if err == nil {
		err = s.cfg.Sync(f)
	}

	if err = errors.Join(err, f.Close()); err == nil && n != j.Len {
		err = fmt.Errorf("%s: %d octets of %d", j.QID, n, j.Len)
	}

	return err
}

func (t target) Complete(_ context.Context, l queue.Ledger, done queue.MovePhase) error {
	s := t.s
	s.st.Cursor, s.st.Attempt, s.st.Copies = l.Cursor, l.Attempt, slices.Clone(l.Copies)

	for i := range s.st.Copies {
		s.st.CopySeq = max(s.st.CopySeq, s.st.Copies[i].Seq)
	}

	for _, a := range l.Aborted {
		s.st.Accs[a.Acc] = &Acceptance{State: queue.ClarifyAborted, Deadline: a.Deadline}
	}

	if len(l.Receipts) > 0 {
		s.st.Receipts = map[string]Receipt{}
	}

	for _, r := range l.Receipts {
		s.st.Receipts[r.ID] = Receipt{Binding: r.Binding, QID: r.QID, Expires: r.Expires}
	}

	if len(l.Submissions) > 0 {
		s.st.Submissions = map[string]*queue.SubmissionRecord{}
	}

	for _, r := range l.Submissions {
		s.st.Submissions[r.ID] = &r
	}

	if len(l.Charges) > 0 {
		s.st.Quota = map[string][]queue.QuotaEvent{}
	}

	for _, c := range l.Charges {
		s.st.Quota[c.Key] = append(s.st.Quota[c.Key], c.Event)
	}

	// Nothing of it was journaled: the checkpoint is what makes it durable.
	if err := errors.Join(syncDir(filepath.Join(s.cfg.Dir, dirContent), s.cfg.Sync), s.rotate()); err != nil {
		return err
	}

	return s.setPhase(done)
}

// moved refuses a store that is part of a move to everyone but the move, and
// empties one that is to be filled. The caller holds the store's lock.
func (s *Store) moved() error {
	phase, err := Phase(s.cfg.Dir)

	switch {
	case err != nil || phase.Phase == "":
		return err
	case s.cfg.fill != nil:
		if err := s.cfg.fill(phase); err != nil {
			return err
		}

		return s.clear()
	case !s.cfg.moving:
		return fmt.Errorf("%w: %s is %s", queue.ErrMoved, s.cfg.Dir, phase.Phase)
	}

	return nil
}
