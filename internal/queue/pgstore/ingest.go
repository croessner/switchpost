package pgstore

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/croessner/switchpost/internal/queue"
)

const (
	// groupBlocks bounds the blocks one transaction writes or reads.
	groupBlocks = 2
	// maxPrepare bounds a prepared acceptance's deadline, as in the file
	// store.
	maxPrepare = 6 * time.Hour
	// maxAbortLocks bounds abort records for IDs the store never saw.
	maxAbortLocks = 100000
	// maxRecipients bounds a job's recipients (cleanup.max_final_recipients).
	maxRecipients = 100000
	// batch bounds the rows one maintenance step handles.
	batch = 64
)

func micro(t time.Time) int64 { return t.UnixMicro() }

func fromMicro(v int64) time.Time { return time.UnixMicro(v).UTC() }

// clamp bounds a caller's deadline to [now, now+maxPrepare].
func (s *Store) clamp(d time.Time) time.Time {
	now, d := s.now(), s.shared(d)

	switch {
	case d.Before(now):
		return now
	case d.After(now.Add(maxPrepare)):
		return now.Add(maxPrepare)
	default:
		return d.Truncate(time.Microsecond)
	}
}

type acceptance struct {
	writer     string
	qid, state string
	len        *int64
	sum, env   *string
	report     bool
	deadline   time.Time
}

// acceptanceFor reads and locks an acceptance row; errNoRow if absent.
func (s *Store) acceptanceFor(ctx context.Context, tx pgx.Tx, acc queue.AcceptanceID) (acceptance, error) {
	var a acceptance

	var (
		qid      *string
		deadline int64
	)

	err := tx.QueryRow(ctx, `SELECT qid, state, len, sum, env_sum, report, writer, deadline FROM sp_acceptance
		WHERE namespace = $1 AND acc = $2 FOR UPDATE`, s.cfg.Namespace, string(acc)).Scan(&qid, &a.state, &a.len, &a.sum, &a.env, &a.report, &a.writer, &deadline)
	if errors.Is(err, pgx.ErrNoRows) {
		return a, errNoRow
	}

	if qid != nil {
		a.qid = *qid
	}

	a.deadline = fromMicro(deadline)

	return a, err
}

// Prepare reserves a queue ID for an acceptance. It is idempotent.
func (s *Store) Prepare(ctx context.Context, acc queue.AcceptanceID, deadline time.Time) (queue.QueueID, error) {
	return s.prepare(ctx, acc, "", deadline, false)
}

// PrepareAs is Prepare under a queue ID the receiver chose (M13.2).
func (s *Store) PrepareAs(ctx context.Context, acc queue.AcceptanceID, qid queue.QueueID, deadline time.Time) (queue.QueueID, error) {
	if qid != "" && !queue.ValidID(string(qid)) {
		return "", queue.ErrConflict
	}

	return s.prepare(ctx, acc, qid, deadline, false)
}

// PrepareReport is Prepare for a generated report or alert, which may use
// the report headroom (M3.5 WP-4b).
func (s *Store) PrepareReport(ctx context.Context, acc queue.AcceptanceID, deadline time.Time) (queue.QueueID, error) {
	return s.prepare(ctx, acc, "", deadline, true)
}

// prepared answers a repeated preparation.
func (a acceptance) prepared(chosen queue.QueueID, report bool) (queue.QueueID, error) {
	if a.qid != "" && (chosen != "" && string(chosen) != a.qid || report != a.report) {
		return "", queue.ErrConflict
	}

	return queue.QueueID(a.qid), stateErr(a.state)
}

func (s *Store) prepare(ctx context.Context, acc queue.AcceptanceID, chosen queue.QueueID, deadline time.Time, report bool) (queue.QueueID, error) {
	if !queue.ValidID(string(acc)) {
		return "", queue.ErrUnknownAcceptance
	}

	var qid queue.QueueID

	err := s.inTx(ctx, "prepare", func(tx pgx.Tx) error {
		a, err := s.acceptanceFor(ctx, tx, acc)

		switch {
		case err == nil:
			qid, err = a.prepared(chosen, report)

			return err
		case !errors.Is(err, errNoRow):
			return err
		case s.now().After(deadline.Add(s.cfg.Tuning.OrphanGrace)):
			return queue.ErrAborted // the ID may be one that ended and was forgotten
		}

		var messages int64
		if err := tx.QueryRow(ctx, "SELECT messages FROM sp_counter WHERE namespace = $1 FOR UPDATE", s.cfg.Namespace).Scan(&messages); err != nil {
			return err
		}

		if limit := s.cfg.MaxMessages; limit > 0 && messages >= limit+headroom(report, limit) {
			return queue.ErrFull
		}

		qid = cmp.Or(chosen, queue.QueueID(s.id()))

		// The ID names the job and its content blocks as well.
		tag, err := tx.Exec(ctx, `INSERT INTO sp_acceptance (namespace, acc, qid, state, deadline, report) SELECT $1, $2, $3, 'prepared', $4, $5
			WHERE NOT EXISTS (SELECT 1 FROM sp_job WHERE namespace = $1 AND qid = $3) AND NOT EXISTS (SELECT 1 FROM sp_block WHERE namespace = $1 AND qid = $3)
			ON CONFLICT (namespace, qid) DO NOTHING`,
			s.cfg.Namespace, string(acc), string(qid), micro(s.clamp(deadline)), report)
		if err != nil {
			return err
		}

		if tag.RowsAffected() == 0 {
			return queue.ErrConflict
		}

		_, err = tx.Exec(ctx, "UPDATE sp_counter SET messages = messages + 1 WHERE namespace = $1", s.cfg.Namespace)

		return err
	})
	if err != nil && !errors.Is(err, queue.ErrReleased) {
		return "", err
	}

	return qid, err
}

// headroom is the report headroom beyond limit for a report, else zero.
func headroom(report bool, limit int64) int64 {
	if !report {
		return 0
	}

	return queue.ReportHeadroom(limit)
}

// stateErr answers Prepare and WriteContent for an existing acceptance.
func stateErr(state string) error {
	switch state {
	case string(queue.ClarifyAborted):
		return queue.ErrAborted
	case string(queue.ClarifyReleased):
		return queue.ErrReleased
	}

	return nil
}

// WriteContent stores the content of a prepared acceptance in blocks, at
// most groupBlocks per transaction, reading each group before the
// transaction starts. A repeat after a complete write is idempotent for
// identical bytes and queue.ErrConflict otherwise.
func (s *Store) WriteContent(ctx context.Context, acc queue.AcceptanceID, r io.Reader) (int64, string, error) {
	w, complete, err := s.startWrite(ctx, acc)
	if err != nil {
		return 0, "", err
	}

	if complete != nil {
		return compare(r, *complete)
	}

	n, sum, err := s.writeBlocks(ctx, acc, w, r)

	s.mu.Lock()
	delete(s.writing, string(acc))
	s.mu.Unlock()

	if err != nil {
		// Nothing publishable stays behind; a failed cleanup leaves blocks
		// that the next write, Abort or Sweep removes.
		cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), s.cfg.Conn.StatementTimeout)
		if s.inTx(cctx, "drop content", func(tx pgx.Tx) error {
			if err := s.prepared(cctx, tx, acc, w); err != nil {
				return err // the blocks are another writer's, or nobody's
			}

			return s.clearSeal(cctx, tx, acc)
		}) == nil {
			_ = s.purge(cctx, acc, w.id)
		}

		cancel()

		return 0, "", err
	}

	return n, sum, nil
}

type written struct {
	len int64
	sum string
}

// startWrite marks the acceptance as being written, or returns its
// complete content's length and checksum.
func (s *Store) startWrite(ctx context.Context, acc queue.AcceptanceID) (*write, *written, error) {
	var complete *written

	err := s.inTx(ctx, "write content", func(tx pgx.Tx) error {
		a, err := s.acceptanceFor(ctx, tx, acc)

		switch {
		case errors.Is(err, errNoRow):
			return queue.ErrUnknownAcceptance
		case err != nil:
			return err
		case a.state != string(queue.ClarifyPrepared):
			return stateErr(a.state)
		case a.len != nil:
			complete = &written{*a.len, *a.sum}
		}

		return nil
	})
	if err != nil || complete != nil {
		return nil, complete, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.writing[string(acc)] != nil {
		return nil, nil, queue.ErrConflict
	}

	w := &write{id: s.id()}
	s.writing[string(acc)] = w

	return w, nil, nil
}

// compare hashes a repeated stream against the complete content.
func compare(r io.Reader, c written) (int64, string, error) {
	h := sha256.New()

	n, err := io.Copy(h, r)
	if err != nil {
		return 0, "", err
	}

	if n != c.len || hex.EncodeToString(h.Sum(nil)) != c.sum {
		return 0, "", queue.ErrConflict
	}

	return c.len, c.sum, nil
}

// writeBlocks replaces any partial blocks and writes the stream.
func (s *Store) writeBlocks(ctx context.Context, acc queue.AcceptanceID, w *write, r io.Reader) (int64, string, error) {
	if err := s.inTx(ctx, "write content", func(tx pgx.Tx) error {
		if err := s.prepared(ctx, tx, acc, w); err != nil {
			return err
		}

		if _, err := tx.Exec(ctx, "UPDATE sp_acceptance SET writer = $3 WHERE namespace = $1 AND acc = $2", s.cfg.Namespace, string(acc), w.id); err != nil {
			return err
		}

		return s.clearSeal(ctx, tx, acc)
	}); err != nil {
		return 0, "", err
	}

	w.begun = true

	if err := s.purge(ctx, acc, w.id); err != nil {
		return 0, "", err
	}

	h := sha256.New()

	var n int64

	for seq := 0; ; seq += groupBlocks {
		group, err := readGroup(io.TeeReader(r, h), s.cfg.Tuning.ChunkBytes)
		if err != nil {
			return 0, "", err
		}

		if len(group) == 0 {
			break
		}

		if err := s.inTx(ctx, "write content", func(tx pgx.Tx) error { return s.insertGroup(ctx, tx, acc, w, seq, group) }); err != nil {
			return 0, "", err
		}

		for _, b := range group {
			n += int64(len(b))
		}
	}

	sum := hex.EncodeToString(h.Sum(nil))

	err := s.inTx(ctx, "write content", func(tx pgx.Tx) error {
		if err := s.prepared(ctx, tx, acc, w); err != nil {
			return err
		}

		_, err := tx.Exec(ctx, "UPDATE sp_acceptance SET len = $3, sum = $4 WHERE namespace = $1 AND acc = $2", s.cfg.Namespace, string(acc), n, sum)

		return err
	})

	return n, sum, err
}

// readGroup reads up to groupBlocks blocks; fewer at the end of the stream.
func readGroup(r io.Reader, chunk int64) ([][]byte, error) {
	var group [][]byte

	for range groupBlocks {
		b := make([]byte, chunk)

		n, err := io.ReadFull(r, b)
		if n > 0 {
			group = append(group, b[:n])
		}

		switch {
		case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
			return group, nil
		case err != nil:
			return nil, err
		}
	}

	return group, nil
}

// prepared checks, under the row lock, that the acceptance is still
// prepared and this process's write was not dropped.
func (s *Store) prepared(ctx context.Context, tx pgx.Tx, acc queue.AcceptanceID, w *write) error {
	_, err := s.preparedReport(ctx, tx, acc, w)

	return err
}

// preparedReport is prepared that also reports a generated report's
// acceptance (M3.5 WP-4b).
func (s *Store) preparedReport(ctx context.Context, tx pgx.Tx, acc queue.AcceptanceID, w *write) (bool, error) {
	a, err := s.acceptanceFor(ctx, tx, acc)

	switch {
	case errors.Is(err, errNoRow):
		return false, queue.ErrAborted
	case err != nil:
		return false, err
	case a.state != string(queue.ClarifyPrepared):
		return false, queue.ErrAborted
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if w.dropped {
		return false, queue.ErrAborted
	}

	if w.begun && a.writer != w.id {
		return false, queue.ErrConflict // another manager writes it anew
	}

	return a.report, nil
}

// insertGroup stores one group of blocks and charges it against MaxBytes.
func (s *Store) insertGroup(ctx context.Context, tx pgx.Tx, acc queue.AcceptanceID, w *write, seq int, group [][]byte) error {
	report, err := s.preparedReport(ctx, tx, acc, w)
	if err != nil {
		return err
	}

	var size int64
	for _, b := range group {
		size += int64(len(b))
	}

	var used, staged int64
	if err := tx.QueryRow(ctx, `UPDATE sp_counter SET prepared_bytes = prepared_bytes + $2 WHERE namespace = $1
		RETURNING bytes + prepared_bytes, prepared_bytes`, s.cfg.Namespace, size).Scan(&used, &staged); err != nil {
		return err
	}

	if limit := s.cfg.Tuning.MaxStagedBytes; limit > 0 && staged > limit+headroom(report, limit) {
		return queue.ErrFull
	}

	if limit := s.cfg.MaxBytes; limit > 0 && used > limit+headroom(report, limit) {
		return queue.ErrFull
	}

	qid, err := s.qidOf(ctx, tx, acc)
	if err != nil {
		return err
	}

	return s.insertBlocks(ctx, tx, qid, seq, group)
}

func (s *Store) insertBlocks(ctx context.Context, tx pgx.Tx, qid string, seq int, group [][]byte) error {
	for i, b := range group {
		if _, err := tx.Exec(ctx, "INSERT INTO sp_block (namespace, qid, seq, len, data) VALUES ($1, $2, $3, $4, $5)",
			s.cfg.Namespace, qid, seq+i, len(b), b); err != nil {
			return err
		}
	}

	return nil
}

// Occupancy is queue.Store's, from the counters; content of an aborted preparation
// counts until it is deleted.
func (s *Store) Occupancy(ctx context.Context) (queue.Occupancy, error) {
	var u queue.Occupancy

	err := s.inTx(ctx, "usage", func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "SELECT messages, bytes + prepared_bytes, prepared_bytes FROM sp_counter WHERE namespace = $1", s.cfg.Namespace).Scan(&u.Messages, &u.Bytes, &u.Staged)
	})

	return u, err
}

func (s *Store) qidOf(ctx context.Context, tx pgx.Tx, acc queue.AcceptanceID) (string, error) {
	var qid string

	err := tx.QueryRow(ctx, "SELECT qid FROM sp_acceptance WHERE namespace = $1 AND acc = $2", s.cfg.Namespace, string(acc)).Scan(&qid)

	return qid, err
}

// clearSeal removes a prepared acceptance's seal (length and checksum)
// before any of its blocks go, so that a seal never outlives its blocks;
// the blocks follow in bounded batches.
func (s *Store) clearSeal(ctx context.Context, tx pgx.Tx, acc queue.AcceptanceID) error {
	_, err := tx.Exec(ctx, "UPDATE sp_acceptance SET len = NULL, sum = NULL WHERE namespace = $1 AND acc = $2 AND state = 'prepared'",
		s.cfg.Namespace, string(acc))

	return err
}

// blocksComplete checks, under the acceptance's row lock, that its blocks
// run from 0 without a gap and add up to length (ARCHITECTURE "Atomic
// release").
func (s *Store) blocksComplete(ctx context.Context, tx pgx.Tx, qid string, length int64) error {
	var n, top, total int64

	if err := tx.QueryRow(ctx, "SELECT count(*), coalesce(max(seq), -1), coalesce(sum(len), 0) FROM sp_block WHERE namespace = $1 AND qid = $2",
		s.cfg.Namespace, qid).Scan(&n, &top, &total); err != nil {
		return err
	}

	if top != n-1 || total != length {
		return queue.ErrConflict
	}

	return nil
}

// envSum identifies an envelope for an idempotent repeat of Publish.
func envSum(env queue.Envelope) string {
	// Advice may differ at a repetition; the first class stands.
	env.Class, env.Trace = "", ""

	// A report's is made from its original's record, which may end meanwhile.
	if env.Report != nil {
		env.Provenance = ""
	}

	b, _ := json.Marshal(env) //nolint:errchkjson // strings and bools only

	h := sha256.Sum256(b)

	return hex.EncodeToString(h[:])
}

// Publish releases a prepared acceptance as a job in one transaction.
func (s *Store) Publish(ctx context.Context, acc queue.AcceptanceID, env queue.Envelope, length int64, sum string, policy queue.RetryPolicy) (queue.QueueID, error) {
	if err := policy.Validate(); err != nil {
		return "", err
	}

	var (
		qid      queue.QueueID
		replayed bool
	)

	err := s.inTx(ctx, "publish", func(tx pgx.Tx) error {
		a, err := s.acceptanceFor(ctx, tx, acc)

		switch {
		case errors.Is(err, errNoRow):
			return queue.ErrUnknownAcceptance
		case err != nil:
			return err
		case a.state == string(queue.ClarifyAborted):
			return queue.ErrAborted
		case a.state == string(queue.ClarifyReleased):
			if *a.len != length || *a.sum != sum || *a.env != envSum(env) {
				return queue.ErrConflict
			}

			qid = queue.QueueID(a.qid)

			return nil
		case !releasable(a, &env, length, sum):
			return queue.ErrConflict
		case s.now().After(a.deadline):
			return queue.ErrAborted // what nobody published in time is not published late
		}

		first, err := s.firstOf(ctx, tx, &env, a.qid)
		if err != nil {
			return err
		}

		// A repetition commits nothing but its receipt's later expiry.
		if first != "" {
			qid, replayed = first, true

			return nil
		}

		qid = queue.QueueID(a.qid)

		return s.release(ctx, tx, acc, a.qid, env, length, sum, policy)
	})
	switch {
	case err != nil:
		return "", err
	case replayed:
		return qid, queue.ErrReplayed
	default:
		return qid, nil
	}
}

// firstOf records what makes a repetition of env known, or returns the queue ID
// of its first publication.
func (s *Store) firstOf(ctx context.Context, tx pgx.Tx, env *queue.Envelope, qid string) (queue.QueueID, error) {
	if first, err := s.claimCopy(ctx, tx, env.Copy, qid); err != nil || first != "" {
		return first, err
	}

	return s.claimSubmission(ctx, tx, env, qid)
}

// claimCopy records the receipt of a prepared copy for qid in the release
// transaction, or returns the queue ID of the receipt that exists, whose
// expiry it extends: a concurrent publication of the same copy waits on
// the row until the first one ends. It also deletes a bounded batch of
// outlived receipts, and always this copy's own.
func (s *Store) claimCopy(ctx context.Context, tx pgx.Tx, c *queue.Copy, qid string) (queue.QueueID, error) {
	if c == nil {
		return "", nil
	}

	ns, now := s.cfg.Namespace, s.now()

	if _, err := tx.Exec(ctx, `DELETE FROM sp_copy_receipt WHERE namespace = $1 AND id = $2 AND expires <= $3`, ns, c.ID, micro(now)); err != nil {
		return "", err
	}

	if _, err := tx.Exec(ctx, `DELETE FROM sp_copy_receipt WHERE ctid IN (SELECT ctid FROM sp_copy_receipt WHERE namespace = $1 AND expires <= $2 LIMIT 64 FOR UPDATE SKIP LOCKED)`,
		ns, micro(now)); err != nil {
		return "", err
	}

	var binding, first string

	// An expired grant finds its receipt but gets no new one.
	if !now.Before(c.Expires) {
		err := tx.QueryRow(ctx, `SELECT binding, qid FROM sp_copy_receipt WHERE namespace = $1 AND id = $2`, ns, c.ID).Scan(&binding, &first)

		switch {
		case errors.Is(err, pgx.ErrNoRows):
			return "", queue.ErrCopyExpired
		case err != nil:
			return "", err
		}

		return claimed(c, binding, first)
	}

	if err := tx.QueryRow(ctx, `INSERT INTO sp_copy_receipt AS r (namespace, id, binding, qid, expires) VALUES ($1, $2, $3, $4, $5)
		ON CONFLICT (namespace, id) DO UPDATE SET expires = CASE WHEN r.binding = excluded.binding THEN greatest(r.expires, excluded.expires) ELSE r.expires END
		RETURNING binding, qid`,
		ns, c.ID, c.Binding, qid, micro(c.Expires.Add(queue.CopyReceiptSlack))).Scan(&binding, &first); err != nil {
		return "", err
	}

	if first == qid {
		return "", nil
	}

	return claimed(c, binding, first)
}

// claimed answers a copy whose receipt exists.
func claimed(c *queue.Copy, binding, first string) (queue.QueueID, error) {
	if binding != c.Binding {
		return "", queue.ErrCopyConflict
	}

	return queue.QueueID(first), nil
}

// releasable checks a publication against its prepared acceptance. An
// acceptance prepared with the report headroom publishes only a report.
func releasable(a acceptance, env *queue.Envelope, length int64, sum string) bool {
	return a.len != nil && *a.len == length && *a.sum == sum && len(env.Recipients) > 0 && len(env.Recipients) <= maxRecipients &&
		(!a.report || env.Report != nil)
}

// release checks the blocks, then writes the job, its recipients and the
// acceptance's new state.
func (s *Store) release(ctx context.Context, tx pgx.Tx, acc queue.AcceptanceID, qid string, env queue.Envelope, length int64, sum string, policy queue.RetryPolicy) error {
	now := s.now()

	if err := s.blocksComplete(ctx, tx, qid, length); err != nil {
		return err
	}

	if err := s.charge(ctx, tx, env, now); err != nil {
		return err
	}

	if env.Report != nil {
		if err := s.discharge(ctx, tx, env.Report); err != nil {
			return err
		}
	}

	if err := s.holdable(ctx, tx, env.Hold, length); err != nil {
		return err
	}

	j := queue.Job{QID: qid, Acc: string(acc), Env: env, Len: length, Sum: sum, AcceptedAt: now, Expires: now.Add(policy.MaxAge), MaxAttempts: policy.MaxAttempts}
	expand := env.ExpandedOrigins()

	// A lifetime handed over is on this host's clock, the job on the namespace's.
	life := env
	life.Recipients = slices.Clone(env.Recipients)

	for i, r := range life.Recipients {
		if !r.Expires.IsZero() {
			life.Recipients[i].Expires = s.shared(r.Expires)
		}
	}

	var removed []int

	for i, r := range env.Recipients {
		st := life.Initial(i, now, j.Expires)
		st.ExpandPending = len(expand[i]) > 0
		j.Rcpts = append(j.Rcpts, st)

		if r.Removed != nil {
			e := queue.Event{Recipient: i, At: now, Route: r.Route, State: st.State, Code: st.Code, Enhanced: st.Enhanced, Reason: st.Reason, Evidence: queue.RemovalEvidence(r.Removed.Source)}
			if err := s.insertEvent(ctx, tx, qid, e); err != nil {
				return err
			}

			removed = append(removed, i)
		}
	}

	if err := s.pruneEvents(ctx, tx, qid, removed); err != nil {
		return err
	}

	if err := s.insertJob(ctx, tx, j); err != nil {
		return err
	}

	return s.settleRelease(ctx, tx, acc, qid, env, length)
}

// insertJob writes a job and its recipients as they are.
func (s *Store) insertJob(ctx context.Context, tx pgx.Tx, j queue.Job) error {
	ns, env := s.cfg.Namespace, j.Env

	reportOf, err := optJSON(env.Report)
	if err != nil {
		return err
	}

	hold, err := optJSON(env.Hold)
	if err != nil {
		return err
	}

	if _, err := tx.Exec(ctx, `INSERT INTO sp_job (namespace, qid, acc, env_from, eight_bit, len, sum, accepted_at, expires, max_attempts, env_account, env_sender, require_tls, env_ret, env_envid, report_of, smtputf8, utf8_header, tls_optional, redirect_input, prepared, redirect_marker, redirect_route, return_routes, forward_routes, return_bindings, dkim2, class, trace, provenance, hold, hook_data, content_released)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, NULLIF($11, ''), NULLIF($12, ''), $13, NULLIF($14, ''), NULLIF($15, ''), $16, $17, $18, $19, $20, $21, $22, $23, $24, $25, $26, $27, $28, $29, $30, $31, $32, $33)`,
		ns, j.QID, j.Acc, env.From, env.EightBit, j.Len, j.Sum, micro(j.AcceptedAt), micro(j.Expires), j.MaxAttempts, env.Account, env.Sender, env.RequireTLS, env.Ret, env.EnvID, reportOf, env.SMTPUTF8, env.UTF8Header, env.TLSOptional, env.RedirectInput, env.Prepared, env.RedirectMarker, env.RedirectRoute, nonNil(env.ReturnRoutes), nonNil(env.ForwardRoutes), nonNil(env.ReturnBindings), env.DKIM2, env.Class, env.Trace, env.Provenance, hold, env.HookData, j.ContentReleased); err != nil {
		return err
	}

	rows := make([][]any, len(env.Recipients))
	split := env.SplitOrigins()

	for i, r := range env.Recipients {
		var via *string

		if len(r.Via) > 0 {
			if via, err = optJSON(&r.Via); err != nil {
				return err
			}
		}

		st := j.Rcpts[i]

		var binding *string
		if st.Binding != "" {
			binding = &st.Binding
		}

		rows[i] = []any{
			ns, j.QID, i, r.Original, r.Effective, j.RouteOf(i), string(st.State), st.Attempts, st.Failures, nullMicro(st.Due), int64(st.Base), st.Risk, st.Doubt,
			st.Code, st.Enhanced, st.Reason, st.ReportPending, nullMicro(st.Expires), nonNil(st.Locks), nullMicro(st.PausedAt), int64(st.Remaining),
			via, r.Hidden(), !env.OwesFailureReport(i), r.WantsSuccessReport(split), env.From != "" && r.WantsDelayReport(),
			st.DelayPending, st.DelayDone, nullMicro(st.DelayAt), st.ExpandPending, binding, st.Selected, st.Override,
		}
	}

	_, err = tx.CopyFrom(ctx, pgx.Identifier{"sp_recipient"}, []string{
		"namespace", "qid", "r", "original", "effective", "route", "state", "attempts", "failures", "due", "base", "risk", "doubt",
		"code", "enhanced", "reason", "report_pending", "expires", "locks", "paused_at", "remaining",
		"via", "hidden", "no_report", "success", "delay",
		"delay_pending", "delay_done", "delay_at", "expand_pending", "binding", "selected", "override",
	}, pgx.CopyFromRows(rows))

	return err
}

func (s *Store) insertEvent(ctx context.Context, tx pgx.Tx, qid string, e queue.Event) error {
	_, err := tx.Exec(ctx, `INSERT INTO sp_event (namespace, qid, r, attempt, at, route, state, code, enhanced, reason, evidence) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)`,
		s.cfg.Namespace, qid, e.Recipient, e.Attempt, micro(e.At), e.Route, string(e.State), e.Code, e.Enhanced, e.Reason, e.Evidence)

	return err
}

// optJSON encodes a value for a column that is NULL without one.
func optJSON[T any](v *T) (*string, error) {
	if v == nil {
		return nil, nil //nolint:nilnil // SQL NULL
	}

	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}

	t := string(b)

	return &t, nil
}

// settleRelease ends the release: the acceptance's new state, the counters and a
// hold at acceptance.
func (s *Store) settleRelease(ctx context.Context, tx pgx.Tx, acc queue.AcceptanceID, qid string, env queue.Envelope, length int64) error {
	ns := s.cfg.Namespace

	if _, err := tx.Exec(ctx, `UPDATE sp_acceptance SET state = 'released', env_sum = $3 WHERE namespace = $1 AND acc = $2`, ns, string(acc), envSum(env)); err != nil {
		return err
	}

	if _, err := tx.Exec(ctx, `UPDATE sp_counter SET bytes = bytes + $2, prepared_bytes = prepared_bytes - $2 WHERE namespace = $1`, ns, length); err != nil || env.Hold == nil {
		return err
	}

	_, _, err := s.hold(ctx, tx, qid, nil, queue.LockQuarantine, false, "")

	return err
}

// holdable checks that the hold area has room for a hold at acceptance.
// The namespace's counter row serializes the publications that check.
func (s *Store) holdable(ctx context.Context, tx pgx.Tx, h *queue.AcceptHold, length int64) error {
	if h == nil {
		return nil
	}

	if _, err := tx.Exec(ctx, `SELECT 1 FROM sp_counter WHERE namespace = $1 FOR UPDATE`, s.cfg.Namespace); err != nil {
		return err
	}

	var messages, bytes int64

	if err := tx.QueryRow(ctx, `SELECT count(*), coalesce(sum(len), 0) FROM sp_job j WHERE j.namespace = $1 AND j.qid IN (SELECT qid FROM sp_recipient
			WHERE namespace = $1 AND cardinality(locks) > 0 AND state NOT IN ('delivered', 'relayed', 'failed'))`, s.cfg.Namespace).Scan(&messages, &bytes); err != nil {
		return err
	}

	if !s.cfg.Hold.Admits(messages, bytes, length) {
		return queue.ErrHoldFull
	}

	return nil
}

// discharge clears the report obligation of the recipients a generated
// report covers, in the release transaction: every one must still owe a
// report, or nothing is published (M3.5 WP-2). The original's content
// may go afterwards.
func (s *Store) discharge(ctx context.Context, tx pgx.Tx, r *queue.ReportOf) error {
	var n int

	if err := tx.QueryRow(ctx, `SELECT count(*) FROM sp_recipient WHERE namespace = $1 AND qid = $2`, s.cfg.Namespace, string(r.QueueID)).Scan(&n); err != nil {
		return err
	}

	if !queue.ValidReportOf(r, n) {
		return queue.ErrConflict
	}

	idx := make([]int32, len(r.Recipients))
	for k, i := range r.Recipients {
		idx[k] = int32(i) //nolint:gosec // bounded by ValidReportOf
	}

	// A delay notice discharges open recipients' delay obligation (M3.5
	// WP-3b), any other report final ones.
	q := `UPDATE sp_recipient SET report_pending = false WHERE namespace = $1 AND qid = $2 AND r = ANY($3) AND report_pending`

	switch {
	case r.Delayed:
		q = `UPDATE sp_recipient SET delay_pending = false WHERE namespace = $1 AND qid = $2 AND r = ANY($3) AND delay_pending
			AND state NOT IN ('delivered', 'relayed', 'failed')`
	case r.Expanded:
		// An expanded report discharges its obligation in any state (M3.5
		// WP-3c).
		q = `UPDATE sp_recipient SET expand_pending = false WHERE namespace = $1 AND qid = $2 AND r = ANY($3) AND expand_pending`
	}

	tag, err := tx.Exec(ctx, q, s.cfg.Namespace, string(r.QueueID), idx)
	if err != nil {
		return err
	}

	if tag.RowsAffected() != int64(len(idx)) {
		return queue.ErrConflict
	}

	return s.releaseContent(ctx, tx, string(r.QueueID))
}

// charge checks the publication's quota charges together and records
// them in the release transaction: all fit, or the release is refused
// with nothing recorded (ARCHITECTURE "Acceptance and concurrency"). The
// namespace's counter row, locked first, serializes them. Usage is
// summed in the database per window, and each
// publication deletes a bounded batch of expired rows of any key, so a
// key that is never charged again does not stay.
func (s *Store) charge(ctx context.Context, tx pgx.Tx, env queue.Envelope, now time.Time) error {
	charges := queue.Charges(s.cfg.Quotas, env)
	if len(charges) == 0 {
		return nil
	}

	// Concurrent releases read the same usage under READ COMMITTED: the
	// namespace's counter row serializes those that charge.
	if _, err := tx.Exec(ctx, `SELECT 1 FROM sp_counter WHERE namespace = $1 FOR UPDATE`, s.cfg.Namespace); err != nil {
		return err
	}

	// A charge no wait admits decides before one that only has to wait.
	for _, c := range charges {
		if queue.Exceeds(s.cfg.Quotas, c) {
			return queue.ErrRateLimitExceeded
		}
	}

	for _, c := range charges {
		var qerr error

		usage := func(w time.Duration) queue.Usage {
			var u queue.Usage

			if err := tx.QueryRow(ctx, `SELECT coalesce(sum(messages), 0), coalesce(sum(accepted), 0), coalesce(sum(final), 0), coalesce(sum(bytes), 0)
				FROM sp_quota WHERE namespace = $1 AND key = $2 AND at > $3`, s.cfg.Namespace, c.Key, micro(now.Add(-w))).Scan(&u.Messages, &u.Accepted, &u.Final, &u.Bytes); err != nil && qerr == nil {
				qerr = err
			}

			return u
		}

		ok := queue.Admits(s.cfg.Quotas, c, usage)

		switch {
		case qerr != nil:
			return qerr
		case !ok:
			return queue.ErrRateLimited
		}
	}

	if _, err := tx.Exec(ctx, `DELETE FROM sp_quota WHERE ctid IN (SELECT ctid FROM sp_quota WHERE namespace = $1 AND at <= $2 LIMIT 64)`,
		s.cfg.Namespace, micro(now.Add(-queue.QuotaHorizon))); err != nil {
		return err
	}

	// Charges of a key within one bucket (a thousandth of the shortest
	// window) share a row, as in the file store; the lock above
	// serializes them. The row moves to the latest charge,
	// so it never ages out early, and exactly one row takes the charge.
	at := micro(now)

	for _, c := range charges {
		start := micro(now.Truncate(max(c.Bucket, queue.MinBucket)))

		tag, err := tx.Exec(ctx, `UPDATE sp_quota SET at = greatest(at, $7), messages = messages + $4, accepted = accepted + $5, final = final + $6, bytes = bytes + $8
			WHERE ctid = (SELECT ctid FROM sp_quota WHERE namespace = $1 AND key = $2 AND at >= $3 ORDER BY at DESC LIMIT 1)`,
			s.cfg.Namespace, c.Key, start, c.Messages, c.Accepted, c.Final, at, c.Bytes)
		if err != nil {
			return err
		}

		if tag.RowsAffected() > 0 {
			continue
		}

		if _, err := tx.Exec(ctx, `INSERT INTO sp_quota (namespace, key, at, messages, accepted, final, bytes) VALUES ($1, $2, $3, $4, $5, $6, $7)`,
			s.cfg.Namespace, c.Key, at, c.Messages, c.Accepted, c.Final, c.Bytes); err != nil {
			return err
		}
	}

	return nil
}

// Abort makes an acceptance permanently unpublishable and removes its
// content. It refuses a released acceptance; an unknown one is locked.
func (s *Store) Abort(ctx context.Context, acc queue.AcceptanceID, deadline time.Time) error {
	err := s.inTx(ctx, "abort", func(tx pgx.Tx) error {
		a, err := s.acceptanceFor(ctx, tx, acc)

		switch {
		case err == nil && a.state == string(queue.ClarifyReleased):
			return queue.ErrReleased
		case err == nil && a.state == string(queue.ClarifyAborted):
			return nil
		case err == nil:
			return s.abortPrepared(ctx, tx, acc)
		case !errors.Is(err, errNoRow):
			return err
		case !queue.ValidID(string(acc)):
			return queue.ErrUnknownAcceptance
		}

		var locks int64
		if err := tx.QueryRow(ctx, "SELECT count(*) FROM sp_acceptance WHERE namespace = $1 AND state = 'aborted'", s.cfg.Namespace).Scan(&locks); err != nil {
			return err
		}

		if locks >= maxAbortLocks {
			return queue.ErrFull
		}

		_, err = tx.Exec(ctx, "INSERT INTO sp_acceptance (namespace, acc, state, deadline) VALUES ($1, $2, 'aborted', $3)",
			s.cfg.Namespace, string(acc), micro(s.clamp(deadline)))

		return err
	})
	if err == nil {
		s.dropWrite(acc)
	}

	return err
}

// abortPrepared aborts a prepared acceptance: blocks, counters, state.
func (s *Store) abortPrepared(ctx context.Context, tx pgx.Tx, acc queue.AcceptanceID) error {
	qid, err := s.qidOf(ctx, tx, acc)
	if err != nil {
		return err
	}

	// The aborted preparation's blocks are marked and deleted in batches;
	// its seal goes now.
	if err := s.mark(ctx, tx, qid, kindPrepared); err != nil {
		return err
	}

	if _, err := tx.Exec(ctx, "UPDATE sp_acceptance SET state = 'aborted', len = NULL, sum = NULL WHERE namespace = $1 AND acc = $2", s.cfg.Namespace, string(acc)); err != nil {
		return err
	}

	_, err = tx.Exec(ctx, "UPDATE sp_counter SET messages = messages - 1 WHERE namespace = $1", s.cfg.Namespace)

	return err
}

// dropWrite makes an in-flight write of acc fail.
func (s *Store) dropWrite(acc queue.AcceptanceID) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if w := s.writing[string(acc)]; w != nil {
		w.dropped = true
	}
}

// Clarify reports the durable state of an acceptance. For a released one a
// non-empty sum must match.
func (s *Store) Clarify(ctx context.Context, acc queue.AcceptanceID, sum string) (queue.Clarification, queue.QueueID, error) {
	st, qid := queue.ClarifyUnknown, queue.QueueID("")

	err := s.inTx(ctx, "clarify", func(tx pgx.Tx) error {
		a, err := s.acceptanceFor(ctx, tx, acc)

		switch {
		case errors.Is(err, errNoRow):
			return nil
		case err != nil:
			return err
		case a.state == string(queue.ClarifyReleased) && sum != "" && sum != *a.sum:
			return queue.ErrConflict
		}

		st, qid = queue.Clarification(a.state), queue.QueueID(a.qid)

		return nil
	})
	if err != nil {
		return queue.ClarifyUnknown, "", err
	}

	return st, qid, nil
}

// Sweep aborts prepared acceptances past their deadline and forgets
// acceptance records queue.OrphanGrace after their deadline; a released
// one only together with its finished job. It handles at most batch rows
// and reports whether more remain.
func (s *Store) Sweep(ctx context.Context) (bool, error) {
	now := s.now()

	var accs []string

	// Only rows sweepOne acts on: a released acceptance whose job still needs
	// something would otherwise fill every batch. A preparation still being
	// written goes too once its time is over: nothing can publish it any more,
	// and its writer finds it aborted.
	err := s.inTx(ctx, "sweep", func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT a.acc FROM sp_acceptance a WHERE a.namespace = $1 AND (
				(a.state = 'prepared' AND a.deadline < $2)
				OR (a.state = 'aborted' AND a.deadline < $3 AND NOT EXISTS (SELECT 1 FROM sp_deletion d WHERE d.namespace = a.namespace AND d.qid = a.qid))
				OR (a.state = 'released' AND a.deadline < $3
					AND NOT EXISTS (SELECT 1 FROM sp_deletion d WHERE d.namespace = a.namespace AND d.qid = a.qid)
					AND NOT EXISTS (SELECT 1 FROM sp_job j
					WHERE j.namespace = a.namespace AND j.qid = a.qid AND (NOT j.content_released OR EXISTS (SELECT 1 FROM sp_recipient r
						WHERE r.namespace = j.namespace AND r.qid = j.qid AND (r.state NOT IN ('delivered', 'relayed', 'failed') OR r.report_pending OR r.expand_pending))))))
			ORDER BY a.deadline, a.acc LIMIT $4`, s.cfg.Namespace, micro(now), micro(now.Add(-s.cfg.Tuning.OrphanGrace)), batch)
		if err != nil {
			return err
		}

		accs, err = pgx.CollectRows(rows, pgx.RowTo[string])

		return err
	})
	if err != nil {
		return false, err
	}

	for _, acc := range accs {
		if err := s.sweepOne(ctx, queue.AcceptanceID(acc), now); err != nil {
			return false, err
		}
	}

	more, err := s.sweepSubmissions(ctx, now)

	return more || len(accs) == batch, err
}

func (s *Store) sweepOne(ctx context.Context, acc queue.AcceptanceID, now time.Time) error {
	return s.inTx(ctx, "sweep", func(tx pgx.Tx) error {
		a, err := s.acceptanceFor(ctx, tx, acc)
		if err != nil {
			return ignoreNoRow(err)
		}

		forget := a.deadline.Add(s.cfg.Tuning.OrphanGrace).Before(now)

		switch {
		case a.state == string(queue.ClarifyPrepared) && a.deadline.Before(now):
			return s.abortPrepared(ctx, tx, acc)
		case a.state == string(queue.ClarifyAborted) && forget:
			if pending, err := s.pendingDeletion(ctx, tx, a.qid); err != nil || pending {
				return err
			}

			return s.forget(ctx, tx, acc, "")
		case a.state == string(queue.ClarifyReleased) && forget:
			done, err := s.finished(ctx, tx, a.qid)
			if err != nil || !done {
				return err
			}

			return s.forget(ctx, tx, acc, a.qid)
		}

		return nil
	})
}

// finished reports a job that needs nothing more: content released, every
// recipient final, no report pending.
func (s *Store) finished(ctx context.Context, tx pgx.Tx, qid string) (bool, error) {
	var open bool

	err := tx.QueryRow(ctx, `SELECT NOT j.content_released OR EXISTS (SELECT 1 FROM sp_recipient r
			WHERE r.namespace = j.namespace AND r.qid = j.qid AND (r.state NOT IN ('delivered', 'relayed', 'failed') OR r.report_pending OR r.expand_pending))
			OR EXISTS (SELECT 1 FROM sp_deletion d WHERE d.namespace = j.namespace AND d.qid = j.qid)
		FROM sp_job j WHERE j.namespace = $1 AND j.qid = $2`, s.cfg.Namespace, qid).Scan(&open)
	if errors.Is(err, pgx.ErrNoRows) {
		return true, nil
	}

	return !open, err
}

func (s *Store) forget(ctx context.Context, tx pgx.Tx, acc queue.AcceptanceID, qid string) error {
	ns := s.cfg.Namespace

	if qid != "" {
		if _, err := tx.Exec(ctx, "UPDATE sp_submission SET ended = $3 WHERE namespace = $1 AND qid = $2", ns, qid, micro(s.now())); err != nil {
			return err
		}

		for _, q := range []string{
			"DELETE FROM sp_event WHERE namespace = $1 AND qid = $2",
			"DELETE FROM sp_recipient WHERE namespace = $1 AND qid = $2",
			"DELETE FROM sp_job WHERE namespace = $1 AND qid = $2",
		} {
			if _, err := tx.Exec(ctx, q, ns, qid); err != nil {
				return err
			}
		}
	}

	_, err := tx.Exec(ctx, "DELETE FROM sp_acceptance WHERE namespace = $1 AND acc = $2", ns, string(acc))

	return err
}

func ignoreNoRow(err error) error {
	if errors.Is(err, errNoRow) {
		return nil
	}

	return err
}

// pendingDeletion reports whether qid still has a deletion mark; the
// acceptance and its rows stay until the mark is gone (ARCHITECTURE
// "Releasing message content": remove the marking only after cleanup).
func (s *Store) pendingDeletion(ctx context.Context, tx pgx.Tx, qid string) (bool, error) {
	if qid == "" {
		return false, nil
	}

	var pending bool

	err := tx.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM sp_deletion WHERE namespace = $1 AND qid = $2)", s.cfg.Namespace, qid).Scan(&pending)

	return pending, err
}
