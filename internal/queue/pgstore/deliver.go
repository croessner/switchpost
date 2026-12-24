package pgstore

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"sort"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/croessner/switchpost/internal/ipc/queuewire"
	"github.com/croessner/switchpost/internal/queue"
)

// selectPage bounds the jobs one Select query reads.
const selectPage = 256

// Cursor returns the number of successful assignments.
func (s *Store) Cursor(ctx context.Context) (int64, error) {
	var c int64

	err := s.inTx(ctx, "cursor", func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "SELECT cursor FROM sp_counter WHERE namespace = $1", s.cfg.Namespace).Scan(&c)
	})

	return c, err
}

// dueRow is the keyset position of a selection page: one due recipient.
type dueRow struct {
	qid string
	due int64
	r   int
}

// Select lists due work in due order, at most limit groups that keep
// accepts. It pages through due recipients by (due, qid, r) on the due
// index, so a page costs its own rows whatever lies behind it (M2.5
// measurement: grouping all due rows per page grew with the square of a
// paused backlog). A job enters at its earliest due recipient and its
// groups are built from all its due recipients then, so a group is never
// split across pages; later rows of a job already seen
// are skipped. keep runs outside any transaction.
func (s *Store) Select(ctx context.Context, limit int, keep func(c *queue.Candidate) bool) ([]queue.Candidate, error) {
	if limit <= 0 {
		return nil, s.latched()
	}

	now := s.now()

	var out []queue.Candidate

	after := dueRow{due: -1 << 62, r: -1}
	seen := map[string]bool{}

	for len(out) < limit {
		page, groups, err := s.page(ctx, now, after, seen)
		if err != nil {
			return nil, err
		}

		for i := range groups {
			if len(out) == limit {
				break
			}

			if keep(&groups[i]) && len(groups[i].Rcpts) > 0 {
				groups[i].Limit(queue.MaxBundle)

				out = append(out, groups[i])
			}
		}

		if len(page) < selectPage {
			break
		}

		after = page[len(page)-1]
	}

	return out, nil
}

// pageSQL reads a page of due recipients in the order of their index. OFFSET 0 as in
// groupsSQL: in a plain join a queue that seems to have one job is read as a whole for
// each row, since that costs as little as one lookup by the key.
const pageSQL = `WITH p AS (SELECT qid, due, r FROM sp_recipient
		WHERE namespace = $1 AND token IS NULL AND state IN ('ready', 'deferred', 'uncertain') AND due <= $2
			AND cardinality(locks) = 0 AND expires > $2 AND due >= $4 AND (due, qid, r) > ($4, $5, $6)
		ORDER BY due, qid, r LIMIT $7)
	SELECT p.qid, p.due, p.r, NOT j.content_released
		AND (SELECT count(*) FROM sp_lease l WHERE l.namespace = $1 AND l.qid = p.qid) < $3
	FROM p CROSS JOIN LATERAL (SELECT content_released FROM sp_job WHERE namespace = $1 AND qid = p.qid OFFSET 0) j
	ORDER BY p.due, p.qid, p.r`

// page reads the next page of due recipients after a and the groups of
// the jobs it meets first, in due order; seen collects those jobs.
func (s *Store) page(ctx context.Context, now time.Time, a dueRow, seen map[string]bool) ([]dueRow, []queue.Candidate, error) {
	var (
		page   []dueRow
		groups []queue.Candidate
	)

	err := s.inTx(ctx, "select", func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, pageSQL, s.cfg.Namespace, micro(now), queue.MaxSlotsPerMessage, a.due, a.qid, a.r, selectPage)
		if err != nil {
			return err
		}

		var (
			d    dueRow
			ok   bool
			jobs []string
		)

		// The page is the recipients' index order; a job whose content is
		// released or whose slots are taken counts for the keyset only.
		_, err = pgx.ForEachRow(rows, []any{&d.qid, &d.due, &d.r, &ok}, func() error {
			page = append(page, d)

			if ok && !seen[d.qid] {
				seen[d.qid] = true
				jobs = append(jobs, d.qid)
			}

			return nil
		})
		if err != nil {
			return err
		}

		if len(jobs) == 0 {
			return nil
		}

		groups, err = s.groups(ctx, tx, now, jobs)

		return err
	})

	return page, groups, err
}

// groupsSQL reads the due recipients of the listed jobs. OFFSET 0 fences the lookup of
// one job: the planner sees the key alone there and cannot flatten it into a scan of
// every due row (M2.5 measurement), nor serve it from the index of due work, which it
// takes for empty after an idle time and then reads whole for every job.
const groupsSQL = `SELECT r.qid, r.r, r.route, r.effective, r.attempts, r.due, r.hidden, coalesce(r.binding, ''), r.selected,
		(SELECT j.class FROM sp_job j WHERE j.namespace = $1 AND j.qid = r.qid)
	FROM unnest($2::text[]) q(qid) CROSS JOIN LATERAL (SELECT * FROM sp_recipient x
		WHERE x.namespace = $1 AND x.qid = q.qid OFFSET 0) r
	WHERE r.token IS NULL AND r.state IN ('ready', 'deferred', 'uncertain')
		AND r.due <= $3 AND cardinality(r.locks) = 0 AND r.expires > $3
	ORDER BY r.qid, r.r`

// groups builds the candidates of jobs: per job and route, new work apart from
// retries, sorted by due time.
func (s *Store) groups(ctx context.Context, tx pgx.Tx, now time.Time, qids []string) ([]queue.Candidate, error) {
	order := map[string]int{}

	for i, q := range qids {
		order[q] = i
	}

	type key struct {
		qid, route    string
		hidden, retry bool
	}

	byKey := map[key]*queue.Candidate{}

	var keys []key

	rows, err := tx.Query(ctx, groupsSQL, s.cfg.Namespace, qids, micro(now))
	if err != nil {
		return nil, err
	}

	var (
		qid, route, addr, bound, class string
		r                              int
		attempts, due                  int64
		hidden, selected               bool
	)

	_, err = pgx.ForEachRow(rows, []any{&qid, &r, &route, &addr, &attempts, &due, &hidden, &bound, &selected, &class}, func() error {
		k := key{qid, route, hidden, attempts > 0}

		c := byKey[k]
		if c == nil {
			c = &queue.Candidate{QID: queue.QueueID(qid), Route: route, Retry: k.retry, Hidden: hidden, Class: class}
			byKey[k] = c
			keys = append(keys, k)
		}

		c.Add(r, addr, bound, selected, fromMicro(due))

		return nil
	})
	if err != nil {
		return nil, err
	}

	out := make([]queue.Candidate, 0, len(keys))
	for _, k := range keys {
		byKey[k].SortByDue()
		out = append(out, *byKey[k])
	}

	sort.SliceStable(out, func(a, b int) bool {
		if !out[a].Due.Equal(out[b].Due) {
			return out[a].Due.Before(out[b].Due)
		}

		return order[string(out[a].QID)] < order[string(out[b].QID)]
	})

	return out, nil
}

// Lease reserves the candidate's recipients for one attempt in one
// transaction; anything short of the whole candidate is queue.ErrNotDue
// and changes nothing.
func (s *Store) Lease(ctx context.Context, c queue.Candidate) (queue.Lease, error) {
	var l queue.Lease

	if len(c.Rcpts) == 0 || len(c.Rcpts) > queue.MaxBundle {
		return l, queue.ErrNotDue
	}

	err := s.inTx(ctx, "lease", func(tx pgx.Tx) error {
		now := s.now()

		if err := s.leasableJob(ctx, tx, string(c.QID)); err != nil {
			return err
		}

		retry, expires, err := s.leasableRecipients(ctx, tx, c, now)
		if err != nil {
			return err
		}

		if err := s.paced(ctx, tx, c, now); err != nil {
			return err
		}

		var attempt int64

		err = tx.QueryRow(ctx, "UPDATE sp_counter SET attempt = attempt + 1, cursor = cursor + 1 WHERE namespace = $1 AND ($2 = 0 OR cursor + 1 = $2) RETURNING attempt",
			s.cfg.Namespace, c.Judged).Scan(&attempt)
		if errors.Is(err, pgx.ErrNoRows) {
			return queue.ErrRaced
		}

		if err != nil {
			return err
		}

		fixedEnd := minTime(now.Add(s.cfg.Tuning.LeaseMax), expires)
		l = queue.Lease{
			QID: string(c.QID), Token: s.id(), Attempt: attempt,
			Deadline: minTime(now.Add(s.cfg.Tuning.LeaseDuration), fixedEnd), FixedEnd: fixedEnd, Rcpts: slices.Clone(c.Rcpts),
		}

		if _, err := tx.Exec(ctx, `INSERT INTO sp_lease (namespace, token, qid, attempt, deadline, fixed_end, retry) VALUES ($1, $2, $3, $4, $5, $6, $7)`,
			s.cfg.Namespace, l.Token, l.QID, l.Attempt, micro(l.Deadline), micro(l.FixedEnd), retry); err != nil {
			return err
		}

		// SET reads the old row: a lease from the uncertain state marks
		// the doubt (finding F1).
		_, err = tx.Exec(ctx, `UPDATE sp_recipient SET state = 'active', token = $3, risk = false, attempts = attempts + 1, doubt = doubt OR state = 'uncertain',
				binding = COALESCE(binding, NULLIF($5, ''))
			WHERE namespace = $1 AND qid = $2 AND r = ANY($4)`, s.cfg.Namespace, l.QID, l.Token, l.Rcpts, c.Binding)

		return err
	})
	if err != nil {
		return queue.Lease{}, err
	}

	l.Deadline, l.FixedEnd = s.local(l.Deadline), s.local(l.FixedEnd)

	return l, nil
}

// leasableJob locks the job and checks that it offers work.
func (s *Store) leasableJob(ctx context.Context, tx pgx.Tx, qid string) error {
	var (
		released bool
		slots    int
	)

	// The lock comes first; the leases are counted by a later statement,
	// whose snapshot includes every lease committed by the holder of the
	// lock before it (a subquery of the locking statement would use the older snapshot). A hold takes the same lock.
	err := tx.QueryRow(ctx, `SELECT content_released FROM sp_job WHERE namespace = $1 AND qid = $2 FOR UPDATE`,
		s.cfg.Namespace, qid).Scan(&released)
	if errors.Is(err, pgx.ErrNoRows) {
		return queue.ErrNotDue
	}

	if err != nil {
		return err
	}

	if err := tx.QueryRow(ctx, "SELECT count(*) FROM sp_lease WHERE namespace = $1 AND qid = $2", s.cfg.Namespace, qid).Scan(&slots); err != nil {
		return err
	}

	if released || slots >= queue.MaxSlotsPerMessage {
		return queue.ErrNotDue
	}

	return nil
}

// leasableRecipients checks the candidate's recipients: distinct, due,
// unreserved, not held, within their lifetime, on its route. It reports
// whether all were attempted before and their earliest lifetime end.
func (s *Store) leasableRecipients(ctx context.Context, tx pgx.Tx, c queue.Candidate, now time.Time) (bool, time.Time, error) {
	seen := map[int]bool{}
	for _, r := range c.Rcpts {
		if seen[r] {
			return false, time.Time{}, queue.ErrNotDue
		}

		seen[r] = true
	}

	var (
		n       int
		retry   bool
		expires *int64
	)

	err := tx.QueryRow(ctx, `SELECT count(*), coalesce(bool_and(attempts > 0), false), min(expires) FROM
			(SELECT * FROM sp_recipient WHERE namespace = $1 AND qid = $2 AND r = ANY($3) OFFSET 0) x -- by key, as in groupsSQL
		WHERE token IS NULL AND state IN ('ready', 'deferred', 'uncertain')
			AND due <= $4 AND route = $5 AND hidden = $6 AND cardinality(locks) = 0 AND expires > $4`,
		s.cfg.Namespace, string(c.QID), c.Rcpts, micro(now), c.Route, c.Hidden).Scan(&n, &retry, &expires)
	if err != nil {
		return false, time.Time{}, err
	}

	if n != len(c.Rcpts) || expires == nil {
		return false, time.Time{}, queue.ErrNotDue
	}

	return retry, fromMicro(*expires), nil
}

func minTime(a, b time.Time) time.Time {
	if b.Before(a) {
		return b
	}

	return a
}

type lease struct {
	qid               string
	deadline, fixedAt time.Time
}

// validLease locks a lease that has not passed its deadline.
func (s *Store) validLease(ctx context.Context, tx pgx.Tx, token queue.Token) (lease, error) {
	var (
		l       lease
		d, f    int64
		attempt int64
	)

	err := tx.QueryRow(ctx, "SELECT qid, attempt, deadline, fixed_end FROM sp_lease WHERE namespace = $1 AND token = $2 FOR UPDATE",
		s.cfg.Namespace, string(token)).Scan(&l.qid, &attempt, &d, &f)
	if errors.Is(err, pgx.ErrNoRows) {
		return l, queue.ErrStaleToken
	}

	if err != nil {
		return l, err
	}

	l.deadline, l.fixedAt = fromMicro(d), fromMicro(f)

	// The lock may have been waited for: what counts is the time now.
	if s.now().After(l.deadline) {
		return l, queue.ErrStaleToken
	}

	return l, nil
}

// Renew extends a valid lease, never beyond its fixed end.
func (s *Store) Renew(ctx context.Context, token queue.Token) (time.Time, error) {
	var d time.Time

	err := s.inTx(ctx, "renew", func(tx pgx.Tx) error {
		now := s.now()

		l, err := s.validLease(ctx, tx, token)
		if err != nil {
			return err
		}

		d = minTime(now.Add(s.cfg.Tuning.LeaseDuration), l.fixedAt)
		_, err = tx.Exec(ctx, "UPDATE sp_lease SET deadline = $3 WHERE namespace = $1 AND token = $2", s.cfg.Namespace, string(token), micro(d))

		return err
	})
	if err != nil {
		return time.Time{}, err
	}

	return s.local(d), nil
}

// leased returns the recipients that still belong to the lease.
func (s *Store) leased(ctx context.Context, tx pgx.Tx, token queue.Token) (map[int]bool, error) {
	rows, err := tx.Query(ctx, "SELECT r FROM sp_recipient WHERE namespace = $1 AND token = $2", s.cfg.Namespace, string(token))
	if err != nil {
		return nil, err
	}

	rs, err := pgx.CollectRows(rows, pgx.RowTo[int])
	if err != nil {
		return nil, err
	}

	in := map[int]bool{}
	for _, r := range rs {
		in[r] = true
	}

	return in, nil
}

// MarkRisk records that acceptance by the peer is possible for recipients
// of a valid lease. It is durable before it returns.
func (s *Store) MarkRisk(ctx context.Context, token queue.Token, rcpts []int) error {
	return s.inTx(ctx, "mark risk", func(tx pgx.Tx) error {
		l, err := s.validLease(ctx, tx, token)
		if err != nil {
			return err
		}

		in, err := s.leased(ctx, tx, token)
		if err != nil {
			return err
		}

		if len(rcpts) == 0 {
			return queue.ErrStaleToken
		}

		for _, r := range rcpts {
			if !in[r] {
				return queue.ErrStaleToken
			}
		}

		// The job lock orders the marker after a concurrent hold; the
		// next statement sees it. A held recipient's attempt stops before
		// the terminator.
		if _, err := tx.Exec(ctx, "SELECT 1 FROM sp_job WHERE namespace = $1 AND qid = $2 FOR SHARE", s.cfg.Namespace, l.qid); err != nil {
			return err
		}

		var held bool
		if err := tx.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM sp_recipient WHERE namespace = $1 AND qid = $2 AND r = ANY($3) AND cardinality(locks) > 0)",
			s.cfg.Namespace, l.qid, rcpts).Scan(&held); err != nil {
			return err
		}

		if held {
			return queue.ErrHeld
		}

		_, err = tx.Exec(ctx, "UPDATE sp_recipient SET risk = true, selected = true WHERE namespace = $1 AND qid = $2 AND r = ANY($3)", s.cfg.Namespace, l.qid, rcpts)

		return err
	})
}

// KeepHookData merges what outbound hooks changed into the job (M14); the job's
// row lock orders the attempts that run at the same time.
func (s *Store) KeepHookData(ctx context.Context, token queue.Token, changed string) error {
	return s.inTx(ctx, "keep hook data", func(tx pgx.Tx) error {
		l, err := s.validLease(ctx, tx, token)
		if err != nil {
			return err
		}

		var stored string
		if err := tx.QueryRow(ctx, "SELECT hook_data FROM sp_job WHERE namespace = $1 AND qid = $2 FOR UPDATE", s.cfg.Namespace, l.qid).Scan(&stored); err != nil {
			return err
		}

		data, err := queuewire.MergeHookData(stored, changed)
		if err != nil {
			return queue.ErrConflict
		}

		_, err = tx.Exec(ctx, "UPDATE sp_job SET hook_data = $3 WHERE namespace = $1 AND qid = $2", s.cfg.Namespace, l.qid, data)

		return err
	})
}

type jobRow struct {
	from        string
	maxAttempts int64
	report      bool // a generated report or alert (M3.5 WP-4)
}

// failures reports whether a final failure leaves an obligation: the
// sender's report, or for a generated report or alert the double-bounce
// alert or the discard log (queue.Envelope.OwesFailureReport).
func (j jobRow) failures() bool {
	return j.from != "" || j.report
}

func (s *Store) jobRow(ctx context.Context, tx pgx.Tx, qid string) (jobRow, error) {
	var j jobRow

	err := tx.QueryRow(ctx, "SELECT env_from, max_attempts, report_of IS NOT NULL FROM sp_job WHERE namespace = $1 AND qid = $2 FOR UPDATE",
		s.cfg.Namespace, qid).Scan(&j.from, &j.maxAttempts, &j.report)

	return j, err
}

// recipientState is the part of a recipient one result reads: counters,
// lifetime and hold.
type recipientState struct {
	r                  int
	attempts, failures int64
	life               queue.RecipientInfo
	leaseHeld          bool // a recipient of the same lease is held
	hidden             bool // an automatic copy: never a report to the sender
	noReport           bool // NOTIFY asks for no failure report
	success            bool // NOTIFY asks for a success report
	route              string
	selected           bool
}

// Report records results of a valid lease. Recipients of the lease without
// a result stay reserved until it expires.
func (s *Store) Report(ctx context.Context, token queue.Token, results []queue.Result) error {
	return s.inTx(ctx, "report", func(tx pgx.Tx) error {
		now := s.now()

		l, err := s.validLease(ctx, tx, token)
		if err != nil {
			return err
		}

		in, err := s.leased(ctx, tx, token)
		if err != nil {
			return err
		}

		seen := map[int]bool{}

		for _, res := range results {
			if !in[res.Recipient] || seen[res.Recipient] {
				return queue.ErrStaleToken
			}

			seen[res.Recipient] = true
		}

		if err := s.apply(ctx, tx, l.qid, string(token), results, now); err != nil {
			return err
		}

		return s.endLease(ctx, tx, l.qid, token)
	})
}

// apply writes the state after each result and records it as an event
// with the lease's attempt ID (M4.5 WP-2c).
func (s *Store) apply(ctx context.Context, tx pgx.Tx, qid, token string, results []queue.Result, now time.Time) error {
	j, err := s.jobRow(ctx, tx, qid)
	if err != nil {
		return err
	}

	var attempt int64
	if err := tx.QueryRow(ctx, "SELECT attempt FROM sp_lease WHERE namespace = $1 AND token = $2", s.cfg.Namespace, token).Scan(&attempt); err != nil {
		return err
	}

	// One refused marker stops the whole attempt, so a hold on any
	// recipient of the lease uncounts it for all.
	var leaseHeld bool
	if err := tx.QueryRow(ctx, "SELECT coalesce(bool_or(cardinality(locks) > 0), false) FROM sp_recipient WHERE namespace = $1 AND qid = $2 AND token = $3",
		s.cfg.Namespace, qid, token).Scan(&leaseHeld); err != nil {
		return err
	}

	for _, res := range results {
		var (
			rs  recipientState
			exp *int64
		)

		if err := tx.QueryRow(ctx, "SELECT attempts, failures, expires, locks, hidden, no_report, success, code, enhanced, route, selected, doubt, base FROM sp_recipient WHERE namespace = $1 AND qid = $2 AND r = $3",
			s.cfg.Namespace, qid, res.Recipient).Scan(&rs.attempts, &rs.failures, &exp, &rs.life.Locks, &rs.hidden, &rs.noReport, &rs.success, &rs.life.Code, &rs.life.Enhanced, &rs.route, &rs.selected, &rs.life.Doubt, &rs.life.Base); err != nil {
			return err
		}

		if exp != nil {
			rs.life.Expires = fromMicro(*exp)
		}

		rs.r, rs.leaseHeld = res.Recipient, leaseHeld

		u, err := s.next(j, rs, res, now)
		if err != nil {
			return err
		}

		// An automatic copy never appears in a report to the sender;
		// NOTIFY decides the rest: next for a final
		// result, and here for a failure the retry limits decided, which
		// expire marks from the reverse-path alone (M3.5 WP-2, WP-3).
		u.ReportPending = u.ReportPending && !rs.hidden && (u.State != queue.StateFailed || !rs.noReport)

		if _, err := tx.Exec(ctx, `UPDATE sp_recipient SET state = $4, failures = $5, due = $6, base = $7, token = NULL, risk = false,
				code = $8, enhanced = $9, reason = $10, report_pending = $11, attempts = $12, selected = selected OR $13, override = CASE WHEN $14 = '' THEN override ELSE $14 END,
				delay_pending = delay_pending AND $4 NOT IN ('delivered', 'relayed', 'failed')
			WHERE namespace = $1 AND qid = $2 AND r = $3`,
			s.cfg.Namespace, qid, res.Recipient, string(u.State), u.Failures, nullMicro(u.Due), int64(u.Base),
			u.Code, u.Enhanced, u.Reason, u.ReportPending, u.Attempts, u.Selected, u.Override); err != nil {
			return err
		}

		if err := s.applyExtras(ctx, tx, qid, res, u); err != nil {
			return err
		}

		if err := s.event(ctx, tx, qid, res.Recipient, attempt, now, u, res.Evidence); err != nil {
			return err
		}
	}

	return s.applied(ctx, tx, qid, results, now)
}

// applied records the failed copies among results and prunes their
// events, in apply's transaction.
func (s *Store) applied(ctx context.Context, tx pgx.Tx, qid string, results []queue.Result, now time.Time) error {
	touched := make([]int, 0, len(results))
	for _, res := range results {
		touched = append(touched, res.Recipient)
	}

	if err := s.recordCopyFailures(ctx, tx, qid, touched, now); err != nil {
		return err
	}

	return s.pruneEvents(ctx, tx, qid, touched)
}

// recordCopyFailures adds the durable failure record of each automatic
// copy among rcpts that is failed now, in the transaction that failed it
// (M4.5f). A copy fails once; the unique index keeps a record single.
func (s *Store) recordCopyFailures(ctx context.Context, tx pgx.Tx, qid string, rcpts []int, now time.Time) error {
	idx := make([]int32, len(rcpts))
	for i, r := range rcpts {
		idx[i] = int32(r) //nolint:gosec // recipient indexes are bounded by the recipient limit
	}

	_, err := tx.Exec(ctx, `INSERT INTO sp_copy_failure (namespace, qid, r, route, code, enhanced, reason, at)
			SELECT namespace, qid, r, route, code, enhanced, reason, $4 FROM sp_recipient
			WHERE namespace = $1 AND qid = $2 AND r = ANY($3) AND hidden AND state = 'failed'
		ON CONFLICT (namespace, qid, r) DO NOTHING`,
		s.cfg.Namespace, qid, idx, micro(now))

	return err
}

// CopyFailures lists up to limit copy failure records after seq after,
// only pending ones when pending is set (M4.5f).
func (s *Store) CopyFailures(ctx context.Context, after int64, limit int, pending bool) ([]queue.CopyFailure, error) {
	var out []queue.CopyFailure

	err := s.inTx(ctx, "copy failures", func(tx pgx.Tx) error {
		out = nil

		rows, err := tx.Query(ctx, `SELECT seq, qid, r, route, code, enhanced, reason, at, escalated FROM sp_copy_failure
			WHERE namespace = $1 AND seq > $2 AND (NOT $3 OR NOT escalated) ORDER BY seq LIMIT $4`,
			s.cfg.Namespace, after, pending, limit)
		if err != nil {
			return err
		}

		var (
			c  queue.CopyFailure
			at int64
		)

		_, err = pgx.ForEachRow(rows, []any{&c.Seq, &c.QID, &c.Recipient, &c.Route, &c.Code, &c.Enhanced, &c.Reason, &at, &c.Escalated}, func() error {
			c.At = fromMicro(at)
			out = append(out, c)

			return nil
		})

		return err
	})

	return out, err
}

// EscalateCopyFailures marks the records seqs names escalated and trims
// the escalated ones beyond queue.MaxCopyFailures, oldest first. It
// never marks a range: identity values are taken before commit, so a
// lower number can commit after a higher one was listed.
func (s *Store) EscalateCopyFailures(ctx context.Context, seqs []int64) error {
	return s.inTx(ctx, "escalate copy failures", func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, "UPDATE sp_copy_failure SET escalated = true WHERE namespace = $1 AND seq = ANY($2) AND NOT escalated", s.cfg.Namespace, seqs)
		if err != nil || tag.RowsAffected() == 0 {
			return err
		}

		_, err = tx.Exec(ctx, `DELETE FROM sp_copy_failure WHERE seq IN (
				SELECT seq FROM sp_copy_failure WHERE namespace = $1 AND escalated ORDER BY seq DESC OFFSET $2)`,
			s.cfg.Namespace, queue.MaxCopyFailures)

		return err
	})
}

// event records recipient r's outcome; pruneEvents trims afterwards.
func (s *Store) event(ctx context.Context, tx pgx.Tx, qid string, r int, attempt int64, now time.Time, u queue.RecipientInfo, evidence string) error {
	_, err := tx.Exec(ctx, `INSERT INTO sp_event (namespace, qid, r, attempt, at, route, state, code, enhanced, reason, evidence)
		SELECT $1, $2, $3, $4, $5, rc.route, $6, $7, $8, $9, $10 FROM sp_recipient rc WHERE rc.namespace = $1 AND rc.qid = $2 AND rc.r = $3`,
		s.cfg.Namespace, qid, r, attempt, micro(now), string(u.State), u.Code, u.Enhanced, u.Reason, evidence)

	return err
}

// pruneEvents keeps the newest queue.MaxEvents events of each named
// recipient and, for a native submission, makes the newest one the recipient's
// status, in one statement for all of them.
func (s *Store) pruneEvents(ctx context.Context, tx pgx.Tx, qid string, rcpts []int) error {
	if len(rcpts) == 0 {
		return nil
	}

	_, err := tx.Exec(ctx, `WITH sub AS (UPDATE sp_submission SET seq = seq + cardinality($3::integer[]) WHERE namespace = $1 AND qid = $2
			RETURNING id, seq - cardinality($3::integer[]) AS base),
		st AS (INSERT INTO sp_submission_status (namespace, id, r, seq, state, code, enhanced, at)
			SELECT $1, sub.id, e.r, sub.base + row_number() OVER (ORDER BY e.id), e.state, e.code, e.enhanced, e.at
			FROM sub, (SELECT DISTINCT ON (r) * FROM sp_event WHERE namespace = $1 AND qid = $2 AND r = ANY($3) ORDER BY r, id DESC) e
			ON CONFLICT (namespace, id, r) DO UPDATE SET seq = excluded.seq, state = excluded.state, code = excluded.code, enhanced = excluded.enhanced, at = excluded.at)
		DELETE FROM sp_event WHERE id IN (
		SELECT id FROM (SELECT id, row_number() OVER (PARTITION BY r ORDER BY id DESC) AS n FROM sp_event
			WHERE namespace = $1 AND qid = $2 AND r = ANY($3)) x WHERE n > $4)`,
		s.cfg.Namespace, qid, rcpts, queue.MaxEvents)

	return err
}

// Events lists the recorded outcomes of qid's recipients from to
// from+count-1 (M4.5 WP-2c).
func (s *Store) Events(ctx context.Context, qid queue.QueueID, from, count int) ([]queue.Event, error) {
	var out []queue.Event

	err := s.inTx(ctx, "events", func(tx pgx.Tx) error {
		out = nil

		var one int
		if err := tx.QueryRow(ctx, "SELECT 1 FROM sp_job WHERE namespace = $1 AND qid = $2", s.cfg.Namespace, string(qid)).Scan(&one); errors.Is(err, pgx.ErrNoRows) {
			return queue.ErrNoJob
		} else if err != nil {
			return err
		}

		rows, err := tx.Query(ctx, `SELECT r, attempt, at, route, state, code, enhanced, reason, evidence FROM sp_event
			WHERE namespace = $1 AND qid = $2 AND r >= $3 AND r < $4 ORDER BY r, id`, s.cfg.Namespace, string(qid), from, from+count)
		if err != nil {
			return err
		}

		var (
			e  queue.Event
			at int64
			st string
		)

		_, err = pgx.ForEachRow(rows, []any{&e.Recipient, &e.Attempt, &at, &e.Route, &st, &e.Code, &e.Enhanced, &e.Reason, &e.Evidence}, func() error {
			e.At, e.State = fromMicro(at), queue.State(st)
			out = append(out, e)

			return nil
		})

		return err
	})

	return out, err
}

// applyExtras writes what a result changes besides the state: a hook's
// nextDsnAt moves a delay notice not yet recorded (M3.5 WP-7a), and a
// new route drops the egress identity of the old one.
func (s *Store) applyExtras(ctx context.Context, tx pgx.Tx, qid string, res queue.Result, u queue.RecipientInfo) error {
	if !res.DelayAt.IsZero() && u.State == queue.StateDeferred {
		if _, err := tx.Exec(ctx, "UPDATE sp_recipient SET delay_at = $4 WHERE namespace = $1 AND qid = $2 AND r = $3 AND NOT delay_done",
			s.cfg.Namespace, qid, res.Recipient, micro(s.shared(res.DelayAt))); err != nil {
			return err
		}
	}

	if u.Route != "" {
		if _, err := tx.Exec(ctx, "UPDATE sp_recipient SET route = $4, binding = NULL WHERE namespace = $1 AND qid = $2 AND r = $3",
			s.cfg.Namespace, qid, res.Recipient, u.Route); err != nil {
			return err
		}
	}

	return nil
}

func nullMicro(t time.Time) *int64 {
	if t.IsZero() {
		return nil
	}

	v := micro(t)

	return &v
}

// next computes a recipient's state after one result, as the file store.
// finalState is the state a delivered, relayed or failed result sets.
func finalState(o queue.Outcome) queue.State {
	switch o {
	case queue.OutcomeDelivered:
		return queue.StateDelivered
	case queue.OutcomeRelayed:
		return queue.StateRelayed
	default:
		return queue.StateFailed
	}
}

// owesReport reports whether a final result owes the sender a report:
// a failure unless NOTIFY asks for none (M3.5 WP-2), a delivery or a
// relay where NOTIFY asks for SUCCESS, except a relay to a hop that took
// the DSN parameters and reports itself (RFC 3461 §6.2.1; M3.5 WP-3).
func (rs recipientState) owesReport(res queue.Result) bool {
	switch res.Outcome {
	case queue.OutcomeFailed:
		return !rs.noReport
	default:
		// A final hop that took them reports too.
		return rs.success && !res.DSN
	}
}

func (s *Store) next(j jobRow, rs recipientState, res queue.Result, now time.Time) (queue.RecipientInfo, error) {
	u := queue.RecipientInfo{Attempts: rs.attempts, Failures: rs.failures, Code: res.Code, Enhanced: res.Enhanced, Reason: res.Reason}
	// A bound route is never replaced: a result or a risk marker bound
	// it. Only a deferral moves an unbound recipient.
	rebind := res.Route != "" && !rs.selected && res.Outcome == queue.OutcomeDeferred && (res.Route != rs.route || res.Override != "")
	u.Selected = res.Route != ""

	if rebind {
		if u.Override = res.Override; res.Route != rs.route {
			u.Route = res.Route
		}
	}

	switch res.Outcome {
	case queue.OutcomeDelivered, queue.OutcomeRelayed, queue.OutcomeFailed:
		u.State, u.ReportPending = finalState(res.Outcome), j.failures() && rs.owesReport(res)
	case queue.OutcomeDiscarded:
		u.State, u.Reason = queue.StateFailed, cmp.Or(res.Reason, "discarded")
	case queue.OutcomeDeferred:
		s.deferred(j, rs, res, &u, queue.DueAtOnce(res, rebind), now)
	case queue.OutcomeUncertain:
		s.retry(j, rs.life, &u, queue.StateUncertain, nil, now)
	default:
		return u, fmt.Errorf("%w: unknown outcome", queue.ErrConflict)
	}

	return u, nil
}

// deferred computes a deferral, as the file store.
func (s *Store) deferred(j jobRow, rs recipientState, res queue.Result, u *queue.RecipientInfo, rerouted bool, now time.Time) {
	if rerouted {
		// Due at once on the chosen route, as the file store.
		u.State, u.Attempts, u.Due, u.Base = queue.StateDeferred, max(rs.attempts-1, 0), now.Truncate(time.Microsecond), rs.life.Base
		u.Code, u.Enhanced = rs.life.Code, rs.life.Enhanced

		return
	}

	if res.Reason == queue.ReasonHeld && rs.leaseHeld {
		// Stopped by the hold: not counted, no failure.
		u.State, u.Attempts, u.Due, u.Base = queue.StateDeferred, max(rs.attempts-1, 0), now.Truncate(time.Microsecond), rs.life.Base

		return
	}

	if queue.NoAttempt(res.Reason) {
		// No attempt: the last reply stays.
		u.Attempts, u.Code, u.Enhanced = max(rs.attempts-1, 0), rs.life.Code, rs.life.Enhanced
	}

	s.retry(j, rs.life, u, queue.StateDeferred, res.Spacing(), now)

	if !res.NotBefore.IsZero() && u.State == queue.StateDeferred {
		// At least the initial interval.
		nb := s.shared(res.NotBefore)
		if floor := now.Add(s.retryPolicy().InitialInterval); nb.Before(floor) {
			nb = floor
		}

		u.Due = rs.life.ScheduleBefore(nb).Truncate(time.Microsecond)

		if queue.NoAttempt(res.Reason) {
			// Waiting for a known time, such as the egress budget,
			// triggers no backoff.
			u.Failures--
		}
	}
}

// retry schedules the next attempt or ends the recipient, as the file
// store: a held recipient's lifetime is paused, the attempt cap applies.
func (s *Store) retry(j jobRow, life queue.RecipientInfo, u *queue.RecipientInfo, st queue.State, prof *queue.RetryProfile, now time.Time) {
	u.Failures++

	delay, base := s.retryPolicy().Advised(prof, u.Failures, s.cfg.Rand)

	if end := queue.Termination(life.Lifetime(now), j.maxAttempts > 0 && u.Attempts >= j.maxAttempts); end != "" {
		// The local reason ends the recipient; the last reply stays
		// (docs/status.md, M3.5 WP-6a). A possible handoff ends as such,
		// so the uncertainty stays evident.
		u.Reason = end
		if st == queue.StateUncertain || life.Doubt {
			u.Reason = queue.ReasonUncertain
		}

		expire(j, u)

		return
	}

	u.State, u.Due, u.Base = st, life.ScheduleBefore(now.Add(delay)).Truncate(time.Microsecond), base
}

// expire ends a recipient: failed, with a report obligation unless the
// reverse-path is null.
func expire(j jobRow, u *queue.RecipientInfo) {
	u.State, u.ReportPending, u.Due, u.Base = queue.StateFailed, j.failures(), time.Time{}, 0
	if u.Reason == "" {
		u.Reason = "expired"
	}
}

// endLease deletes a lease without recipients and releases the job's
// content once it is finished.
func (s *Store) endLease(ctx context.Context, tx pgx.Tx, qid string, token queue.Token) error {
	if _, err := tx.Exec(ctx, `DELETE FROM sp_lease l WHERE l.namespace = $1 AND l.token = $2
			AND NOT EXISTS (SELECT 1 FROM sp_recipient r WHERE r.namespace = l.namespace AND r.token = l.token)`,
		s.cfg.Namespace, string(token)); err != nil {
		return err
	}

	return s.releaseContent(ctx, tx, qid)
}

// releaseContent removes the content once every recipient is final and no
// report is pending; a failed recipient keeps it until its report is
// published (M3.5 WP-2).
// settle releases the content of every job that needs it no more: all
// recipients final and no report owed.
func (s *Store) settle(ctx context.Context, tx pgx.Tx) error {
	rows, err := tx.Query(ctx, `SELECT qid FROM sp_job j WHERE namespace = $1 AND NOT content_released
		AND NOT EXISTS (SELECT 1 FROM sp_recipient r WHERE r.namespace = j.namespace AND r.qid = j.qid
			AND (r.state NOT IN ('delivered', 'relayed', 'failed') OR r.report_pending OR r.expand_pending))`, s.cfg.Namespace)
	if err != nil {
		return err
	}

	qids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}

	for _, qid := range qids {
		if err := s.releaseContent(ctx, tx, qid); err != nil {
			return err
		}
	}

	return nil
}

func (s *Store) releaseContent(ctx context.Context, tx pgx.Tx, qid string) error {
	var length int64

	err := tx.QueryRow(ctx, `UPDATE sp_job j SET content_released = true WHERE namespace = $1 AND qid = $2 AND NOT content_released
			AND NOT EXISTS (SELECT 1 FROM sp_recipient r WHERE r.namespace = j.namespace AND r.qid = j.qid
				AND (r.state NOT IN ('delivered', 'relayed', 'failed') OR r.report_pending OR r.expand_pending))
		RETURNING len`, s.cfg.Namespace, qid).Scan(&length)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}

	if err != nil {
		return err
	}

	if err := s.mark(ctx, tx, qid, kindContent); err != nil {
		return err
	}

	// The message leaves the count now; its bytes as the batches delete
	// them.
	_, err = tx.Exec(ctx, "UPDATE sp_counter SET messages = messages - 1 WHERE namespace = $1", s.cfg.Namespace)

	return err
}

// Hold sets the integrity lock on the open recipients of a valid lease's
// job and returns its queue ID.
func (s *Store) Hold(ctx context.Context, token queue.Token) (queue.QueueID, error) {
	var qid string

	err := s.inTx(ctx, "hold", func(tx pgx.Tx) error {
		l, err := s.validLease(ctx, tx, token)
		if err != nil {
			return err
		}

		qid = l.qid
		_, _, err = s.hold(ctx, tx, qid, nil, queue.LockIntegrity, false, "")

		return err
	})
	if err != nil {
		return "", err
	}

	return queue.QueueID(qid), nil
}

// HoldRecipients adds lock to the open recipients rcpts of qid, all when
// rcpts is empty, and returns those that changed.
func (s *Store) HoldRecipients(ctx context.Context, qid queue.QueueID, rcpts []int, lock string) ([]int, error) {
	return s.holdTx(ctx, "hold", qid, rcpts, lock, false)
}

// ReleaseRecipients removes lock from the recipients rcpts of qid, all
// when rcpts is empty, and returns those that changed.
func (s *Store) ReleaseRecipients(ctx context.Context, qid queue.QueueID, rcpts []int, lock string) ([]int, error) {
	return s.holdTx(ctx, "release", qid, rcpts, lock, true)
}

func (s *Store) holdTx(ctx context.Context, op string, qid queue.QueueID, rcpts []int, lock string, release bool) ([]int, error) {
	if !queue.ValidLock(lock) {
		return nil, queue.ErrInvalid
	}

	var changed []int

	err := s.inTx(ctx, op, func(tx pgx.Tx) error {
		var err error

		changed, _, err = s.hold(ctx, tx, string(qid), rcpts, lock, release, "")

		return err
	})
	if err != nil {
		return nil, err
	}

	return changed, nil
}

// HoldChecked adds (or with release removes) lock on condition that the
// recipients' state version is version, in one transaction with the job
// row locked.
func (s *Store) HoldChecked(ctx context.Context, qid queue.QueueID, rcpts []int, lock string, release bool, version string) ([]int, string, error) {
	if !queue.ValidLock(lock) || version == "" {
		return nil, "", queue.ErrInvalid
	}

	var (
		changed []int
		after   string
	)

	err := s.inTx(ctx, "hold_checked", func(tx pgx.Tx) error {
		var err error

		changed, after, err = s.hold(ctx, tx, string(qid), rcpts, lock, release, version)

		return err
	})
	if err != nil {
		return nil, "", err
	}

	return changed, after, nil
}

// hold locks the job against concurrent leases, plans the
// change with the store-neutral rules and writes the changed recipients.
// With a version, the recipients read under the lock must match it
// (ErrStale otherwise); it returns the version afterwards.
func (s *Store) hold(ctx context.Context, tx pgx.Tx, qid string, rcpts []int, lock string, release bool, version string) ([]int, string, error) {
	all, err := s.lockedVersion(ctx, tx, qid, version)
	if err != nil {
		return nil, "", err
	}

	now := s.now().Truncate(time.Microsecond)

	changed, err := queue.HoldPlan(all, rcpts, lock, release, now)
	if err != nil {
		return nil, "", err
	}

	for _, i := range changed {
		r := &all[i]
		if release {
			r.Release(lock, now)
		} else if _, err := r.Hold(lock, now); err != nil {
			return nil, "", err
		}

		if _, err := tx.Exec(ctx, `UPDATE sp_recipient SET locks = $4, expires = $5, paused_at = $6, remaining = $7, due = $8
			WHERE namespace = $1 AND qid = $2 AND r = $3`,
			s.cfg.Namespace, qid, i, nonNil(r.Locks), nullMicro(r.Expires), nullMicro(r.PausedAt), int64(r.Remaining), nullMicro(r.Due)); err != nil {
			return nil, "", err
		}
	}

	return changed, queue.HoldVersion(all), nil
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}

	return s
}

// lifetimes reads the state, due time, lifetime and hold of every
// recipient of qid in index order.
func (s *Store) lifetimes(ctx context.Context, tx pgx.Tx, qid string) ([]queue.RecipientInfo, error) {
	rows, err := tx.Query(ctx, `SELECT state, due, expires, locks, paused_at, remaining, doubt FROM sp_recipient
		WHERE namespace = $1 AND qid = $2 ORDER BY r`, s.cfg.Namespace, qid)
	if err != nil {
		return nil, err
	}

	var (
		out             []queue.RecipientInfo
		ri              queue.RecipientInfo
		st              string
		due, exp, pause *int64
		remaining       int64
	)

	_, err = pgx.ForEachRow(rows, []any{&st, &due, &exp, &ri.Locks, &pause, &remaining, &ri.Doubt}, func() error {
		r := queue.RecipientInfo{State: queue.State(st), Doubt: ri.Doubt, Locks: slices.Clone(ri.Locks), Remaining: time.Duration(remaining)}

		r.Due, r.Expires, r.PausedAt = optMicro(due), optMicro(exp), optMicro(pause)
		if len(r.Locks) == 0 {
			r.Locks = nil
		}

		out = append(out, r)

		return nil
	})

	return out, err
}

func optMicro(v *int64) time.Time {
	if v == nil {
		return time.Time{}
	}

	return fromMicro(*v)
}

// activeLease describes one lease from its remaining recipients.
func (s *Store) activeLease(ctx context.Context, tx pgx.Tx, token, qid string, attempt int64) (queue.ActiveLease, error) {
	a := queue.ActiveLease{QID: queue.QueueID(qid), Attempt: attempt}

	rows, err := tx.Query(ctx, "SELECT r, route, effective FROM sp_recipient WHERE namespace = $1 AND token = $2 ORDER BY r", s.cfg.Namespace, token)
	if err != nil {
		return a, err
	}

	seen := map[string]bool{}

	var (
		r           int
		route, addr string
	)

	_, err = pgx.ForEachRow(rows, []any{&r, &route, &addr}, func() error {
		a.Rcpts, a.Route = append(a.Rcpts, r), route

		if d := queue.Domain(addr); !seen[d] {
			seen[d] = true
			a.Domains = append(a.Domains, d)
		}

		return nil
	})

	return a, err
}

// LeaseInfo describes the lease of token while it is valid.
func (s *Store) LeaseInfo(ctx context.Context, token queue.Token) (queue.ActiveLease, bool, error) {
	var (
		a  queue.ActiveLease
		ok bool
	)

	err := s.inTx(ctx, "lease info", func(tx pgx.Tx) error {
		var (
			qid     string
			attempt int64
			d       int64
		)

		err := tx.QueryRow(ctx, "SELECT qid, attempt, deadline FROM sp_lease WHERE namespace = $1 AND token = $2", s.cfg.Namespace, string(token)).Scan(&qid, &attempt, &d)
		if errors.Is(err, pgx.ErrNoRows) || (err == nil && s.now().After(fromMicro(d))) {
			return nil
		}

		if err != nil {
			return err
		}

		a, err = s.activeLease(ctx, tx, string(token), qid, attempt)
		ok = err == nil

		return err
	})

	return a, ok, err
}

// activeSQL reads the leases with their jobs' classes; OFFSET 0 as in pageSQL.
const activeSQL = `SELECT l.token, l.qid, l.attempt, j.class
	FROM sp_lease l CROSS JOIN LATERAL (SELECT class FROM sp_job WHERE namespace = $1 AND qid = l.qid OFFSET 0) j
	WHERE l.namespace = $1 ORDER BY l.token`

// Active lists the leases that have not ended, in token order.
func (s *Store) Active(ctx context.Context) ([]queue.ActiveLease, error) {
	var out []queue.ActiveLease

	err := s.inTx(ctx, "active", func(tx pgx.Tx) error {
		type row struct {
			token, qid, class string
			attempt           int64
		}

		rows, err := tx.Query(ctx, activeSQL, s.cfg.Namespace)
		if err != nil {
			return err
		}

		ls, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (row, error) {
			var x row

			err := r.Scan(&x.token, &x.qid, &x.attempt, &x.class)

			return x, err
		})
		if err != nil {
			return err
		}

		out = make([]queue.ActiveLease, 0, len(ls))

		for _, l := range ls {
			a, err := s.activeLease(ctx, tx, l.token, l.qid, l.attempt)
			if err != nil {
				return err
			}

			a.Class = l.class
			out = append(out, a)
		}

		return nil
	})

	return out, err
}

// Job returns a job's state.
func (s *Store) Job(ctx context.Context, qid queue.QueueID) (queue.Job, bool, error) {
	var (
		j  queue.Job
		ok bool
	)

	err := s.inTx(ctx, "job", func(tx pgx.Tx) error {
		var acc, exp int64

		var reportOf, hold string

		err := tx.QueryRow(ctx, `SELECT acc, env_from, eight_bit, len, sum, accepted_at, expires, max_attempts, content_released, COALESCE(env_account, ''), COALESCE(env_sender, ''), require_tls, COALESCE(env_ret, ''), COALESCE(env_envid, ''), COALESCE(report_of, ''), smtputf8, utf8_header, tls_optional, redirect_input, prepared, redirect_marker, redirect_route, return_routes, forward_routes, return_bindings, dkim2, class, trace, provenance, COALESCE(hold, ''), hook_data
			FROM sp_job WHERE namespace = $1 AND qid = $2`, s.cfg.Namespace, string(qid)).Scan(
			&j.Acc, &j.Env.From, &j.Env.EightBit, &j.Len, &j.Sum, &acc, &exp, &j.MaxAttempts, &j.ContentReleased, &j.Env.Account, &j.Env.Sender, &j.Env.RequireTLS, &j.Env.Ret, &j.Env.EnvID, &reportOf, &j.Env.SMTPUTF8, &j.Env.UTF8Header, &j.Env.TLSOptional, &j.Env.RedirectInput, &j.Env.Prepared, &j.Env.RedirectMarker, &j.Env.RedirectRoute, &j.Env.ReturnRoutes, &j.Env.ForwardRoutes, &j.Env.ReturnBindings, &j.Env.DKIM2, &j.Env.Class, &j.Env.Trace, &j.Env.Provenance, &hold, &j.Env.HookData)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}

		if err != nil {
			return err
		}

		if hold != "" {
			j.Env.Hold = &queue.AcceptHold{}
			if err := json.Unmarshal([]byte(hold), j.Env.Hold); err != nil {
				return err
			}
		}

		if reportOf != "" {
			j.Env.Report = &queue.ReportOf{}
			if err := json.Unmarshal([]byte(reportOf), j.Env.Report); err != nil {
				return fmt.Errorf("%w: report_of of %s: %w", queue.ErrFailed, qid, err)
			}
		}

		j.QID, j.AcceptedAt, j.Expires = string(qid), fromMicro(acc), fromMicro(exp)
		ok = true

		return s.recipients(ctx, tx, &j)
	})
	if err != nil || !ok {
		return queue.Job{}, false, err
	}

	return j, true, nil
}

func (s *Store) recipients(ctx context.Context, tx pgx.Tx, j *queue.Job) error {
	rows, err := tx.Query(ctx, `SELECT original, effective, route, state, attempts, failures, due, base, coalesce(token, ''), risk,
			code, enhanced, reason, report_pending, expires, locks, paused_at, remaining, coalesce(via, ''), coalesce(binding, ''), selected,
			delay_pending, delay_done, expand_pending, delay_at, doubt, override
		FROM sp_recipient WHERE namespace = $1 AND qid = $2 ORDER BY r`, s.cfg.Namespace, j.QID)
	if err != nil {
		return err
	}

	var (
		env             queue.Recipient
		ri              queue.RecipientInfo
		st              string
		due, exp, pause *int64
		delayAt         *int64
		base, remaining int64
		locks           []string
		via             string
	)

	_, err = pgx.ForEachRow(rows, []any{&env.Original, &env.Effective, &env.Route, &st, &ri.Attempts, &ri.Failures, &due, &base, &ri.Token, &ri.Risk,
		&ri.Code, &ri.Enhanced, &ri.Reason, &ri.ReportPending, &exp, &locks, &pause, &remaining, &via, &ri.Binding, &ri.Selected,
		&ri.DelayPending, &ri.DelayDone, &ri.ExpandPending, &delayAt, &ri.Doubt, &ri.Override}, func() error {
		env.Via = nil
		if via != "" {
			if err := json.Unmarshal([]byte(via), &env.Via); err != nil {
				return fmt.Errorf("%w: recipient paths of %s: %w", queue.ErrFailed, j.QID, err)
			}
		}

		// The final state stands for what the publication carried (M13.2).
		if env.Removed = nil; ri.Reason == queue.ReasonRemoved {
			env.Removed = &queue.Removal{}
		}

		ri.State, ri.Base, ri.Remaining = queue.State(st), time.Duration(base), time.Duration(remaining)
		ri.Due, ri.Expires, ri.PausedAt, ri.Locks = optMicro(due), optMicro(exp), optMicro(pause), nil
		ri.DelayAt = optMicro(delayAt)

		if len(locks) > 0 {
			ri.Locks = slices.Clone(locks)
		}

		j.Env.Recipients = append(j.Env.Recipients, env)
		j.Rcpts = append(j.Rcpts, ri)
		j.Held = j.Held || ri.Held()

		return nil
	})

	return err
}

// Expire ends leases past their deadline, then the open recipients of jobs
// whose lifetime ended, at most batch of each per call.
func (s *Store) Expire(ctx context.Context) (bool, error) {
	now := s.now()

	var tokens []string

	err := s.inTx(ctx, "expire", func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, "SELECT token FROM sp_lease WHERE namespace = $1 AND deadline < $2 ORDER BY deadline, token LIMIT $3",
			s.cfg.Namespace, micro(now), batch)
		if err != nil {
			return err
		}

		tokens, err = pgx.CollectRows(rows, pgx.RowTo[string])

		return err
	})
	if err != nil {
		return false, err
	}

	for _, t := range tokens {
		var ended []queue.EndedCopy

		if err := s.inTx(ctx, "expire", func(tx pgx.Tx) error {
			var err error

			ended, err = s.expireLease(ctx, tx, queue.Token(t), now)

			return err
		}); err != nil {
			return false, err
		}

		s.endedCopies(ended)
	}

	more, err := s.expireJobs(ctx, now)

	return more || len(tokens) == batch, err
}

// expireLease requeues the recipients of an expired lease: uncertain where
// a handoff may have happened, deferred otherwise. It returns the
// automatic copies whose lifetime the requeue ended.
func (s *Store) expireLease(ctx context.Context, tx pgx.Tx, token queue.Token, now time.Time) ([]queue.EndedCopy, error) {
	var (
		qid string
		d   int64
	)

	err := tx.QueryRow(ctx, "SELECT qid, deadline FROM sp_lease WHERE namespace = $1 AND token = $2 FOR UPDATE", s.cfg.Namespace, string(token)).Scan(&qid, &d)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && !now.After(fromMicro(d))) {
		return nil, nil // renewed or reported meanwhile
	}

	if err != nil {
		return nil, err
	}

	rows, err := tx.Query(ctx, "SELECT r, risk FROM sp_recipient WHERE namespace = $1 AND token = $2 ORDER BY r", s.cfg.Namespace, string(token))
	if err != nil {
		return nil, err
	}

	var results []queue.Result

	var (
		r    int
		risk bool
	)

	if _, err := pgx.ForEachRow(rows, []any{&r, &risk}, func() error {
		res := queue.Result{Recipient: r, Outcome: queue.OutcomeDeferred, Reason: "lease_expired"}
		if risk {
			res.Outcome, res.Reason = queue.OutcomeUncertain, "handoff_unconfirmed"
		}

		results = append(results, res)

		return nil
	}); err != nil {
		return nil, err
	}

	if err := s.apply(ctx, tx, qid, string(token), results, now); err != nil {
		return nil, err
	}

	if _, err := tx.Exec(ctx, "DELETE FROM sp_lease WHERE namespace = $1 AND token = $2", s.cfg.Namespace, string(token)); err != nil {
		return nil, err
	}

	idx := make([]int32, len(results))
	for i, res := range results {
		idx[i] = int32(res.Recipient) //nolint:gosec // recipient indexes are bounded by the recipient limit
	}

	ended, err := s.failedCopies(ctx, tx, qid, `AND r = ANY($3)`, idx)
	if err != nil {
		return nil, err
	}

	return ended, s.releaseContent(ctx, tx, qid)
}

// failedCopies lists the failed automatic copies of a job that cond,
// with its argument as $3, selects.
func (s *Store) failedCopies(ctx context.Context, tx pgx.Tx, qid, cond string, arg any) ([]queue.EndedCopy, error) {
	rows, err := tx.Query(ctx, `SELECT r, route, reason FROM sp_recipient WHERE namespace = $1 AND qid = $2 AND hidden AND state = 'failed' `+cond+` ORDER BY r`,
		s.cfg.Namespace, qid, arg)
	if err != nil {
		return nil, err
	}

	var (
		out    []queue.EndedCopy
		r      int
		route  string
		reason string
	)

	_, err = pgx.ForEachRow(rows, []any{&r, &route, &reason}, func() error {
		out = append(out, queue.EndedCopy{QID: qid, Recipient: r, Route: route, Reason: reason})

		return nil
	})

	return out, err
}

// endedCopies tells CopyEnded of copies a committed transaction ended.
func (s *Store) endedCopies(ended []queue.EndedCopy) {
	if s.cfg.CopyEnded == nil {
		return
	}

	for _, c := range ended {
		s.cfg.CopyEnded(c)
	}
}

// expireJobs ends the open, unreserved recipients of jobs whose lifetime
// has ended and releases finished content.
func (s *Store) expireJobs(ctx context.Context, now time.Time) (bool, error) {
	var qids []string

	err := s.inTx(ctx, "expire", func(tx pgx.Tx) error {
		// Only jobs with a recipient to end: expired jobs that keep their
		// content for a pending report would otherwise fill every batch.
		// Only recipients to end, not held: held or expired
		// rows that must stay would otherwise fill every batch.
		rows, err := tx.Query(ctx, `SELECT qid FROM sp_recipient WHERE namespace = $1 AND token IS NULL
				AND state IN ('ready', 'deferred', 'uncertain') AND cardinality(locks) = 0 AND expires <= $2
			GROUP BY qid ORDER BY min(expires), qid LIMIT $3`, s.cfg.Namespace, micro(now), batch)
		if err != nil {
			return err
		}

		qids, err = pgx.CollectRows(rows, pgx.RowTo[string])

		return err
	})
	if err != nil {
		return false, err
	}

	for _, qid := range qids {
		var ended []queue.EndedCopy

		if err := s.inTx(ctx, "expire", func(tx pgx.Tx) error {
			ended = nil

			if _, err := s.jobRow(ctx, tx, qid); err != nil {
				return err
			}

			var err error

			ended, err = s.endRecipients(ctx, tx, qid, now, `CASE WHEN r.state = 'uncertain' OR r.doubt THEN 'handoff.uncertain' ELSE 'expired' END`, "true",
				"cardinality(r.locks) = 0 AND r.expires <= $3")
			if err != nil {
				return err
			}

			return s.releaseContent(ctx, tx, qid)
		}); err != nil {
			return false, err
		}

		s.endedCopies(ended)
	}

	return len(qids) == batch, nil
}

// endRecipients fails the open recipients of qid without a lease that where
// selects, records each end with attempt 0 and the last reply in the same
// statement (M4.5 WP-2c), and returns the automatic copies among them. reason and
// report are SQL over the row, args the parameters from $4 on.
func (s *Store) endRecipients(ctx context.Context, tx pgx.Tx, qid string, now time.Time, reason, report, where string, args ...any) ([]queue.EndedCopy, error) {
	rows, err := tx.Query(ctx, `WITH up AS (UPDATE sp_recipient r SET state = 'failed', due = NULL, base = 0,
			report_pending = (`+report+` AND (j.env_from <> '' OR j.report_of IS NOT NULL) AND NOT r.hidden AND NOT r.no_report), delay_pending = false, reason = `+reason+`
		FROM sp_job j WHERE j.namespace = r.namespace AND j.qid = r.qid AND r.namespace = $1 AND r.qid = $2
			AND r.token IS NULL AND r.state IN ('ready', 'deferred', 'uncertain') AND $3::bigint IS NOT NULL AND `+where+`
		RETURNING r.r, r.route, r.reason, r.hidden, r.code, r.enhanced),
		ev AS (INSERT INTO sp_event (namespace, qid, r, attempt, at, route, state, code, enhanced, reason)
			SELECT $1, $2, up.r, 0, $3, up.route, 'failed', up.code, up.enhanced, up.reason FROM up),
		cf AS (INSERT INTO sp_copy_failure (namespace, qid, r, route, code, enhanced, reason, at)
			SELECT $1, $2, up.r, up.route, up.code, up.enhanced, up.reason, $3 FROM up WHERE up.hidden
			ON CONFLICT (namespace, qid, r) DO NOTHING)
		SELECT r, route, reason, hidden FROM up`,
		append([]any{s.cfg.Namespace, qid, micro(now)}, args...)...)
	if err != nil {
		return nil, err
	}

	var (
		r          int
		route, why string
		hidden     bool
		done       []int
		ended      []queue.EndedCopy
	)

	if _, err := pgx.ForEachRow(rows, []any{&r, &route, &why, &hidden}, func() error {
		done = append(done, r)

		if hidden {
			ended = append(ended, queue.EndedCopy{QID: qid, Recipient: r, Route: route, Reason: why})
		}

		return nil
	}); err != nil {
		return nil, err
	}

	return ended, s.pruneEvents(ctx, tx, qid, done)
}

// ChangeChecked is queue.Store's, in one transaction with the job row locked.
func (s *Store) ChangeChecked(ctx context.Context, qid queue.QueueID, rcpts []int, c queue.Change, version string) ([]int, string, error) {
	var (
		changed []int
		after   string
		ended   []queue.EndedCopy
	)

	err := s.inTx(ctx, "change", func(tx pgx.Tx) error {
		all, err := s.lockedVersion(ctx, tx, string(qid), version)
		if err != nil {
			return err
		}

		now := s.now()

		if changed, err = queue.ChangePlan(all, rcpts, c, now); err != nil {
			return err
		}

		if after = version; len(changed) == 0 {
			return nil
		}

		if c.Cancel {
			ended, err = s.endRecipients(ctx, tx, string(qid), now, "'"+queue.ReasonCancelled+"'", "$4::boolean", "r.r = ANY($5)", c.Report, changed)
			if err == nil {
				err = s.releaseContent(ctx, tx, string(qid))
			}
		} else {
			_, err = tx.Exec(ctx, `UPDATE sp_recipient SET due = $4, route = coalesce(nullif($5, ''), route), selected = selected OR $5 <> '',
					binding = CASE WHEN $5 = '' THEN binding END, override = CASE WHEN $5 = '' THEN override ELSE '' END
				WHERE namespace = $1 AND qid = $2 AND r = ANY($3)`, s.cfg.Namespace, string(qid), changed, micro(now), c.Route)
		}

		if err != nil {
			return err
		}

		if all, err = s.lifetimes(ctx, tx, string(qid)); err == nil {
			after = queue.HoldVersion(all)
		}

		return err
	})
	if err != nil {
		return nil, "", err
	}

	s.endedCopies(ended)

	return changed, after, nil
}

// lockedVersion locks the job against concurrent leases and reads its recipients,
// whose state version must be version unless that is empty.
func (s *Store) lockedVersion(ctx context.Context, tx pgx.Tx, qid, version string) ([]queue.RecipientInfo, error) {
	var one int

	err := tx.QueryRow(ctx, "SELECT 1 FROM sp_job WHERE namespace = $1 AND qid = $2 FOR UPDATE", s.cfg.Namespace, qid).Scan(&one)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, queue.ErrNoJob
	}

	if err != nil {
		return nil, err
	}

	all, err := s.lifetimes(ctx, tx, qid)
	if err == nil && version != "" && queue.HoldVersion(all) != version {
		return nil, queue.ErrStale
	}

	return all, err
}

// OpenContent opens the content of a valid lease's job and returns its
// published length and SHA-256. The reader fetches groupBlocks blocks per
// transaction; no transaction stays open between reads.
func (s *Store) OpenContent(ctx context.Context, token queue.Token) (io.ReadCloser, int64, string, error) {
	var (
		qid, sum string
		length   int64
	)

	err := s.inTx(ctx, "open content", func(tx pgx.Tx) error {
		l, err := s.validLease(ctx, tx, token)
		if err != nil {
			return err
		}

		qid = l.qid

		return tx.QueryRow(ctx, "SELECT len, sum FROM sp_job WHERE namespace = $1 AND qid = $2", s.cfg.Namespace, qid).Scan(&length, &sum)
	})
	if err != nil {
		return nil, 0, "", err
	}

	return &reader{s: s, qid: qid, left: length}, length, sum, nil
}

// DropReports ends the obligations r names without a publication (M3.5
// WP-4).
func (s *Store) DropReports(ctx context.Context, r queue.ReportOf) error {
	return s.inTx(ctx, "drop_reports", func(tx pgx.Tx) error {
		return s.discharge(ctx, tx, &r)
	})
}

// MarkDelayed records the delay notice obligation of up to limit open
// recipients that owe one and are due, in one statement (M3.5 WP-3b):
// accepted at or before acceptedBefore, or at a hook's delay_at no later
// than now (WP-7a). The outer conditions are checked again on the row
// version a concurrent result committed (READ COMMITTED rechecks them
// after the wait), so a time a result just moved is honoured.
func (s *Store) MarkDelayed(ctx context.Context, acceptedBefore, now time.Time, limit int) (int, error) {
	var n int64

	err := s.inTx(ctx, "mark delayed", func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE sp_recipient r SET delay_pending = true, delay_done = true
			WHERE r.namespace = $1 AND (r.qid, r.r) IN (
				SELECT x.qid, x.r FROM sp_recipient x JOIN sp_job j ON j.namespace = x.namespace AND j.qid = x.qid
				WHERE x.namespace = $1 AND x.delay AND NOT x.delay_done AND NOT x.hidden AND cardinality(x.locks) = 0
					AND x.state NOT IN ('delivered', 'relayed', 'failed')
					AND j.env_from <> '' AND NOT j.content_released
					AND CASE WHEN x.delay_at IS NULL THEN j.accepted_at <= $2 ELSE x.delay_at <= $4 END
				ORDER BY x.qid, x.r LIMIT $3)
				AND r.state NOT IN ('delivered', 'relayed', 'failed')
				AND NOT r.delay_done AND (r.delay_at IS NULL OR r.delay_at <= $4)`,
			s.cfg.Namespace, micro(s.shared(acceptedBefore)), limit, micro(s.shared(now)))
		if err != nil {
			return err
		}

		n = tag.RowsAffected()

		return nil
	})

	return int(n), err
}

// PendingReports lists up to limit jobs with a report obligation after
// the cursor, in queue ID order (M3.5 WP-2).
func (s *Store) PendingReports(ctx context.Context, after queue.QueueID, limit int) ([]queue.QueueID, error) {
	var out []queue.QueueID

	err := s.inTx(ctx, "pending reports", func(tx pgx.Tx) error {
		out = nil

		rows, err := tx.Query(ctx, `SELECT j.qid FROM sp_job j WHERE j.namespace = $1 AND NOT j.content_released AND j.qid > $3
				AND EXISTS (SELECT 1 FROM sp_recipient r WHERE r.namespace = j.namespace AND r.qid = j.qid AND (r.report_pending OR r.delay_pending OR r.expand_pending))
			ORDER BY j.qid LIMIT $2`, s.cfg.Namespace, limit, string(after))
		if err != nil {
			return err
		}

		qids, err := pgx.CollectRows(rows, pgx.RowTo[string])
		for _, q := range qids {
			out = append(out, queue.QueueID(q))
		}

		return err
	})

	return out, err
}

// Jobs lists up to limit queue IDs after after, in order, of the jobs
// whose content is not released.
func (s *Store) Jobs(ctx context.Context, after queue.QueueID, limit int) ([]queue.QueueID, error) {
	var out []queue.QueueID

	if limit <= 0 {
		return nil, nil
	}

	err := s.inTx(ctx, "jobs", func(tx pgx.Tx) error {
		out = nil

		rows, err := tx.Query(ctx, `SELECT qid FROM sp_job WHERE namespace = $1 AND NOT content_released AND qid > $3
			ORDER BY qid LIMIT $2`, s.cfg.Namespace, limit, string(after))
		if err != nil {
			return err
		}

		qids, err := pgx.CollectRows(rows, pgx.RowTo[string])
		for _, q := range qids {
			out = append(out, queue.QueueID(q))
		}

		return err
	})

	return out, err
}

// ReportContent opens the content of a job that owes a report.
func (s *Store) ReportContent(ctx context.Context, qid queue.QueueID) (io.ReadCloser, int64, string, error) {
	var (
		sum    string
		length int64
	)

	err := s.inTx(ctx, "report content", func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `SELECT len, sum FROM sp_job j WHERE namespace = $1 AND qid = $2 AND NOT content_released
				AND EXISTS (SELECT 1 FROM sp_recipient r WHERE r.namespace = j.namespace AND r.qid = j.qid AND (r.report_pending OR r.delay_pending OR r.expand_pending))`,
			s.cfg.Namespace, string(qid)).Scan(&length, &sum)
		if errors.Is(err, pgx.ErrNoRows) {
			return queue.ErrNoReport
		}

		return err
	})
	if err != nil {
		return nil, 0, "", err
	}

	return &reader{s: s, qid: string(qid), left: length}, length, sum, nil
}

// reader streams a job's blocks.
type reader struct {
	s    *Store
	qid  string
	seq  int
	buf  []byte
	left int64
}

func (r *reader) Read(p []byte) (int, error) {
	if len(r.buf) == 0 {
		if r.left == 0 {
			return 0, io.EOF
		}

		if err := r.fill(); err != nil {
			return 0, err
		}
	}

	n := copy(p, r.buf)
	r.buf = r.buf[n:]
	r.left -= int64(n)

	return n, nil
}

// fill fetches the next group of blocks with its own deadline.
func (r *reader) fill() error {
	ctx, cancel := context.WithTimeout(context.Background(), r.s.cfg.Conn.StatementTimeout)
	defer cancel()

	var group [][]byte

	err := r.s.inTx(ctx, "read content", func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, "SELECT seq, data FROM sp_block WHERE namespace = $1 AND qid = $2 AND seq >= $3 ORDER BY seq LIMIT $4",
			r.s.cfg.Namespace, r.qid, r.seq, groupBlocks)
		if err != nil {
			return err
		}

		var (
			seq  int
			data []byte
		)

		_, err = pgx.ForEachRow(rows, []any{&seq, &data}, func() error {
			// Blocks deleted under a stale reader leave a gap: the stream
			// ends short, never with later bytes.
			if seq != r.seq+len(group) {
				return io.ErrUnexpectedEOF
			}

			group = append(group, data)

			return nil
		})

		return err
	})
	if errors.Is(err, io.ErrUnexpectedEOF) {
		return err
	}

	if err != nil {
		return err
	}

	if len(group) == 0 {
		return io.ErrUnexpectedEOF
	}

	r.seq += len(group)

	for _, b := range group {
		r.buf = append(r.buf, b...)
	}

	return nil
}

func (r *reader) Close() error { return nil }
