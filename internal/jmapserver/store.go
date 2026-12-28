package jmapserver

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/croessner/switchpost/internal/pgpool"
)

// store keeps identities and submissions in PostgreSQL, for any number of
// servers. It is no queue of mail: content leaves it for the submission instance
// once, and every deadline goes by the database's clock.
type store struct {
	pool     *pgxpool.Pool
	timeout  time.Duration
	settings storeSettings
}

type storeSettings struct {
	// instance is where this server hands submissions over.
	instance                   string
	pending                    int64
	pendingBytes, pendingTotal int64
	retention                  time.Duration
}

const (
	schemaLock int32 = 0x53504a31 // "SPJ1", an advisory lock class
	// schemaVersion grows with every change of the tables.
	schemaVersion = 1
	// chunkSize is the content of one row.
	chunkSize = 1 << 20
	// openTime is how long a call without an answer may still publish: longer
	// than the instance works on one submission (relay.SubmitServer).
	openTime = 35 * time.Minute
	// maxChanges are the changes kept for an account.
	maxChanges = 1000
)

var tables = []string{
	`CREATE TABLE sp_jmap_account (
		account      text   PRIMARY KEY,
		id           text   NOT NULL DEFAULT '',
		state        bigint NOT NULL DEFAULT 0,
		logged_from  bigint NOT NULL DEFAULT 0,
		identities   jsonb  NOT NULL DEFAULT '[]',
		identity_rev bigint NOT NULL DEFAULT 0
	)`,
	`CREATE TABLE sp_jmap_submission (
		account        text        NOT NULL REFERENCES sp_jmap_account,
		id             text        NOT NULL,
		phase          text        NOT NULL,
		visible        boolean     NOT NULL,
		undo           text        NOT NULL,
		send_at        timestamptz NOT NULL,
		object         jsonb       NOT NULL,
		size           bigint      NOT NULL,
		stored         boolean     NOT NULL DEFAULT true,
		first_dispatch timestamptz,
		next_at        timestamptz NOT NULL,
		claim          text        NOT NULL DEFAULT '',
		attempts       int         NOT NULL DEFAULT 0,
		open_until     timestamptz NOT NULL DEFAULT '-infinity',
		instance       text        NOT NULL DEFAULT '',
		queue_id       text        NOT NULL DEFAULT '',
		last_seq       bigint      NOT NULL DEFAULT 0,
		outcome        jsonb       NOT NULL DEFAULT '{}',
		PRIMARY KEY (account, id)
	)`,
	`CREATE INDEX sp_jmap_submission_due ON sp_jmap_submission (next_at)`,
	`CREATE INDEX sp_jmap_submission_stored ON sp_jmap_submission (account) INCLUDE (size) WHERE stored`,
	`CREATE INDEX sp_jmap_submission_open ON sp_jmap_submission (phase) INCLUDE (size, stored, instance) WHERE phase <> 'done'`,
	`CREATE TABLE sp_jmap_content (
		account text  NOT NULL,
		id      text  NOT NULL,
		part    int   NOT NULL,
		data    bytea NOT NULL,
		PRIMARY KEY (account, id, part),
		FOREIGN KEY (account, id) REFERENCES sp_jmap_submission ON DELETE CASCADE
	)`,
	`CREATE TABLE sp_jmap_change (
		account text   NOT NULL,
		state   bigint NOT NULL,
		id      text   NOT NULL,
		kind    text   NOT NULL,
		PRIMARY KEY (account, state)
	)`,
	`CREATE TABLE sp_jmap_schema (version int NOT NULL)`,
}

var (
	errStoreUnavailable = errors.New("the database is not available")
	errClaimLost        = errors.New("another worker has taken the submission over")
	errNoSubmission     = errors.New("no such submission")
	errNotEnded         = errors.New("the submission has not ended")
	errStarted          = errors.New("the submission has been handed over")
	errState            = errors.New("the state has changed")
	errQuota            = errors.New("too much is waiting to be sent")
	errUncertain        = errors.New("the database does not say what became of the change")
)

func openStore(ctx context.Context, c pgpool.Config, l storeSettings) (*store, error) {
	c.App = "switchpost-jmap"
	// A client learns of a submission once it is durable, whatever the role's or
	// the database's own setting says.
	c.Params = map[string]string{"idle_in_transaction_session_timeout": "30000", "synchronous_commit": "on"}

	pc, err := c.Pool()
	if err != nil {
		return nil, err
	}

	pool, err := pgxpool.NewWithConfig(ctx, pc)
	if err != nil {
		return nil, unavailable(err)
	}

	s := &store{pool: pool, timeout: c.ConnectTimeout + 4*c.StatementTimeout, settings: l}

	if err := s.migrate(ctx); err != nil {
		pool.Close()

		return nil, err
	}

	return s, nil
}

func (s *store) close() { s.pool.Close() }

// migrate creates the tables. A later version of them is refused: an older
// server must not write what it does not know.
func (s *store) migrate(ctx context.Context) error {
	return s.tx(ctx, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1, 0)", schemaLock); err != nil {
			return err
		}

		var there bool
		if err := tx.QueryRow(ctx, "SELECT to_regclass('public.sp_jmap_schema') IS NOT NULL").Scan(&there); err != nil {
			return err
		}

		if there {
			var v int
			if err := tx.QueryRow(ctx, "SELECT version FROM sp_jmap_schema").Scan(&v); err != nil {
				return err
			}

			if v != schemaVersion {
				return fmt.Errorf("%w: the tables have version %d, this program needs %d", errStoreUnavailable, v, schemaVersion)
			}

			return nil
		}

		for _, stmt := range tables {
			if _, err := tx.Exec(ctx, stmt); err != nil {
				return err
			}
		}

		_, err := tx.Exec(ctx, "INSERT INTO sp_jmap_schema VALUES ($1)", schemaVersion)

		return err
	})
}

// tx runs fn in one transaction within the store's time. An error of fn's own
// comes back as it is.
func (s *store) tx(ctx context.Context, fn func(ctx context.Context, tx pgx.Tx) error) error {
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()

	return unavailable(pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error { return fn(ctx, tx) }))
}

// unavailable names a database error without its text, which may quote data.
func unavailable(err error) error {
	var (
		pe *pgconn.PgError
		me *methodError
		se *setError
	)

	switch {
	case err == nil, errors.As(err, &me), errors.As(err, &se):
		return err
	case slices.ContainsFunc([]error{errStoreUnavailable, errClaimLost, errNoSubmission, errNotEnded, errStarted, errState, errQuota, errKept}, func(e error) bool { return errors.Is(err, e) }):
		return err
	case errors.As(err, &pe):
		return fmt.Errorf("%w: SQLSTATE %s", errStoreUnavailable, pe.Code)
	case errors.Is(err, context.DeadlineExceeded):
		return fmt.Errorf("%w: timeout", errStoreUnavailable)
	}

	return errStoreUnavailable
}

// accountID is the account's ID at the mail store as last seen, "" if unknown.
func (s *store) accountID(ctx context.Context, account string) (string, error) {
	var id string

	err := s.pool.QueryRow(ctx, "SELECT id FROM sp_jmap_account WHERE account = $1", account).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}

	return id, unavailable(err)
}

func (s *store) setAccountID(ctx context.Context, account, id string) error {
	_, err := s.pool.Exec(ctx, "INSERT INTO sp_jmap_account (account, id) VALUES ($1, $2) ON CONFLICT (account) DO UPDATE SET id = excluded.id", account, id)

	return unavailable(err)
}

func (s *store) identities(ctx context.Context, account string) ([]*identity, error) {
	var out []*identity

	err := s.pool.QueryRow(ctx, "SELECT identities FROM sp_jmap_account WHERE account = $1", account).Scan(rawJSON{&out})
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}

	return out, unavailable(err)
}

// changeIdentities replaces the account's stored identities by what fn makes of
// them.
func (s *store) changeIdentities(ctx context.Context, account string, fn func([]*identity) ([]*identity, error)) error {
	return s.tx(ctx, func(ctx context.Context, tx pgx.Tx) error {
		var stored []*identity
		if err := tx.QueryRow(ctx, "SELECT identities FROM sp_jmap_account WHERE account = $1 FOR UPDATE", account).Scan(rawJSON{&stored}); err != nil {
			return err
		}

		next, err := fn(stored)
		if err != nil {
			return err
		}

		raw, err := json.Marshal(next)
		if err != nil {
			return err
		}

		_, err = tx.Exec(ctx, "UPDATE sp_jmap_account SET identities = $2, identity_rev = identity_rev + 1 WHERE account = $1", account, raw)

		return err
	})
}

// rawJSON scans a jsonb column.
type rawJSON struct{ dst any }

func (r rawJSON) Scan(src any) error {
	switch v := src.(type) {
	case string:
		return json.Unmarshal([]byte(v), r.dst)
	case []byte:
		return json.Unmarshal(v, r.dst)
	}

	return errors.New("no JSON")
}

// The phases of a submission. next_at is when the next step is due: the release
// of a waiting one, a repetition, a question for the outcomes, or the end of
// its retention.
const (
	phaseWaiting  = "waiting"
	phaseSending  = "sending"
	phaseTracking = "tracking"
	phaseDone     = "done"
)

const (
	undoPending  = "pending"
	undoFinal    = "final"
	undoCanceled = "canceled"
)

// submission is a row without its content.
type submission struct {
	Account, ID string
	Phase       string
	Visible     bool
	Undo        string
	SendAt      time.Time
	// Delay is the time from the creation to SendAt, which add sets by the
	// database's clock.
	Delay         time.Duration
	Object        fixed
	Size          int64
	FirstDispatch *time.Time
	Claim         string
	Attempts      int
	// Open: a call without an answer may still publish the message. Doubt: there
	// was such a call, and nothing has shown since that it published nothing.
	Open, Doubt bool
	// Late: the first handoff was more than a day ago.
	Late    bool
	QueueID string
	LastSeq int64
	Outcome outcome
}

// fixed is what a submission never changes.
type fixed struct {
	IdentityID string   `json:"identityId"`
	EmailID    string   `json:"emailId"`
	ThreadID   string   `json:"threadId"`
	Envelope   envelope `json:"envelope"`
	// Originators are the addresses that must still be the account's when a
	// delayed submission is sent.
	Originators []string `json:"originators"`
	SHA256      []byte   `json:"sha256"`
	EightBit    bool     `json:"eightBit"`
	SMTPUTF8    bool     `json:"smtputf8"`
	// Hold is the value of the request for a later release (RFC 4865 §5.1.2).
	Hold string `json:"hold,omitzero"`
}

const columns = "account, id, phase, visible, undo, send_at, object, size, first_dispatch, claim, attempts, open_until > now(), open_until <> '-infinity', coalesce(first_dispatch < now() - interval '1 day', false), queue_id, last_seq, outcome"

func scanSubmission(row pgx.CollectableRow) (*submission, error) {
	s := &submission{}

	return s, row.Scan(&s.Account, &s.ID, &s.Phase, &s.Visible, &s.Undo, &s.SendAt, rawJSON{&s.Object}, &s.Size, &s.FirstDispatch, &s.Claim, &s.Attempts, &s.Open, &s.Doubt, &s.Late, &s.QueueID, &s.LastSeq, rawJSON{&s.Outcome})
}

// change raises the account's state and records what happened to the object.
func change(ctx context.Context, tx pgx.Tx, account, id, kind string) error {
	_, err := tx.Exec(ctx, `WITH s AS (UPDATE sp_jmap_account SET state = state + 1 WHERE account = $1 RETURNING state)
		INSERT INTO sp_jmap_change SELECT $1, state, $2, $3 FROM s`, account, id, kind)
	if err != nil {
		return err
	}

	_, err = tx.Exec(ctx, `WITH gone AS (DELETE FROM sp_jmap_change WHERE account = $1 AND state <= (SELECT state FROM sp_jmap_account WHERE account = $1) - $2 RETURNING state)
		UPDATE sp_jmap_account SET logged_from = (SELECT max(state) FROM gone) WHERE account = $1 AND EXISTS (SELECT 1 FROM gone)`, account, maxChanges)

	return err
}

// lock takes the account's row, which serializes the changes of an account, and
// checks the state the client expects.
func lock(ctx context.Context, tx pgx.Tx, account string, expect *int64) error {
	var state int64
	if err := tx.QueryRow(ctx, "SELECT state FROM sp_jmap_account WHERE account = $1 FOR UPDATE", account).Scan(&state); err != nil {
		return err
	}

	if expect != nil && *expect != state {
		return errState
	}

	return nil
}

// add stores a submission with its content. One to be sent at once belongs to
// the caller under its claim for lease and is not visible yet. After
// errStoreUnavailable, added tells whether it is stored.
func (s *store) add(ctx context.Context, sub *submission, content []byte, lease time.Duration, expect *int64) error {
	raw, err := json.Marshal(sub.Object)
	if err != nil {
		return err
	}

	return s.tx(ctx, func(ctx context.Context, tx pgx.Tx) error {
		if err := lock(ctx, tx, sub.Account, expect); err != nil {
			return err
		}

		if err := s.room(ctx, tx, sub); err != nil {
			return err
		}

		if sub.SendAt.IsZero() {
			var now time.Time
			if err := tx.QueryRow(ctx, "SELECT now()").Scan(&now); err != nil {
				return err
			}

			sub.SendAt = wholeSecond(now.Add(sub.Delay))
		}

		instance := s.settings.instance
		if sub.Visible {
			instance = "" // settled when it is due
		}

		err := tx.QueryRow(ctx, `INSERT INTO sp_jmap_submission (account, id, phase, visible, undo, send_at, object, size, claim, first_dispatch, next_at, instance)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, CASE WHEN $4 THEN NULL ELSE now() END, CASE WHEN $4 THEN $6 ELSE now() + $10::interval END, $11)
			RETURNING first_dispatch`, sub.Account, sub.ID, sub.Phase, sub.Visible, sub.Undo, sub.SendAt, raw, sub.Size, sub.Claim, lease, instance).Scan(&sub.FirstDispatch)
		if err != nil {
			return err
		}

		for part, chunk := range slices.Collect(slices.Chunk(content, chunkSize)) {
			if _, err := tx.Exec(ctx, "INSERT INTO sp_jmap_content VALUES ($1, $2, $3, $4)", sub.Account, sub.ID, part, chunk); err != nil {
				return err
			}
		}

		if sub.Visible {
			return change(ctx, tx, sub.Account, sub.ID, "created")
		}

		// The state moves without a change to report, so that a second request
		// that expects the same state is refused.
		_, err = tx.Exec(ctx, "UPDATE sp_jmap_account SET state = state + 1 WHERE account = $1", sub.Account)

		return err
	})
}

// wholeSecond is the first whole second that is not before t.
func wholeSecond(t time.Time) time.Time {
	return t.UTC().Add(time.Second - time.Nanosecond).Truncate(time.Second)
}

// retry repeats a step whose effect is the same a second time while the
// database does not answer.
func retry(ctx context.Context, step func() error) error {
	err := step()

	for wait := 200 * time.Millisecond; errors.Is(err, errStoreUnavailable) && wait < 2*time.Second; wait *= 2 {
		select {
		case <-ctx.Done():
			return err
		case <-time.After(wait):
		}

		err = step()
	}

	return err
}

// row tells whether a submission is stored, and whether it is visible. The lock
// waits for a transaction that has lost its client but not ended.
func (s *store) row(ctx context.Context, account, id string) (stored, visible bool, _ error) {
	err := retry(ctx, func() error {
		return s.tx(ctx, func(ctx context.Context, tx pgx.Tx) error {
			if err := lock(ctx, tx, account, nil); err != nil {
				return err
			}

			err := tx.QueryRow(ctx, "SELECT visible FROM sp_jmap_submission WHERE account = $1 AND id = $2", account, id).Scan(&visible)
			if stored = err == nil; errors.Is(err, pgx.ErrNoRows) {
				return nil
			}

			return err
		})
	})

	return stored, visible, err
}

// room checks the bounds on what waits. The account's row is locked, the total
// is not: submissions at the same moment may exceed it by their size.
func (s *store) room(ctx context.Context, tx pgx.Tx, sub *submission) error {
	var count, bytes, total int64
	if err := tx.QueryRow(ctx, "SELECT count(*) FILTER (WHERE account = $1), coalesce(sum(size) FILTER (WHERE account = $1), 0), coalesce(sum(size), 0) FROM sp_jmap_submission WHERE stored", sub.Account).Scan(&count, &bytes, &total); err != nil {
		return err
	}

	if count >= s.settings.pending || bytes+sub.Size > s.settings.pendingBytes || total+sub.Size > s.settings.pendingTotal {
		return errQuota
	}

	return nil
}

// content reads the message of a submission.
func (s *store) content(ctx context.Context, sub *submission) ([]byte, error) {
	out := make([]byte, 0, sub.Size)

	for part := 0; int64(len(out)) < sub.Size; part++ {
		var chunk []byte
		if err := s.pool.QueryRow(ctx, "SELECT data FROM sp_jmap_content WHERE account = $1 AND id = $2 AND part = $3", sub.Account, sub.ID, part).Scan(&chunk); err != nil {
			return nil, unavailable(err)
		}

		out = append(out, chunk...)
	}

	return out, nil
}

// drop removes a submission that the instance refused while its client still
// waits: the refusal is the client's answer and nothing remains.
func (s *store) drop(ctx context.Context, sub *submission) error {
	tag, err := s.pool.Exec(ctx, "DELETE FROM sp_jmap_submission WHERE account = $1 AND id = $2 AND claim = $3 AND NOT visible", sub.Account, sub.ID, sub.Claim)
	if err != nil || tag.RowsAffected() > 0 {
		return unavailable(err)
	}

	stored, _, err := s.row(ctx, sub.Account, sub.ID)
	if err == nil && stored {
		return errClaimLost
	}

	return err
}

// claim takes over at most limit due submissions for lease. A waiting one can no
// longer be canceled from here on, and belongs to this server's instance: no
// other instance could tell whether it has the message.
func (s *store) claim(ctx context.Context, token string, lease time.Duration, limit int) ([]*submission, error) {
	type due struct{ Account, ID, Phase string }

	rows, err := s.pool.Query(ctx, "SELECT account, id, phase FROM sp_jmap_submission WHERE next_at <= now() AND (instance IN ('', $2) OR phase = 'done') ORDER BY next_at LIMIT $1", limit, s.settings.instance)
	if err != nil {
		return nil, unavailable(err)
	}

	list, err := pgx.CollectRows(rows, pgx.RowToStructByPos[due])
	if err != nil {
		return nil, unavailable(err)
	}

	var out []*submission

	for _, d := range list {
		sub, err := s.claimOne(ctx, d.Account, d.ID, d.Phase, token, lease)
		if err != nil {
			// What is claimed already must be worked on.
			if len(out) > 0 {
				return out, nil
			}

			return nil, err
		}

		if sub != nil {
			out = append(out, sub)
		}
	}

	return out, nil
}

// claimOne returns nil when another worker was faster or the account is busy.
func (s *store) claimOne(ctx context.Context, account, id, phase, token string, lease time.Duration) (*submission, error) {
	var out *submission

	err := s.tx(ctx, func(ctx context.Context, tx pgx.Tx) error {
		out = nil

		// The end of the time to cancel is a change that clients see.
		if phase == phaseWaiting {
			tag, err := tx.Exec(ctx, "SELECT 1 FROM sp_jmap_account WHERE account = $1 FOR UPDATE SKIP LOCKED", account)
			if err != nil || tag.RowsAffected() == 0 {
				return err
			}
		}

		// A claim that ran out belonged to a worker whose call may still be under
		// way.
		rows, err := tx.Query(ctx, `UPDATE sp_jmap_submission SET claim = $3, next_at = now() + $4::interval, instance = CASE instance WHEN '' THEN $7 ELSE instance END,
			open_until = CASE WHEN claim <> '' AND phase = 'sending' AND first_dispatch IS NOT NULL THEN now() + $5::interval ELSE open_until END,
			phase = CASE phase WHEN 'waiting' THEN 'sending' ELSE phase END, undo = CASE undo WHEN 'pending' THEN 'final' ELSE undo END
			WHERE account = $1 AND id = $2 AND phase = $6 AND next_at <= now() AND (instance IN ('', $7) OR phase = 'done') RETURNING `+columns, account, id, token, lease, openTime, phase, s.settings.instance)
		if err != nil {
			return err
		}

		subs, err := pgx.CollectRows(rows, scanSubmission)
		if err != nil || len(subs) == 0 {
			return err
		}

		out = subs[0]

		if phase == phaseWaiting {
			return change(ctx, tx, account, id, "updated")
		}

		return nil
	})

	return out, err
}

// dispatching records the first handoff before it happens.
func (s *store) dispatching(ctx context.Context, sub *submission) error {
	err := s.pool.QueryRow(ctx, "UPDATE sp_jmap_submission SET first_dispatch = coalesce(first_dispatch, now()) WHERE account = $1 AND id = $2 AND claim = $3 RETURNING first_dispatch",
		sub.Account, sub.ID, sub.Claim).Scan(&sub.FirstDispatch)
	if errors.Is(err, pgx.ErrNoRows) {
		return errClaimLost
	}

	return unavailable(err)
}

// call is what a handoff says about the possibility that the message is queued.
type call int

const (
	callNone   call = iota // nothing new
	callOpen               // it may be, or may still become so
	callClosed             // it is not
)

// update writes the phase, the outcome and the position of a claimed
// submission, gives the claim up until after wait and shows the change. Content is kept only while a handoff is still
// to come.
func (s *store) update(ctx context.Context, sub *submission, wait time.Duration, changed bool, c call) error {
	drop := sub.Phase != phaseSending
	changed = changed || !sub.Visible

	raw, err := json.Marshal(sub.Outcome)
	if err != nil {
		return err
	}

	return s.tx(ctx, func(ctx context.Context, tx pgx.Tx) error {
		if err := lock(ctx, tx, sub.Account, nil); err != nil {
			return err
		}

		tag, err := tx.Exec(ctx, `UPDATE sp_jmap_submission SET phase = $4, outcome = $5, last_seq = $6, queue_id = $7, attempts = $8, claim = '',
			next_at = now() + $9::interval, visible = visible OR $10, stored = stored AND NOT $11,
			open_until = CASE $12::int WHEN 1 THEN now() + $13::interval WHEN 2 THEN '-infinity' ELSE open_until END WHERE account = $1 AND id = $2 AND claim = $3`,
			sub.Account, sub.ID, sub.Claim, sub.Phase, raw, sub.LastSeq, sub.QueueID, sub.Attempts, wait, changed, drop, int(c), openTime)
		if err != nil {
			return err
		}

		if tag.RowsAffected() == 0 {
			return errClaimLost
		}

		if drop {
			if _, err := tx.Exec(ctx, "DELETE FROM sp_jmap_content WHERE account = $1 AND id = $2", sub.Account, sub.ID); err != nil {
				return err
			}
		}

		if !changed {
			return nil
		}

		kind := "updated"
		if !sub.Visible {
			kind = "created"
		}

		return change(ctx, tx, sub.Account, sub.ID, kind)
	})
}

// cancel ends a waiting submission if wanted, which sees it as it is, says so.
// It returns the submission and whether it has changed.
func (s *store) cancel(ctx context.Context, account, id string, expect *int64, wanted func(*submission) (bool, error)) (sub *submission, changed bool, _ error) {
	err := s.tx(ctx, func(ctx context.Context, tx pgx.Tx) error {
		if err := lock(ctx, tx, account, expect); err != nil {
			return err
		}

		var err error
		if sub, err = findVisible(ctx, tx, account, id); err != nil {
			return err
		}

		if changed, err = wanted(sub); err != nil || !changed {
			return err
		}

		if sub.Phase != phaseWaiting {
			return errStarted
		}

		if _, err := tx.Exec(ctx, "UPDATE sp_jmap_submission SET phase = 'done', undo = 'canceled', stored = false, next_at = now() + $3::interval WHERE account = $1 AND id = $2", account, id, s.settings.retention); err != nil {
			return err
		}

		if _, err := tx.Exec(ctx, "DELETE FROM sp_jmap_content WHERE account = $1 AND id = $2", account, id); err != nil {
			return err
		}

		return change(ctx, tx, account, id, "updated")
	})

	return sub, changed && err == nil, err
}

// findVisible locks and reads one visible submission.
func findVisible(ctx context.Context, tx pgx.Tx, account, id string) (*submission, error) {
	rows, err := tx.Query(ctx, "SELECT "+columns+" FROM sp_jmap_submission WHERE account = $1 AND id = $2 AND visible FOR UPDATE", account, id)
	if err != nil {
		return nil, err
	}

	sub, err := pgx.CollectExactlyOneRow(rows, scanSubmission)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, errNoSubmission
	}

	return sub, err
}

// remove destroys an ended submission for the client.
func (s *store) remove(ctx context.Context, account, id string, expect *int64) (*submission, error) {
	var sub *submission

	err := s.tx(ctx, func(ctx context.Context, tx pgx.Tx) error {
		if err := lock(ctx, tx, account, expect); err != nil {
			return err
		}

		var err error
		if sub, err = findVisible(ctx, tx, account, id); err != nil {
			return err
		}

		if sub.Phase != phaseDone {
			return errNotEnded
		}

		if _, err := tx.Exec(ctx, "DELETE FROM sp_jmap_submission WHERE account = $1 AND id = $2", account, id); err != nil {
			return err
		}

		return change(ctx, tx, account, id, "destroyed")
	})

	return sub, err
}

// expire destroys a claimed submission whose retention is over.
func (s *store) expire(ctx context.Context, sub *submission) error {
	return s.tx(ctx, func(ctx context.Context, tx pgx.Tx) error {
		if err := lock(ctx, tx, sub.Account, nil); err != nil {
			return err
		}

		tag, err := tx.Exec(ctx, "DELETE FROM sp_jmap_submission WHERE account = $1 AND id = $2 AND claim = $3", sub.Account, sub.ID, sub.Claim)
		if err != nil || tag.RowsAffected() == 0 {
			return err
		}

		return change(ctx, tx, sub.Account, sub.ID, "destroyed")
	})
}

// list reads the account's state and its visible submissions, the oldest first,
// all of one moment: those with the given IDs, or for nil at most limit.
func (s *store) list(ctx context.Context, account string, ids []string, limit int) (int64, []*submission, error) {
	return s.visible(ctx, account, scanSubmission, columns, "AND ($2::text[] IS NULL OR id = ANY($2)) ORDER BY send_at, id LIMIT $3", ids, limit)
}

// outline reads of all visible submissions what a query filters and sorts by.
func (s *store) outline(ctx context.Context, account string) (int64, []*submission, error) {
	return s.visible(ctx, account, func(row pgx.CollectableRow) (*submission, error) {
		b := &submission{}

		return b, row.Scan(&b.ID, &b.Undo, &b.SendAt, &b.Object.IdentityID, &b.Object.EmailID, &b.Object.ThreadID)
	}, "id, undo, send_at, object->>'identityId', object->>'emailId', object->>'threadId'", "")
}

func (s *store) visible(ctx context.Context, account string, scan pgx.RowToFunc[*submission], cols, more string, args ...any) (state int64, subs []*submission, _ error) {
	err := s.read(ctx, func(ctx context.Context, tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, "SELECT state FROM sp_jmap_account WHERE account = $1", account).Scan(&state); err != nil {
			return err
		}

		rows, err := tx.Query(ctx, "SELECT "+cols+" FROM sp_jmap_submission WHERE account = $1 AND visible "+more, append([]any{account}, args...)...)
		if err != nil {
			return err
		}

		subs, err = pgx.CollectRows(rows, scan)

		return err
	})

	return state, subs, err
}

func (s *store) read(ctx context.Context, fn func(ctx context.Context, tx pgx.Tx) error) error {
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()

	return unavailable(pgx.BeginTxFunc(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error { return fn(ctx, tx) }))
}

func (s *store) state(ctx context.Context, account string) (int64, error) {
	var state int64

	err := s.pool.QueryRow(ctx, "SELECT state FROM sp_jmap_account WHERE account = $1", account).Scan(&state)

	return state, unavailable(err)
}

// logged is one recorded change.
type logged struct {
	State    int64
	ID, Kind string
}

var errTooOld = errors.New("the changes since then are not kept")

// changes reads what was recorded after since.
func (s *store) changes(ctx context.Context, account string, since int64) (state int64, list []logged, _ error) {
	var from int64

	err := s.read(ctx, func(ctx context.Context, tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, "SELECT state, logged_from FROM sp_jmap_account WHERE account = $1", account).Scan(&state, &from); err != nil {
			return err
		}

		rows, err := tx.Query(ctx, "SELECT state, id, kind FROM sp_jmap_change WHERE account = $1 AND state > $2 ORDER BY state", account, since)
		if err != nil {
			return err
		}

		list, err = pgx.CollectRows(rows, pgx.RowToStructByPos[logged])

		return err
	})
	if err == nil && (since < from || since > state) {
		err = errTooOld
	}

	return state, list, err
}

// revision is what the event streams compare.
type revision struct {
	Account     string
	State       int64
	IdentityRev int64
}

func (s *store) revisions(ctx context.Context, accounts []string) ([]revision, error) {
	rows, err := s.pool.Query(ctx, "SELECT account, state, identity_rev FROM sp_jmap_account WHERE account = ANY($1)", accounts)
	if err != nil {
		return nil, unavailable(err)
	}

	out, err := pgx.CollectRows(rows, pgx.RowToStructByPos[revision])

	return out, unavailable(err)
}

// backlog is what has not ended, for the metrics.
type backlog struct {
	count          map[string]int64 // by phase
	bytes, foreign int64
}

func (s *store) backlog(ctx context.Context) (backlog, error) {
	b := backlog{count: map[string]int64{phaseWaiting: 0, phaseSending: 0, phaseTracking: 0}}

	rows, err := s.pool.Query(ctx, `SELECT phase, count(*), coalesce(sum(size) FILTER (WHERE stored), 0)::bigint, count(*) FILTER (WHERE instance NOT IN ('', $1))
		FROM sp_jmap_submission WHERE phase <> 'done' GROUP BY phase`, s.settings.instance)
	if err != nil {
		return b, unavailable(err)
	}

	type row struct {
		Phase                 string
		Count, Bytes, Foreign int64
	}

	list, err := pgx.CollectRows(rows, pgx.RowToStructByPos[row])

	for _, r := range list {
		b.count[r.Phase] = r.Count
		b.bytes += r.Bytes
		b.foreign += r.Foreign
	}

	return b, unavailable(err)
}
