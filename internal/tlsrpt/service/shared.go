package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/croessner/switchpost/internal/pgpool"
	"github.com/croessner/switchpost/internal/tlsrpt"
)

// Shared is the state of one organization in PostgreSQL, for any number of
// reporting services (M12.4). A batch only adds rows, under a shared lock on
// its days, so services accept in parallel; fixing a day takes that lock
// alone, sums its parts up and leaves the report's content final. A report
// to send belongs to one service for claimTime, after which another one
// takes it over.
type Shared struct {
	pool      *pgxpool.Pool
	org       string
	retention time.Duration
	timeout   time.Duration
	now       func() time.Time

	mu        sync.Mutex
	compacted string
}

const (
	// claimTime is longer than the attempts of claimMax reports take.
	claimTime = 30 * time.Minute
	claimMax  = 64

	sharedMigration int32 = 0x53505231 // "SPR1", an advisory lock class
)

var sharedTables = []string{
	`CREATE TABLE IF NOT EXISTS sp_tlsrpt_batch (
		org text NOT NULL,
		id  text NOT NULL,
		sum text NOT NULL,
		day date NOT NULL,
		PRIMARY KEY (org, id)
	)`,
	`CREATE INDEX IF NOT EXISTS sp_tlsrpt_batch_day ON sp_tlsrpt_batch (org, day)`,
	`CREATE TABLE IF NOT EXISTS sp_tlsrpt_day (
		org       text   NOT NULL,
		day       date   NOT NULL,
		domain    text   NOT NULL,
		fixed     bool   NOT NULL DEFAULT false,
		policies  jsonb,
		report_id text   NOT NULL DEFAULT '',
		status    text   NOT NULL DEFAULT '',
		first     timestamptz,
		attempts  int    NOT NULL DEFAULT 0,
		next      timestamptz,
		claimed   timestamptz,
		delivered text[] NOT NULL DEFAULT '{}',
		PRIMARY KEY (org, day, domain)
	)`,
	`CREATE TABLE IF NOT EXISTS sp_tlsrpt_part (
		org      text  NOT NULL,
		day      date  NOT NULL,
		domain   text  NOT NULL,
		batch    text  NOT NULL,
		policies jsonb NOT NULL,
		PRIMARY KEY (org, day, domain, batch)
	)`,
}

// OpenShared connects and creates the tables when they are missing.
func OpenShared(ctx context.Context, c pgpool.Config, org string, retention time.Duration, now func() time.Time) (*Shared, error) {
	if now == nil {
		now = time.Now
	}

	c.App = "switchpost-tlsrpt"
	// A batch is acknowledged once it is durable, whatever the role's or the
	// database's own setting says.
	c.Params = map[string]string{"idle_in_transaction_session_timeout": "5000", "synchronous_commit": "on"}

	pc, err := c.Pool()
	if err != nil {
		return nil, err
	}

	pool, err := pgxpool.NewWithConfig(ctx, pc)
	if err != nil {
		return nil, unavailable(err)
	}

	s := &Shared{pool: pool, org: org, retention: retention, timeout: c.ConnectTimeout + 4*c.StatementTimeout, now: now}

	err = s.tx(func(ctx context.Context, tx pgx.Tx) error {
		var there bool
		if err := tx.QueryRow(ctx, "SELECT to_regclass('public.sp_tlsrpt_part') IS NOT NULL").Scan(&there); err != nil || there {
			return err
		}

		if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1, 0)", sharedMigration); err != nil {
			return err
		}

		for _, stmt := range sharedTables {
			if _, err := tx.Exec(ctx, stmt); err != nil {
				return err
			}
		}

		return nil
	})
	if err != nil {
		pool.Close()

		return nil, err
	}

	return s, nil
}

// tx runs fn in one transaction within the store's time.
func (s *Shared) tx(fn func(ctx context.Context, tx pgx.Tx) error) error {
	ctx, cancel := context.WithTimeout(context.Background(), s.timeout)
	defer cancel()

	if err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error { return fn(ctx, tx) }); err != nil {
		return unavailable(err)
	}

	return nil
}

var errCorrupt = errors.New("a stored batch or report cannot be read")

// unavailable names a database error without its text, which may quote data.
func unavailable(err error) error {
	var pe *pgconn.PgError

	switch {
	case errors.Is(err, ErrUnavailable):
		return err
	case errors.As(err, &pe):
		return fmt.Errorf("%w: SQLSTATE %s", ErrUnavailable, pe.Code)
	case errors.Is(err, errCorrupt):
		return fmt.Errorf("%w: %w", ErrUnavailable, err)
	case errors.Is(err, context.DeadlineExceeded):
		return fmt.Errorf("%w: timeout", ErrUnavailable)
	}

	return ErrUnavailable
}

// Close ends the connections.
func (s *Shared) Close() error {
	s.pool.Close()

	return nil
}

func (s *Shared) cutoff() string {
	return s.now().UTC().Add(-s.retention).Format(time.DateOnly)
}

// Accept implements Store.
func (s *Shared) Accept(b tlsrpt.Batch) (string, int64, error) {
	sum, err := Sum(b)
	if err != nil {
		return "", 0, err
	}

	if b.Day < s.cutoff() {
		// Its deduplication record would be dropped at once.
		return Conflict, 0, nil
	}

	domains, policies, sessions, err := parts(b)
	if err != nil {
		return "", 0, err
	}

	var (
		res  string
		late int64
	)

	err = s.tx(func(ctx context.Context, tx pgx.Tx) error {
		res, late = Accepted, 0

		// The same batch at another service at the same time waits here.
		tag, err := tx.Exec(ctx, "INSERT INTO sp_tlsrpt_batch (org, id, sum, day) VALUES ($1, $2, $3, $4::date) ON CONFLICT DO NOTHING", s.org, b.ID, sum, b.Day)
		if err != nil {
			return err
		}

		if tag.RowsAffected() == 0 {
			var old string
			if err := tx.QueryRow(ctx, "SELECT sum FROM sp_tlsrpt_batch WHERE org = $1 AND id = $2", s.org, b.ID).Scan(&old); err != nil {
				return err
			}

			if res = Conflict; old == sum {
				res = Duplicate
			}

			return nil
		}

		if len(domains) == 0 {
			return nil
		}

		// Every service locks the days of a batch in the same order.
		if _, err := tx.Exec(ctx, `INSERT INTO sp_tlsrpt_day (org, day, domain)
			SELECT $1, $2::date, d FROM unnest($3::text[]) AS d ORDER BY d ON CONFLICT DO NOTHING`, s.org, b.Day, domains); err != nil {
			return err
		}

		rows, err := tx.Query(ctx, `SELECT domain FROM sp_tlsrpt_day WHERE org = $1 AND day = $2::date AND domain = ANY($3) AND NOT fixed
			ORDER BY domain FOR SHARE`, s.org, b.Day, domains)
		if err != nil {
			return err
		}

		open, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return err
		}

		for i, d := range domains {
			if !slices.Contains(open, d) {
				late += sessions[i]
			}
		}

		_, err = tx.Exec(ctx, `INSERT INTO sp_tlsrpt_part (org, day, domain, batch, policies)
			SELECT $1, $2::date, d, $3, p::jsonb FROM unnest($4::text[], $5::text[]) AS x (d, p) WHERE d = ANY($6)`, s.org, b.Day, b.ID, domains, policies, open)

		return err
	})
	if err != nil {
		return "", 0, err
	}

	return res, late, nil
}

// parts splits a batch by policy domain, sorted.
func parts(b tlsrpt.Batch) (domains, policies []string, sessions []int64, err error) {
	by := map[string][]tlsrpt.PolicyCount{}

	for _, p := range b.Policies {
		d := strings.ToLower(p.Policy.Domain)
		by[d] = append(by[d], p)
	}

	for d := range by {
		domains = append(domains, d)
	}

	slices.Sort(domains)

	for _, d := range domains {
		raw, err := json.Marshal(by[d])
		if err != nil {
			return nil, nil, nil, err
		}

		var n int64
		for _, p := range by[d] {
			n += p.Success + p.Failure
		}

		policies, sessions = append(policies, string(raw)), append(sessions, n)
	}

	return domains, policies, sessions, nil
}

// Fix implements Store. Each day is one transaction, so services share the
// work and a failure loses none of it.
func (s *Shared) Fix(followUp time.Duration, reportID func(day, domain string) string) error {
	last := s.now().UTC().Add(-followUp - 24*time.Hour).Format(time.DateOnly)

	for {
		found := false

		err := s.tx(func(ctx context.Context, tx pgx.Tx) error {
			var day, domain string

			// Only unfixed days and those no other service is fixing.
			err := tx.QueryRow(ctx, `SELECT day::text, domain FROM sp_tlsrpt_day WHERE org = $1 AND NOT fixed AND day <= $2::date
				ORDER BY day, domain LIMIT 1 FOR UPDATE SKIP LOCKED`, s.org, last).Scan(&day, &domain)
			if errors.Is(err, pgx.ErrNoRows) {
				found = false

				return nil
			}

			if err != nil {
				return err
			}

			found = true

			return s.fix(ctx, tx, day, domain, reportID(day, domain))
		})
		if err != nil || !found {
			return err
		}
	}
}

func (s *Shared) fix(ctx context.Context, tx pgx.Tx, day, domain, reportID string) error {
	// The lock on the day is held: every part is committed and none follows.
	rows, err := tx.Query(ctx, "DELETE FROM sp_tlsrpt_part WHERE org = $1 AND day = $2::date AND domain = $3 RETURNING policies::text", s.org, day, domain)
	if err != nil {
		return err
	}

	stored, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}

	merged := map[string]*tlsrpt.PolicyCount{}

	for _, raw := range stored {
		var ps []tlsrpt.PolicyCount
		if err := json.Unmarshal([]byte(raw), &ps); err != nil {
			return errCorrupt
		}

		for _, p := range ps {
			tlsrpt.Merge(merged, p)
		}
	}

	all := make([]*tlsrpt.PolicyCount, 0, len(merged))
	for _, p := range merged {
		all = append(all, p)
	}

	raw, err := json.Marshal(all)
	if err != nil {
		return err
	}

	_, err = tx.Exec(ctx, `UPDATE sp_tlsrpt_day SET fixed = true, policies = $4::text::jsonb, report_id = $5, status = $6
		WHERE org = $1 AND day = $2::date AND domain = $3`, s.org, day, domain, string(raw), reportID, StatusPending)

	return err
}

// Due implements Store: it claims at most claimMax reports.
func (s *Shared) Due() ([]Day, error) {
	var out []Day

	err := s.tx(func(ctx context.Context, tx pgx.Tx) error {
		out = nil
		now := s.now().UTC()

		rows, err := tx.Query(ctx, `UPDATE sp_tlsrpt_day d SET claimed = $2 FROM (
				SELECT day, domain FROM sp_tlsrpt_day WHERE org = $1 AND fixed AND status = $4 AND (next IS NULL OR next <= $3) AND (claimed IS NULL OR claimed <= $3)
				ORDER BY day, domain LIMIT $5 FOR UPDATE SKIP LOCKED) q
			WHERE d.org = $1 AND d.day = q.day AND d.domain = q.domain
			RETURNING d.day::text, d.domain, d.policies::text, d.report_id, d.first, d.attempts, d.next, d.delivered`,
			s.org, now.Add(claimTime), now, StatusPending, claimMax)
		if err != nil {
			return err
		}

		var (
			d           Day
			raw         string
			first, next *time.Time
			delivered   []string
		)

		_, err = pgx.ForEachRow(rows, []any{&d.Day, &d.Domain, &raw, &d.ReportID, &first, &d.Attempts, &next, &delivered}, func() error {
			got := d
			got.Fixed, got.Status, got.Delivered, got.Policies = true, StatusPending, map[string]bool{}, map[string]*tlsrpt.PolicyCount{}

			if first != nil {
				got.First = *first
			}

			if next != nil {
				got.Next = *next
			}

			for _, t := range delivered {
				got.Delivered[t] = true
			}

			var ps []tlsrpt.PolicyCount
			if err := json.Unmarshal([]byte(raw), &ps); err != nil {
				return errCorrupt
			}

			for _, p := range ps {
				tlsrpt.Merge(got.Policies, p)
			}

			out = append(out, got)

			return nil
		})

		return err
	})

	return out, err
}

// Record implements Store. A report that another service finished meanwhile
// stays finished.
func (s *Shared) Record(day, domain, status string, next time.Time, delivered []string) error {
	return s.tx(func(ctx context.Context, tx pgx.Tx) error {
		var due *time.Time
		if !next.IsZero() {
			due = &next
		}

		if delivered == nil {
			delivered = []string{}
		}

		_, err := tx.Exec(ctx, `UPDATE sp_tlsrpt_day SET status = $4, next = $5, claimed = NULL, attempts = attempts + 1, first = COALESCE(first, $6),
				delivered = ARRAY(SELECT DISTINCT t FROM unnest(delivered || $7::text[]) AS t)
			WHERE org = $1 AND day = $2::date AND domain = $3 AND status = $8`,
			s.org, day, domain, status, due, s.now().UTC(), delivered, StatusPending)

		return err
	})
}

// Compact implements Store, once per UTC day.
func (s *Shared) Compact() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	today := s.now().UTC().Format(time.DateOnly)
	if s.compacted == today {
		return nil
	}

	err := s.tx(func(ctx context.Context, tx pgx.Tx) error {
		// The days first, as Accept and Fix lock them.
		for _, table := range []string{"sp_tlsrpt_day", "sp_tlsrpt_part", "sp_tlsrpt_batch"} {
			if _, err := tx.Exec(ctx, "DELETE FROM "+table+" WHERE org = $1 AND day < $2::date", s.org, s.cutoff()); err != nil {
				return err
			}
		}

		return nil
	})
	if err == nil {
		s.compacted = today
	}

	return err
}
