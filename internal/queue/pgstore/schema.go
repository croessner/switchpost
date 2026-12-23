package pgstore

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/jackc/pgx/v5"

	"github.com/croessner/switchpost/internal/queue"
)

// schemaVersion is the schema this binary writes. A newer schema in the
// database stops the store.
const schemaVersion = 48

// Times are Unix microseconds, durations nanoseconds.
// Every table carries the namespace, so several logical queues share one
// database.
var schema = []string{
	`CREATE TABLE IF NOT EXISTS sp_schema (version integer NOT NULL)`,
	`CREATE TABLE IF NOT EXISTS sp_owner (
		namespace text PRIMARY KEY,
		epoch bigint NOT NULL)`,
	`CREATE TABLE IF NOT EXISTS sp_counter (
		namespace text PRIMARY KEY,
		attempt bigint NOT NULL DEFAULT 0,
		cursor bigint NOT NULL DEFAULT 0,
		messages bigint NOT NULL DEFAULT 0,
		bytes bigint NOT NULL DEFAULT 0,
		prepared_bytes bigint NOT NULL DEFAULT 0)`,
	`CREATE TABLE IF NOT EXISTS sp_acceptance (
		namespace text NOT NULL,
		acc text NOT NULL,
		qid text,
		state text NOT NULL CHECK (state IN ('prepared', 'released', 'aborted')),
		deadline bigint NOT NULL,
		len bigint,
		sum text,
		env_sum text,
		PRIMARY KEY (namespace, acc),
		CHECK (qid IS NOT NULL OR state = 'aborted'))`,
	`CREATE TABLE IF NOT EXISTS sp_block (
		namespace text NOT NULL,
		qid text NOT NULL,
		seq integer NOT NULL,
		len integer NOT NULL CHECK (len > 0),
		data bytea NOT NULL,
		PRIMARY KEY (namespace, qid, seq))`,
	// Content is already incompressible or small; out-of-line storage
	// without compression keeps reads proportional to the bytes.
	`ALTER TABLE sp_block ALTER COLUMN data SET STORAGE EXTERNAL`,
	`CREATE TABLE IF NOT EXISTS sp_job (
		namespace text NOT NULL,
		qid text NOT NULL,
		acc text NOT NULL,
		env_from text NOT NULL,
		eight_bit boolean NOT NULL,
		len bigint NOT NULL,
		sum text NOT NULL,
		accepted_at bigint NOT NULL,
		expires bigint NOT NULL,
		max_attempts bigint NOT NULL,
		content_released boolean NOT NULL DEFAULT false,
		held boolean NOT NULL DEFAULT false,
		PRIMARY KEY (namespace, qid))`,
	`CREATE TABLE IF NOT EXISTS sp_recipient (
		namespace text NOT NULL,
		qid text NOT NULL,
		r integer NOT NULL,
		original text NOT NULL,
		effective text NOT NULL,
		route text NOT NULL,
		state text NOT NULL CHECK (state IN ('ready', 'active', 'deferred', 'uncertain', 'delivered', 'relayed', 'failed')),
		attempts bigint NOT NULL DEFAULT 0,
		failures bigint NOT NULL DEFAULT 0,
		due bigint,
		base bigint NOT NULL DEFAULT 0,
		token text,
		risk boolean NOT NULL DEFAULT false,
		code integer NOT NULL DEFAULT 0,
		enhanced text NOT NULL DEFAULT '',
		reason text NOT NULL DEFAULT '',
		report_pending boolean NOT NULL DEFAULT false,
		PRIMARY KEY (namespace, qid, r))`,
	`CREATE INDEX IF NOT EXISTS sp_recipient_token ON sp_recipient (namespace, token) WHERE token IS NOT NULL`,
	`CREATE TABLE IF NOT EXISTS sp_lease (
		namespace text NOT NULL,
		token text NOT NULL,
		qid text NOT NULL,
		attempt bigint NOT NULL,
		deadline bigint NOT NULL,
		fixed_end bigint NOT NULL,
		retry boolean NOT NULL,
		PRIMARY KEY (namespace, token))`,
	`CREATE INDEX IF NOT EXISTS sp_lease_qid ON sp_lease (namespace, qid)`,
	`CREATE INDEX IF NOT EXISTS sp_lease_deadline ON sp_lease (namespace, deadline)`,

	// Version 2 (M2.3): a lifetime and hold per recipient. The statements
	// also upgrade a version 1 schema: the job's lifetime becomes each
	// recipient's, and a job-wide integrity hold, whose pause start was not
	// recorded, becomes a lock as of the job's lifetime end with no
	// remaining budget (no production database predates M2.3).
	`ALTER TABLE sp_recipient ADD COLUMN IF NOT EXISTS expires bigint`,
	`ALTER TABLE sp_recipient ADD COLUMN IF NOT EXISTS locks text[] NOT NULL DEFAULT '{}'`,
	`ALTER TABLE sp_recipient ADD COLUMN IF NOT EXISTS paused_at bigint`,
	`ALTER TABLE sp_recipient ADD COLUMN IF NOT EXISTS remaining bigint NOT NULL DEFAULT 0`,
	`UPDATE sp_recipient r SET expires = j.expires FROM sp_job j
		WHERE j.namespace = r.namespace AND j.qid = r.qid AND r.expires IS NULL AND cardinality(r.locks) = 0`,
	`UPDATE sp_recipient r SET locks = '{integrity}', paused_at = j.expires, remaining = 0, expires = NULL FROM sp_job j
		WHERE j.namespace = r.namespace AND j.qid = r.qid AND j.held AND r.state NOT IN ('delivered', 'relayed', 'failed')`,
	`UPDATE sp_job SET held = false WHERE held`,
	`DROP INDEX IF EXISTS sp_recipient_due`,
	`CREATE INDEX IF NOT EXISTS sp_recipient_expires ON sp_recipient (namespace, expires, qid)
		WHERE token IS NULL AND state IN ('ready', 'deferred', 'uncertain') AND cardinality(locks) = 0`,

	// Version 3 (M2.5): content is marked for deletion and its blocks are
	// deleted in bounded batches; pending is what the mark still holds.
	`CREATE TABLE IF NOT EXISTS sp_deletion (
		namespace text NOT NULL,
		qid text NOT NULL,
		kind text NOT NULL CHECK (kind IN ('content', 'prepared')),
		marked_at bigint NOT NULL,
		pending bigint NOT NULL,
		PRIMARY KEY (namespace, qid))`,
	`CREATE INDEX IF NOT EXISTS sp_deletion_marked ON sp_deletion (namespace, marked_at, qid)`,
	// The selection pages by (due, qid, r) (M2.5); this index replaces
	// the version 2 index on (due, qid).
	`DROP INDEX IF EXISTS sp_recipient_due2`,
	`CREATE INDEX IF NOT EXISTS sp_recipient_due3 ON sp_recipient (namespace, due, qid, r)
		WHERE token IS NULL AND state IN ('ready', 'deferred', 'uncertain') AND cardinality(locks) = 0`,
	// Without statistics on the lock count the planner takes any filter on
	// it for 0.5 % of the rows and scans the due index whole (M2.5).
	`CREATE STATISTICS IF NOT EXISTS sp_recipient_unlocked ON (cardinality(locks)) FROM sp_recipient`,

	// Version 4 (M3.1): the account ID of an authenticated submission;
	// NULL for a message received without a login.
	`ALTER TABLE sp_job ADD COLUMN IF NOT EXISTS env_account text`,

	// Version 5 (M3.2): the paths from received RCPTs to the recipient
	// (queue.Via) as JSON; NULL for a recipient published before, which
	// reads as one direct origin.
	`ALTER TABLE sp_recipient ADD COLUMN IF NOT EXISTS via text`,

	// Version 6 (M3.2): the canonical reverse-path for outbound MAIL FROM
	// (queue.Envelope.Sender); NULL means env_from.
	`ALTER TABLE sp_job ADD COLUMN IF NOT EXISTS env_sender text`,

	// Version 7 (M3.2): an automatic copy only (queue.Recipient.Hidden);
	// leases keep such recipients apart from visible ones, and they carry
	// no report obligation.
	`ALTER TABLE sp_recipient ADD COLUMN IF NOT EXISTS hidden boolean NOT NULL DEFAULT false`,

	// Version 8 (M3.4): the MAIL parameter REQUIRETLS
	// (queue.Envelope.RequireTLS); every recipient and retry keeps it.
	`ALTER TABLE sp_job ADD COLUMN IF NOT EXISTS require_tls boolean NOT NULL DEFAULT false`,

	// Version 9 (M3.4): the egress identity a recipient is bound to at
	// its first lease (queue.RecipientInfo.Binding); NULL while unbound.
	`ALTER TABLE sp_recipient ADD COLUMN IF NOT EXISTS binding text`,

	// Version 10 (M3.4 WP-8b): admission quota charges per key, written
	// in the release transaction; each release deletes a bounded batch
	// of rows beyond queue.QuotaHorizon.
	`CREATE TABLE IF NOT EXISTS sp_quota (
		namespace text NOT NULL,
		key text NOT NULL,
		at bigint NOT NULL,
		messages bigint NOT NULL,
		accepted bigint NOT NULL,
		final bigint NOT NULL)`,
	`CREATE INDEX IF NOT EXISTS sp_quota_key ON sp_quota (namespace, key, at)`,

	// Version 11: the index of the bounded expiry of sp_quota.
	`CREATE INDEX IF NOT EXISTS sp_quota_at ON sp_quota (namespace, at)`,

	// Version 12 (M3.4 WP-9a): a recipient whose route is bound by route
	// selection; the route column then holds the chosen route.
	`ALTER TABLE sp_recipient ADD COLUMN IF NOT EXISTS selected boolean NOT NULL DEFAULT false`,

	// Version 14 (M3.5 WP-1): the MAIL parameters RET and ENVID
	// (queue.Envelope.Ret, EnvID), in xtext; NULL without them.
	`ALTER TABLE sp_job ADD COLUMN IF NOT EXISTS env_ret text`,
	`ALTER TABLE sp_job ADD COLUMN IF NOT EXISTS env_envid text`,

	// Version 15 (M3.5 WP-2): the link of a generated report to the
	// original job's recipients (queue.Envelope.Report, JSON), and the
	// index that finds jobs owing a report.
	`ALTER TABLE sp_job ADD COLUMN IF NOT EXISTS report_of text`,
	`CREATE INDEX IF NOT EXISTS sp_recipient_report ON sp_recipient (namespace, qid) WHERE report_pending`,
	// no_report: a final failure owes no report (an automatic copy, or
	// NOTIFY without FAILURE on every visible path; queue.Recipient.
	// WantsFailureReport). migrate derives it for older rows from their
	// paths.
	`ALTER TABLE sp_recipient ADD COLUMN IF NOT EXISTS no_report boolean NOT NULL DEFAULT false`,

	// Version 16 (M3.5 WP-3): success marks a recipient whose delivery or
	// relay owes a success report (queue.Recipient.WantsSuccessReport);
	// migrate derives it for rows written before.
	`ALTER TABLE sp_recipient ADD COLUMN IF NOT EXISTS success boolean NOT NULL DEFAULT false`,

	// Version 17 (M3.5 WP-3b): delay marks a recipient whose paths ask
	// for a delay notice (queue.Recipient.WantsDelayReport); delay_pending
	// is the obligation and delay_done the marker that it was recorded.
	`ALTER TABLE sp_recipient ADD COLUMN IF NOT EXISTS delay boolean NOT NULL DEFAULT false`,
	`ALTER TABLE sp_recipient ADD COLUMN IF NOT EXISTS delay_pending boolean NOT NULL DEFAULT false`,
	`ALTER TABLE sp_recipient ADD COLUMN IF NOT EXISTS delay_done boolean NOT NULL DEFAULT false`,
	`CREATE INDEX IF NOT EXISTS sp_recipient_delay ON sp_recipient (namespace, qid) WHERE delay AND NOT delay_done`,

	// Version 18 (M3.5 WP-3c): expand_pending is the expanded report
	// obligation a recipient carries for split origins
	// (queue.Envelope.ExpandedOrigins), recorded at publication; jobs
	// published before owe none.
	`ALTER TABLE sp_recipient ADD COLUMN IF NOT EXISTS expand_pending boolean NOT NULL DEFAULT false`,

	// Version 19 (M3.5 WP-4b): report marks a generated report's
	// acceptance, which may use the report headroom beyond the capacity
	// limits (queue.ReportHeadroom).
	`ALTER TABLE sp_acceptance ADD COLUMN IF NOT EXISTS report boolean NOT NULL DEFAULT false`,

	// Version 20 (M3.5 WP-7): delay_at is an outbound hook's nextDsnAt,
	// when the delay notice not yet recorded becomes due instead of
	// dsn.after past acceptance (queue.RecipientInfo.DelayAt).
	`ALTER TABLE sp_recipient ADD COLUMN IF NOT EXISTS delay_at bigint`,

	// Version 21 (M3.5 WP-7c5a finding F1): doubt marks a recipient
	// leased again from the uncertain state (queue.RecipientInfo.Doubt);
	// rows written before carry none, and an uncertain one gets it at its
	// next lease.
	`ALTER TABLE sp_recipient ADD COLUMN IF NOT EXISTS doubt boolean NOT NULL DEFAULT false`,

	// Version 22 (M3.6 WP-3b): the MAIL parameter SMTPUTF8 and a header
	// section with non-ASCII octets (queue.Envelope.SMTPUTF8,
	// UTF8Header); jobs published before carry neither.
	`ALTER TABLE sp_job ADD COLUMN IF NOT EXISTS smtputf8 boolean NOT NULL DEFAULT false`,
	`ALTER TABLE sp_job ADD COLUMN IF NOT EXISTS utf8_header boolean NOT NULL DEFAULT false`,

	// Version 23 (M4.3 WP-1): a message tagged "TLS-Required: No"
	// (queue.Envelope.TLSOptional); jobs published before carry none.
	`ALTER TABLE sp_job ADD COLUMN IF NOT EXISTS tls_optional boolean NOT NULL DEFAULT false`,

	// Version 24 (M4.5 WP-2c): the recorded outcomes of each recipient
	// (queue.Event), at most queue.MaxEvents per recipient, in the order
	// id gives; jobs published before have none for their past results.
	`CREATE TABLE IF NOT EXISTS sp_event (
		id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
		namespace text NOT NULL,
		qid text NOT NULL,
		r integer NOT NULL,
		attempt bigint NOT NULL,
		at bigint NOT NULL,
		route text NOT NULL,
		state text NOT NULL,
		code integer NOT NULL,
		enhanced text NOT NULL,
		reason text NOT NULL)`,
	`CREATE INDEX IF NOT EXISTS sp_event_qid ON sp_event (namespace, qid, r, id)`,
	// Version 25 (M4.5 WP-4c): the inventory finds held
	// recipients through this index; its counts still read every open
	// recipient once. Created without CONCURRENTLY inside the migration,
	// it blocks writes to sp_recipient while it builds.
	`CREATE INDEX IF NOT EXISTS sp_recipient_held ON sp_recipient (namespace, qid) WHERE cardinality(locks) > 0`,
	// Version 26 (M4.5f): the durable failure records of automatic
	// copies (queue.CopyFailure), written with the failed state and kept
	// after the job; escalated ones are trimmed to queue.MaxCopyFailures.
	`CREATE TABLE IF NOT EXISTS sp_copy_failure (
		seq bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
		namespace text NOT NULL,
		qid text NOT NULL,
		r integer NOT NULL,
		route text NOT NULL,
		code integer NOT NULL,
		enhanced text NOT NULL,
		reason text NOT NULL,
		at bigint NOT NULL,
		escalated boolean NOT NULL DEFAULT false)`,
	`CREATE UNIQUE INDEX IF NOT EXISTS sp_copy_failure_rcpt ON sp_copy_failure (namespace, qid, r)`,
	`CREATE INDEX IF NOT EXISTS sp_copy_failure_pending ON sp_copy_failure (namespace, seq) WHERE NOT escalated`,
	`CREATE INDEX IF NOT EXISTS sp_copy_failure_escalated ON sp_copy_failure (namespace, seq) WHERE escalated`,
	// Version 27 (M6.1): a message from a redirect input
	// (queue.Envelope.RedirectInput); jobs published before carry none.
	`ALTER TABLE sp_job ADD COLUMN IF NOT EXISTS redirect_input boolean NOT NULL DEFAULT false`,
	// Version 28 (M6.1): a copy srsmail prepared (queue.Envelope.Prepared).
	`ALTER TABLE sp_job ADD COLUMN IF NOT EXISTS prepared boolean NOT NULL DEFAULT false`,
	// Version 29 (M6.1): the marker field a redirect input's relay host
	// read at admission (queue.Envelope.RedirectMarker).
	`ALTER TABLE sp_job ADD COLUMN IF NOT EXISTS redirect_marker text NOT NULL DEFAULT ''`,
	// Version 30 (M6.1): the relay host of a redirect input at admission
	// (queue.Envelope.RedirectRoute).
	`ALTER TABLE sp_job ADD COLUMN IF NOT EXISTS redirect_route text NOT NULL DEFAULT ''`,
	// Version 31 (M6.1): the srsmail return routes and the redirect
	// routes of alias forwards at publication (queue.Envelope
	// ReturnRoutes, ForwardRoutes).
	`ALTER TABLE sp_job ADD COLUMN IF NOT EXISTS return_routes text[] NOT NULL DEFAULT '{}'`,
	`ALTER TABLE sp_job ADD COLUMN IF NOT EXISTS forward_routes text[] NOT NULL DEFAULT '{}'`,
	// Version 32 (M6.1): the return routes' egress identities at
	// publication (queue.Envelope.ReturnBindings).
	`ALTER TABLE sp_job ADD COLUMN IF NOT EXISTS return_bindings text[] NOT NULL DEFAULT '{}'`,
	// Version 33 (M6.1): DKIM2 fields in the message as received
	// (queue.Envelope.DKIM2).
	`ALTER TABLE sp_job ADD COLUMN IF NOT EXISTS dkim2 boolean NOT NULL DEFAULT false`,

	// Version 34 (M6.1): the receipt of a prepared copy (queue.Copy). It
	// outlives the job.
	`CREATE TABLE IF NOT EXISTS sp_copy_receipt (
		namespace text   NOT NULL,
		id        text   NOT NULL,
		binding   text   NOT NULL,
		qid       text   NOT NULL,
		expires   bigint NOT NULL,
		PRIMARY KEY (namespace, id)
	)`,
	`CREATE INDEX IF NOT EXISTS sp_copy_receipt_expires ON sp_copy_receipt (namespace, expires)`,

	// Version 35 (M7.1): the delivery class of a job (queue.Envelope.Class).
	`ALTER TABLE sp_job ADD COLUMN IF NOT EXISTS class text NOT NULL DEFAULT ''`,

	// Version 36 (M7.1): the span context of a job's acceptance
	// (queue.Envelope.Trace).
	`ALTER TABLE sp_job ADD COLUMN IF NOT EXISTS trace text NOT NULL DEFAULT ''`,

	// Version 37 (M8.1): the bytes a source service handed over.
	`ALTER TABLE sp_quota ADD COLUMN IF NOT EXISTS bytes bigint NOT NULL DEFAULT 0`,

	// Version 38 (M11.3): the origin of a job (queue.Envelope.Provenance).
	`ALTER TABLE sp_job ADD COLUMN IF NOT EXISTS provenance text NOT NULL DEFAULT ''`,

	// Version 39 (M12.3): how an attempt's peer was found and secured
	// (queue.Event.Evidence).
	`ALTER TABLE sp_event ADD COLUMN IF NOT EXISTS evidence text NOT NULL DEFAULT ''`,

	// Version 40 (M13.1): who held a job at its acceptance and why
	// (queue.Envelope.Hold).
	`ALTER TABLE sp_job ADD COLUMN IF NOT EXISTS hold text`,

	// Version 41 (M13.2): a queue ID the receiver chose names one acceptance
	// only (queue.Store.PrepareAs).
	`CREATE UNIQUE INDEX IF NOT EXISTS sp_acceptance_qid ON sp_acceptance (namespace, qid)`,

	// Version 42 (M14): what MTA hook scanners keep with a job
	// (queue.Envelope.HookData).
	`ALTER TABLE sp_job ADD COLUMN IF NOT EXISTS hook_data text NOT NULL DEFAULT ''`,

	// Version 43 (M14.3): properties a recipient is bound to beside its route
	// (queue.RecipientInfo.Override).
	`ALTER TABLE sp_recipient ADD COLUMN IF NOT EXISTS override text NOT NULL DEFAULT ''`,

	// Version 44 (M15.2): several managers of one namespace: whether its
	// owners share it, which one does the upkeep until when (a row of its own,
	// since every transaction holds the owner's), and when a route may lease
	// again.
	`ALTER TABLE sp_owner ADD COLUMN IF NOT EXISTS shared boolean NOT NULL DEFAULT false`,
	`CREATE TABLE IF NOT EXISTS sp_leader (
		namespace text PRIMARY KEY,
		leader text NOT NULL,
		until bigint NOT NULL)`,
	`CREATE TABLE IF NOT EXISTS sp_pace (
		namespace text NOT NULL,
		route text NOT NULL,
		next bigint NOT NULL,
		PRIMARY KEY (namespace, route))`,

	// Version 45 (M15.4): the server's history the last owner wrote on; 0 for
	// one before it was kept.
	`ALTER TABLE sp_owner ADD COLUMN IF NOT EXISTS timeline bigint NOT NULL DEFAULT 0`,

	// Version 46 (M15.5): the move phase of a namespace (queue.PhaseMoved and the
	// others); empty for one in service.
	`ALTER TABLE sp_owner ADD COLUMN IF NOT EXISTS phase text NOT NULL DEFAULT ''`,

	// Version 47 (M15.2): which write of an acceptance's content its blocks
	// belong to, so that two managers never mix theirs.
	`ALTER TABLE sp_acceptance ADD COLUMN IF NOT EXISTS writer text NOT NULL DEFAULT ''`,

	// Version 48 (M17.1): the record of a native submission
	// (queue.SubmissionRecord), which outlives its job, and the latest outcome
	// of each of its recipients.
	`CREATE TABLE IF NOT EXISTS sp_submission (
		namespace text NOT NULL,
		id text NOT NULL,
		binding text NOT NULL,
		qid text NOT NULL,
		retain bigint NOT NULL,
		ended bigint,
		seq bigint NOT NULL DEFAULT 0,
		origins text NOT NULL,
		PRIMARY KEY (namespace, id))`,
	`CREATE UNIQUE INDEX IF NOT EXISTS sp_submission_qid ON sp_submission (namespace, qid)`,
	`CREATE INDEX IF NOT EXISTS sp_submission_over ON sp_submission (namespace, (ended + retain)) WHERE ended IS NOT NULL`,
	`CREATE TABLE IF NOT EXISTS sp_submission_status (
		namespace text NOT NULL,
		id text NOT NULL,
		r integer NOT NULL,
		seq bigint NOT NULL,
		state text NOT NULL,
		code integer NOT NULL,
		enhanced text NOT NULL,
		at bigint NOT NULL,
		PRIMARY KEY (namespace, id, r),
		FOREIGN KEY (namespace, id) REFERENCES sp_submission (namespace, id) ON DELETE CASCADE)`,
}

// migrate creates or checks the schema under the migration lock.
func migrate(ctx context.Context, tx pgx.Tx) error {
	var (
		exists bool
		v      int
	)

	if err := tx.QueryRow(ctx, "SELECT to_regclass('sp_schema') IS NOT NULL").Scan(&exists); err != nil {
		return err
	}

	if exists {
		if err := tx.QueryRow(ctx, "SELECT max(version) FROM sp_schema").Scan(&v); err != nil {
			return err
		}

		if v > schemaVersion {
			return fmt.Errorf("%w: database schema version %d is newer than this binary's %d", queue.ErrFailed, v, schemaVersion)
		}

		if v == schemaVersion {
			return nil
		}
	}

	for _, ddl := range schema {
		if _, err := tx.Exec(ctx, ddl); err != nil {
			return err
		}
	}

	if exists {
		if err := upgradeRows(ctx, tx, v); err != nil {
			return err
		}
	}

	_, err := tx.Exec(ctx, "INSERT INTO sp_schema (version) VALUES ($1)", schemaVersion)

	return err
}

// backfillSuccess derives the success column of rows written before
// version 16 from the paths of their jobs' recipients (M3.5 WP-3).
func backfillSuccess(ctx context.Context, tx pgx.Tx) error {
	// Only a recipient still open can owe the report: jobs with an open recipient that asks for SUCCESS.
	rows, err := tx.Query(ctx, `SELECT namespace, qid, r, via FROM sp_recipient
		WHERE (namespace, qid) IN (SELECT namespace, qid FROM sp_recipient
			WHERE state NOT IN ('delivered', 'relayed', 'failed') AND via ILIKE '%success%')
		ORDER BY namespace, qid, r`)
	if err != nil {
		return err
	}

	type key struct{ ns, qid string }

	jobs := map[key]*queue.Envelope{}

	var order []key

	for rows.Next() {
		var (
			k   key
			r   int
			via *string
		)

		if err := rows.Scan(&k.ns, &k.qid, &r, &via); err != nil {
			rows.Close()

			return err
		}

		env := jobs[k]
		if env == nil {
			env = &queue.Envelope{}
			jobs[k] = env
			order = append(order, k)
		}

		var rc queue.Recipient
		if via != nil {
			_ = json.Unmarshal([]byte(*via), &rc.Via)
		}

		for len(env.Recipients) < r {
			env.Recipients = append(env.Recipients, queue.Recipient{})
		}

		env.Recipients = append(env.Recipients, rc)
	}

	rows.Close()

	if err := rows.Err(); err != nil {
		return err
	}

	for _, k := range order {
		env := jobs[k]
		split := env.SplitOrigins()

		var rs []int32

		for i, rc := range env.Recipients {
			if rc.WantsSuccessReport(split) {
				rs = append(rs, int32(i))
			}
		}

		if len(rs) == 0 {
			continue
		}

		// One statement per job.
		if _, err := tx.Exec(ctx, "UPDATE sp_recipient SET success = true WHERE namespace = $1 AND qid = $2 AND r = ANY($3)", k.ns, k.qid, rs); err != nil {
			return err
		}
	}

	return nil
}

// upgradeRows derives what rows written before version v lack.
func upgradeRows(ctx context.Context, tx pgx.Tx, v int) error {
	// Version 13 has no DDL: from before it, a recipient with an
	// attempt keeps its route, since an older binary bound none with
	// its results; route selection runs only for one never reported.
	if v < 13 {
		if _, err := tx.Exec(ctx, "UPDATE sp_recipient SET selected = true WHERE attempts > 0"); err != nil {
			return err
		}
	}

	if v < 16 {
		if err := backfillSuccess(ctx, tx); err != nil {
			return err
		}
	}

	if v < 17 {
		if _, err := tx.Exec(ctx, delayBackfill); err != nil {
			return err
		}
	}

	return nil
}

// delayBackfill derives the delay column of open recipients written
// before version 17 from their paths: a visible path with an origin and
// no NOTIFY or one with DELAY, or no paths at all, a recipient from
// before origins were kept (queue.Recipient.WantsDelayReport).
const delayBackfill = `UPDATE sp_recipient SET delay = true
	WHERE state NOT IN ('delivered', 'relayed', 'failed') AND (coalesce(via, '') NOT LIKE '[%' OR via = '[]' OR EXISTS (
		SELECT 1 FROM jsonb_array_elements(CASE WHEN via LIKE '[%' THEN via::jsonb ELSE '[]'::jsonb END) v
		WHERE NOT coalesce((v->>'hidden')::boolean, false) AND coalesce((v->>'origin')::int, 0) <> -1
			AND (coalesce(v->>'notify', '') = '' OR upper(v->>'notify') ~ '(^|,)DELAY(,|$)')))`

// noReportBackfill sets no_report for a recipient none of whose visible
// paths asks for a failure report: each has a NOTIFY without FAILURE
// (queue.Recipient.WantsFailureReport).
// Rows written since NOTIFY was accepted (version 14) may carry NOTIFY
// without FAILURE on every visible path; backfill derives the flag at
// every open, so a database a build without it already moved to version
// 15 is repaired too (RFC 3461 §4.1). It
// touches only recipients that are open or still owe a report.
const noReportBackfill = `UPDATE sp_recipient SET no_report = true
	WHERE namespace = $1 AND (report_pending OR state NOT IN ('delivered', 'relayed', 'failed')) AND NOT no_report AND via LIKE '[%' AND NOT EXISTS (
		SELECT 1 FROM jsonb_array_elements(CASE WHEN via LIKE '[%' THEN via::jsonb ELSE '[]'::jsonb END) v
		WHERE NOT coalesce((v->>'hidden')::boolean, false)
			AND (coalesce(v->>'notify', '') = '' OR upper(v->>'notify') ~ '(^|,)FAILURE(,|$)'))
		AND EXISTS (SELECT 1 FROM jsonb_array_elements(CASE WHEN via LIKE '[%' THEN via::jsonb ELSE '[]'::jsonb END) v WHERE NOT coalesce((v->>'hidden')::boolean, false))`

// backfill completes the namespace's rows that an older binary may have
// written after the schema moved on: a recipient without a lifetime takes
// the job's, a job-wide hold becomes the integrity lock. It runs at every
// Open under the owner lock.
func backfill(ctx context.Context, tx pgx.Tx, ns string) error {
	if _, err := tx.Exec(ctx, `UPDATE sp_recipient r SET expires = j.expires FROM sp_job j
		WHERE j.namespace = r.namespace AND j.qid = r.qid AND r.namespace = $1 AND r.expires IS NULL AND cardinality(r.locks) = 0`, ns); err != nil {
		return err
	}

	if _, err := tx.Exec(ctx, `UPDATE sp_recipient r SET locks = '{integrity}', paused_at = j.expires, remaining = 0, expires = NULL FROM sp_job j
		WHERE j.namespace = r.namespace AND j.qid = r.qid AND r.namespace = $1 AND j.held
			AND r.state NOT IN ('delivered', 'relayed', 'failed') AND cardinality(r.locks) = 0`, ns); err != nil {
		return err
	}

	if _, err := tx.Exec(ctx, "UPDATE sp_job SET held = false WHERE namespace = $1 AND held", ns); err != nil {
		return err
	}

	// An obligation an older binary recorded for a recipient that owes no
	// report is dropped; settle then releases the content it kept.
	if _, err := tx.Exec(ctx, noReportBackfill, ns); err != nil {
		return err
	}

	if _, err := tx.Exec(ctx, "UPDATE sp_recipient SET report_pending = false WHERE namespace = $1 AND report_pending AND state = 'failed' AND (no_report OR hidden)", ns); err != nil {
		return err
	}

	// Blocks an older binary left behind a released job or an aborted
	// preparation are marked, so the reclaimer finds them. The
	// mark time is the database's clock, not the store's: it agrees in
	// production and means nothing under a test's manual clock.
	_, err := tx.Exec(ctx, `INSERT INTO sp_deletion (namespace, qid, kind, marked_at, pending)
		SELECT b.namespace, b.qid, CASE WHEN j.qid IS NOT NULL THEN 'content' ELSE 'prepared' END,
			(extract(epoch FROM clock_timestamp()) * 1000000)::bigint, sum(b.len)
		FROM sp_block b
			LEFT JOIN sp_job j ON j.namespace = b.namespace AND j.qid = b.qid AND j.content_released
			LEFT JOIN sp_acceptance a ON a.namespace = b.namespace AND a.qid = b.qid
		WHERE b.namespace = $1 AND (j.qid IS NOT NULL OR a.state = 'aborted' OR a.qid IS NULL AND NOT EXISTS (
			SELECT 1 FROM sp_job k WHERE k.namespace = b.namespace AND k.qid = b.qid))
		GROUP BY b.namespace, b.qid, j.qid
		ON CONFLICT (namespace, qid) DO NOTHING`, ns)

	return err
}

// reconcile recomputes the namespace's counters from its rows, so they
// stay exact whatever a crash interrupted.
func reconcile(ctx context.Context, tx pgx.Tx, ns string) error {
	_, err := tx.Exec(ctx, `INSERT INTO sp_counter (namespace, attempt, cursor, messages, bytes, prepared_bytes)
		VALUES ($1, 0, 0,
			(SELECT count(*) FROM sp_acceptance WHERE namespace = $1 AND state = 'prepared')
				+ (SELECT count(*) FROM sp_job WHERE namespace = $1 AND NOT content_released),
			(SELECT coalesce(sum(len), 0) FROM sp_job WHERE namespace = $1 AND NOT content_released)
				+ (SELECT coalesce(sum(b.len), 0) FROM sp_block b JOIN sp_deletion d
					ON d.namespace = b.namespace AND d.qid = b.qid AND d.kind = 'content' WHERE b.namespace = $1),
			(SELECT coalesce(sum(b.len), 0) FROM sp_block b JOIN sp_acceptance a
				ON a.namespace = b.namespace AND a.qid = b.qid AND a.state = 'prepared' WHERE b.namespace = $1)
				+ (SELECT coalesce(sum(b.len), 0) FROM sp_block b JOIN sp_deletion d
					ON d.namespace = b.namespace AND d.qid = b.qid AND d.kind = 'prepared' WHERE b.namespace = $1))
		ON CONFLICT (namespace) DO UPDATE SET messages = excluded.messages, bytes = excluded.bytes,
			prepared_bytes = excluded.prepared_bytes`, ns)

	return err
}
