-- ============================================================================
-- AI-Assisted Security-Log Parser Repair — Canonical SQLite 3 Schema (v3)
-- Target Engine: SQLite 3.43+ (Python 3.11 stdlib sqlite3), WAL Mode
-- Scope: Authoritative persistent index for jobs, attempts, CAS foreign keys,
--        approvals, revocations, activations, chain head, and crash-safe
--        SQLite-first JSONL outbox.
-- ============================================================================
-- Connection-level PRAGMAs MUST be executed on every new connection:
--   PRAGMA foreign_keys = ON;
--   PRAGMA journal_mode = WAL;
--   PRAGMA synchronous = FULL;
--   PRAGMA busy_timeout = 5000;
-- Write transactions MUST begin with `BEGIN IMMEDIATE;` to avoid WAL
-- deferred-upgrade SQLITE_BUSY races across CLI, worker, Evaluator, and backup.
-- ============================================================================

PRAGMA foreign_keys = ON;
PRAGMA journal_mode = WAL;
PRAGMA synchronous = FULL;
PRAGMA busy_timeout = 5000;

-- ----------------------------------------------------------------------------
-- 1. jobs: Workflow and benchmark repair jobs (11 explicit states)
-- ----------------------------------------------------------------------------
CREATE TABLE jobs (
    job_id      TEXT PRIMARY KEY
                CHECK (length(job_id) >= 1),
    stream      TEXT NOT NULL
                CHECK (length(stream) >= 1),
    queued_at   TEXT NOT NULL
                CHECK (length(queued_at) >= 1),
    case_id     TEXT NOT NULL
                CHECK (
                    length(case_id) = 21
                    AND substr(case_id, 1, 5) = 'case-'
                    AND substr(case_id, 6) NOT GLOB '*[^0-9a-f]*'
                ),
    method      TEXT NOT NULL
                CHECK (method IN ('c4', 'b1_v1', 'manual')),
    mode        TEXT NOT NULL
                CHECK (mode IN ('workflow', 'benchmark')),
    state       TEXT NOT NULL
                CHECK (state IN (
                    'queued',
                    'running',
                    'awaiting_review',
                    'gates_failed',
                    'abstained',
                    'rejected',
                    'failed',
                    'approved',
                    'activated',
                    'activation_failed',
                    'superseded'
                )),
    reason_code TEXT
                CHECK (reason_code IS NULL OR reason_code IN (
                    'dependency_error',
                    'interrupted',
                    'c4_timeout',
                    'job_budget',
                    'inconclusive',
                    'memory_ceiling',
                    'case_too_long',
                    'receipt_changed',
                    'receipt_stale',
                    'approval_revoked'
                )),
    CHECK (
        (state = 'failed' AND reason_code IS NOT NULL AND reason_code IN (
            'dependency_error', 'interrupted', 'c4_timeout', 'job_budget',
            'inconclusive', 'memory_ceiling', 'case_too_long'
        ))
        OR (state = 'superseded' AND reason_code IS NOT NULL AND reason_code IN (
            'receipt_changed', 'receipt_stale', 'approval_revoked'
        ))
        OR (state NOT IN ('failed', 'superseded') AND reason_code IS NULL)
    )
);

-- At most one running job across the entire host (NFR-5 / NFR-3)
CREATE UNIQUE INDEX one_running_job
    ON jobs (state)
    WHERE state = 'running';

-- Prevent duplicate concurrent workflow jobs for the same (case_id, method)
CREATE UNIQUE INDEX one_active_workflow_job
    ON jobs (case_id, method)
    WHERE state IN ('queued', 'running', 'awaiting_review', 'approved')
      AND mode = 'workflow';

CREATE INDEX jobs_by_state
    ON jobs (state, queued_at);

CREATE INDEX jobs_by_case_method
    ON jobs (case_id, method, mode);

-- Bounded workflow queue cap (NFR-5: at most 10 queued workflow jobs)
CREATE TRIGGER enforce_queue_cap_insert
BEFORE INSERT ON jobs
WHEN NEW.state = 'queued' AND NEW.mode = 'workflow'
BEGIN
    SELECT CASE
        WHEN (SELECT COUNT(*) FROM jobs WHERE state = 'queued' AND mode = 'workflow') >= 10
        THEN RAISE(ABORT, 'queue_full')
    END;
END;

CREATE TRIGGER enforce_queue_cap_update
BEFORE UPDATE OF state, mode ON jobs
WHEN NEW.state = 'queued' AND NEW.mode = 'workflow'
     AND NOT (OLD.state = 'queued' AND OLD.mode = 'workflow')
BEGIN
    SELECT CASE
        WHEN (SELECT COUNT(*) FROM jobs WHERE state = 'queued' AND mode = 'workflow') >= 10
        THEN RAISE(ABORT, 'queue_full')
    END;
END;

-- Job identity and mode are immutable (prevents bypassing attempt/queue caps via UPDATE)
CREATE TRIGGER jobs_identity_immutable
BEFORE UPDATE OF job_id, stream, queued_at, case_id, method, mode ON jobs
BEGIN
    SELECT RAISE(ABORT, 'job_identity_immutable');
END;

CREATE TRIGGER jobs_no_delete
BEFORE DELETE ON jobs
BEGIN
    SELECT RAISE(ABORT, 'jobs_immutable');
END;

-- ----------------------------------------------------------------------------
-- 2. attempts: Attempt ledger charged strictly AFTER RepairCase budget pass
--              and BEFORE the I2 model call (max 3 per job; max 3 C4 attempts
--              across all workflow jobs for the same case_id)
-- ----------------------------------------------------------------------------
CREATE TABLE attempts (
    job_id      TEXT    NOT NULL REFERENCES jobs(job_id),
    charged_at  TEXT    NOT NULL CHECK (length(charged_at) >= 1),
    attempt_no  INTEGER NOT NULL CHECK (attempt_no BETWEEN 1 AND 3),
    PRIMARY KEY (job_id, attempt_no)
);

CREATE TRIGGER enforce_workflow_case_attempt_cap
BEFORE INSERT ON attempts
WHEN EXISTS (
    SELECT 1 FROM jobs
    WHERE job_id = NEW.job_id
      AND mode = 'workflow'
      AND method = 'c4'
)
BEGIN
    SELECT CASE
        WHEN (
            SELECT COUNT(*)
            FROM attempts a
            JOIN jobs j ON j.job_id = a.job_id
            WHERE j.mode = 'workflow'
              AND j.method = 'c4'
              AND j.case_id = (SELECT case_id FROM jobs WHERE job_id = NEW.job_id)
        ) >= 3
        THEN RAISE(ABORT, 'workflow_case_attempt_cap_exceeded')
    END;
END;

CREATE TRIGGER attempts_no_update
BEFORE UPDATE ON attempts
BEGIN
    SELECT RAISE(ABORT, 'attempts_immutable');
END;

CREATE TRIGGER attempts_no_delete
BEFORE DELETE ON attempts
BEGIN
    SELECT RAISE(ABORT, 'attempts_immutable');
END;

-- ----------------------------------------------------------------------------
-- 3. proposals: Hash-only CAS index for PatchProposal v1 documents
-- ----------------------------------------------------------------------------
CREATE TABLE proposals (
    proposal_sha256 TEXT    PRIMARY KEY
                    CHECK (
                        length(proposal_sha256) = 71
                        AND substr(proposal_sha256, 1, 7) = 'sha256:'
                        AND substr(proposal_sha256, 8) NOT GLOB '*[^0-9a-f]*'
                    ),
    job_id          TEXT    NOT NULL,
    attempt_no      INTEGER NOT NULL,
    UNIQUE (job_id, attempt_no),
    FOREIGN KEY (job_id, attempt_no) REFERENCES attempts(job_id, attempt_no)
);

CREATE TRIGGER proposals_no_update
BEFORE UPDATE ON proposals
BEGIN
    SELECT RAISE(ABORT, 'proposals_immutable');
END;

CREATE TRIGGER proposals_no_delete
BEFORE DELETE ON proposals
BEGIN
    SELECT RAISE(ABORT, 'proposals_immutable');
END;

-- ----------------------------------------------------------------------------
-- 4. receipts: Hash-only CAS index for EvidenceReceipt v1 documents
--              `voided_at` marks receipts voided by workflow re-attempt
-- ----------------------------------------------------------------------------
CREATE TABLE receipts (
    receipt_sha256  TEXT PRIMARY KEY
                    CHECK (
                        length(receipt_sha256) = 71
                        AND substr(receipt_sha256, 1, 7) = 'sha256:'
                        AND substr(receipt_sha256, 8) NOT GLOB '*[^0-9a-f]*'
                    ),
    proposal_sha256 TEXT NOT NULL UNIQUE REFERENCES proposals(proposal_sha256),
    voided_at       TEXT CHECK (voided_at IS NULL OR length(voided_at) >= 1)
);

-- Receipts are immutable except a single transition voided_at NULL -> timestamp,
-- and an already-approved receipt may never be retroactively voided (must use revocations)
CREATE TRIGGER receipts_immutable_except_void
BEFORE UPDATE ON receipts
BEGIN
    SELECT CASE
        WHEN NEW.receipt_sha256 != OLD.receipt_sha256
          OR NEW.proposal_sha256 != OLD.proposal_sha256
          OR OLD.voided_at IS NOT NULL
          OR NEW.voided_at IS NULL
        THEN RAISE(ABORT, 'receipts_immutable')
        WHEN EXISTS (
            SELECT 1 FROM approvals
            WHERE receipt_sha256 = OLD.receipt_sha256
        )
        THEN RAISE(ABORT, 'receipt_already_approved')
    END;
END;

CREATE TRIGGER receipts_no_delete
BEFORE DELETE ON receipts
BEGIN
    SELECT RAISE(ABORT, 'receipts_immutable');
END;

-- ----------------------------------------------------------------------------
-- 5. approvals: Hash-only CAS index for Approval v1 documents
--               Either binds one non-voided receipt OR one Git-pinned baseline
--               package digest (receipt_sha256 IS NULL, parser_sha256 NOT NULL)
-- ----------------------------------------------------------------------------
CREATE TABLE approvals (
    approval_sha256 TEXT PRIMARY KEY
                    CHECK (
                        length(approval_sha256) = 71
                        AND substr(approval_sha256, 1, 7) = 'sha256:'
                        AND substr(approval_sha256, 8) NOT GLOB '*[^0-9a-f]*'
                    ),
    receipt_sha256  TEXT UNIQUE REFERENCES receipts(receipt_sha256),
    parser_sha256   TEXT
                    CHECK (
                        parser_sha256 IS NULL
                        OR (
                            length(parser_sha256) = 71
                            AND substr(parser_sha256, 1, 7) = 'sha256:'
                            AND substr(parser_sha256, 8) NOT GLOB '*[^0-9a-f]*'
                        )
                    ),
    report_sha256   TEXT NOT NULL
                    CHECK (
                        length(report_sha256) = 71
                        AND substr(report_sha256, 1, 7) = 'sha256:'
                        AND substr(report_sha256, 8) NOT GLOB '*[^0-9a-f]*'
                    ),
    CHECK ((receipt_sha256 IS NULL) = (parser_sha256 IS NOT NULL))
);

-- At most one baseline approval per upstream package parser digest
CREATE UNIQUE INDEX one_baseline
    ON approvals (parser_sha256)
    WHERE receipt_sha256 IS NULL;

-- QG1 DB backstop: never approve a receipt that has been voided by re-attempt
CREATE TRIGGER prevent_approve_voided_receipt
BEFORE INSERT ON approvals
WHEN NEW.receipt_sha256 IS NOT NULL
BEGIN
    SELECT CASE
        WHEN EXISTS (
            SELECT 1 FROM receipts
            WHERE receipt_sha256 = NEW.receipt_sha256
              AND voided_at IS NOT NULL
        )
        THEN RAISE(ABORT, 'receipt_changed')
    END;
END;

-- Approvals are append-only (withdrawals happen via revocations, never UPDATE/DELETE)
CREATE TRIGGER approvals_no_update
BEFORE UPDATE ON approvals
BEGIN
    SELECT RAISE(ABORT, 'approvals_immutable');
END;

CREATE TRIGGER approvals_no_delete
BEFORE DELETE ON approvals
BEGIN
    SELECT RAISE(ABORT, 'approvals_immutable');
END;

-- ----------------------------------------------------------------------------
-- 6. revocations: Append-only RevocationRecord v1 index (immutable)
-- ----------------------------------------------------------------------------
CREATE TABLE revocations (
    revocation_sha256 TEXT PRIMARY KEY
                      CHECK (
                          length(revocation_sha256) = 71
                          AND substr(revocation_sha256, 1, 7) = 'sha256:'
                          AND substr(revocation_sha256, 8) NOT GLOB '*[^0-9a-f]*'
                      ),
    approval_sha256   TEXT NOT NULL UNIQUE REFERENCES approvals(approval_sha256),
    revoked_at        TEXT NOT NULL CHECK (length(revoked_at) >= 1)
);

CREATE TRIGGER revocations_no_update
BEFORE UPDATE ON revocations
BEGIN
    SELECT RAISE(ABORT, 'revocations_immutable');
END;

CREATE TRIGGER revocations_no_delete
BEFORE DELETE ON revocations
BEGIN
    SELECT RAISE(ABORT, 'revocations_immutable');
END;

-- ----------------------------------------------------------------------------
-- 7. activations: Compare-and-set activation, reinstall, and restore ledger
--                 `ok IS NULL` represents an in-flight ES PUT + read-back.
--                 NOTE on failed restores: when an in-flight restore
--                 (action='restore', ok IS NULL, reason_code='outcome_alarm')
--                 fails (ok=0, reason_code='readback_mismatch'), the original
--                 restore trigger code is preserved permanently in the
--                 immutable `record_outbox` JSONL record written at claim time.
--
--                 MONOTONIC RESTORE RULE (prevents P2 -> P1 -> P2 ping-pong):
--                 (a) Every `outcome_alarm` restore atomically inserts a
--                     RevocationRecord v1 into `revocations` for the bad
--                     parser's approval_sha256 in the same transaction; AND
--                 (b) As defense-in-depth, the canonical restore-target query
--                     also excludes every parser_sha256 that was the active
--                     ok=1 digest immediately preceding any prior outcome_alarm
--                     restore on that stream:
--
--                   WITH tainted_parsers AS (
--                       SELECT prev.parser_sha256
--                       FROM activations rst
--                       JOIN activations prev
--                         ON prev.stream = rst.stream
--                        AND prev.seq = (
--                            SELECT MAX(p2.seq)
--                            FROM activations p2
--                            WHERE p2.stream = rst.stream
--                              AND p2.ok = 1
--                              AND p2.seq < rst.seq
--                        )
--                       WHERE rst.stream = :stream
--                         AND rst.action = 'restore'
--                         AND rst.reason_code = 'outcome_alarm'
--                   )
--                   SELECT a.parser_sha256, a.approval_sha256
--                   FROM activations a
--                   WHERE a.stream = :stream
--                     AND a.ok = 1
--                     AND a.parser_sha256 != :bad_parser_sha256
--                     AND a.parser_sha256 NOT IN (SELECT parser_sha256 FROM tainted_parsers)
--                     AND NOT EXISTS (
--                         SELECT 1 FROM revocations r
--                         WHERE r.approval_sha256 = a.approval_sha256
--                     )
--                   ORDER BY a.seq DESC
--                   LIMIT 1;
-- ----------------------------------------------------------------------------
CREATE TABLE activations (
    stream          TEXT    NOT NULL CHECK (length(stream) >= 1),
    seq             INTEGER NOT NULL CHECK (seq >= 1),
    claimed_at      TEXT    NOT NULL CHECK (length(claimed_at) >= 1),
    job_id          TEXT    REFERENCES jobs(job_id),
    approval_sha256 TEXT    NOT NULL REFERENCES approvals(approval_sha256),
    parser_sha256   TEXT    NOT NULL
                    CHECK (
                        length(parser_sha256) = 71
                        AND substr(parser_sha256, 1, 7) = 'sha256:'
                        AND substr(parser_sha256, 8) NOT GLOB '*[^0-9a-f]*'
                    ),
    action          TEXT    NOT NULL
                    CHECK (action IN ('activate', 'reinstall', 'restore')),
    ok              INTEGER
                    CHECK (ok IS NULL OR ok IN (0, 1)),
    reason_code     TEXT
                    CHECK (reason_code IS NULL OR reason_code IN (
                        'readback_mismatch',
                        'dependency_error',
                        'interrupted',
                        'unapproved_write',
                        'outcome_alarm',
                        'approval_revoked'
                    )),
    PRIMARY KEY (stream, seq),
    CHECK (
        -- Failed activation, reinstall, or restore MUST carry a non-null failure code
        (ok IS NOT NULL AND ok = 0 AND reason_code IS NOT NULL
            AND reason_code IN ('readback_mismatch', 'dependency_error', 'interrupted'))
        -- Successful or in-flight activate/reinstall carries NO error/restore code
        OR ((ok IS NULL OR ok = 1) AND action IN ('activate', 'reinstall') AND reason_code IS NULL)
        -- Successful or in-flight restore MUST carry a non-null closed-registry restore trigger code
        OR ((ok IS NULL OR ok = 1) AND action = 'restore' AND reason_code IS NOT NULL
            AND reason_code IN ('unapproved_write', 'outcome_alarm', 'approval_revoked'))
    )
);

-- At most one in-flight activation per stream (prevents concurrent ES writes)
CREATE UNIQUE INDEX one_inflight_activation
    ON activations (stream)
    WHERE ok IS NULL;

CREATE INDEX activations_by_parser
    ON activations (parser_sha256);

CREATE INDEX activations_by_stream_ok
    ON activations (stream, ok, seq DESC);

-- QG1/QG4 DB backstop: a revoked approval may NEVER be activated or restored
CREATE TRIGGER prevent_revoked_approval_activation
BEFORE INSERT ON activations
BEGIN
    SELECT CASE
        WHEN EXISTS (
            SELECT 1 FROM revocations
            WHERE approval_sha256 = NEW.approval_sha256
        )
        THEN RAISE(ABORT, 'approval_revoked')
    END;
END;

-- Completed activations are immutable; in-flight rows may only resolve ok NULL -> 0|1
CREATE TRIGGER activations_immutable_update
BEFORE UPDATE ON activations
BEGIN
    SELECT CASE
        WHEN OLD.ok IS NOT NULL
          OR NEW.ok IS NULL
          OR NEW.stream != OLD.stream
          OR NEW.seq != OLD.seq
          OR NEW.claimed_at != OLD.claimed_at
          OR COALESCE(NEW.job_id, '') != COALESCE(OLD.job_id, '')
          OR NEW.approval_sha256 != OLD.approval_sha256
          OR NEW.parser_sha256 != OLD.parser_sha256
          OR NEW.action != OLD.action
        THEN RAISE(ABORT, 'activations_immutable')
    END;
END;

CREATE TRIGGER activations_no_delete
BEFORE DELETE ON activations
BEGIN
    SELECT RAISE(ABORT, 'activations_immutable');
END;

-- ----------------------------------------------------------------------------
-- 8. chain_head: Singleton pointer to the latest committed JSONL record hash
-- ----------------------------------------------------------------------------
CREATE TABLE chain_head (
    id      INTEGER PRIMARY KEY CHECK (id = 1),
    seq     INTEGER NOT NULL DEFAULT 0 CHECK (seq >= 0),
    sha256  TEXT    NOT NULL
            DEFAULT 'sha256:0000000000000000000000000000000000000000000000000000000000000000'
            CHECK (
                length(sha256) = 71
                AND substr(sha256, 1, 7) = 'sha256:'
                AND substr(sha256, 8) NOT GLOB '*[^0-9a-f]*'
            )
);

INSERT OR IGNORE INTO chain_head (id, seq, sha256)
VALUES (1, 0, 'sha256:0000000000000000000000000000000000000000000000000000000000000000');

-- Chain head advances strictly monotonically by seq and may never be deleted
CREATE TRIGGER chain_head_monotonic_update
BEFORE UPDATE ON chain_head
BEGIN
    SELECT CASE
        WHEN NEW.id != 1
          OR NEW.seq <= OLD.seq
          OR NEW.sha256 = OLD.sha256
        THEN RAISE(ABORT, 'chain_head_immutable')
    END;
END;

CREATE TRIGGER chain_head_no_delete
BEFORE DELETE ON chain_head
BEGIN
    SELECT RAISE(ABORT, 'chain_head_immutable');
END;

-- ----------------------------------------------------------------------------
-- 9. record_outbox: SQLite-first crash-safe outbox for hash-chained JSONL
--                   Every state change commits its chained record atomically
--                   in SQLite first, then appends to JSONL + F_FULLFSYNC and
--                   sets `flushed_at`. Start-up replays any `flushed_at IS NULL`
--                   rows idempotently, eliminating torn-write divergence.
-- ----------------------------------------------------------------------------
CREATE TABLE record_outbox (
    seq           INTEGER PRIMARY KEY CHECK (seq >= 1),
    job_id        TEXT    REFERENCES jobs(job_id),
    record_json   TEXT    NOT NULL CHECK (length(record_json) >= 2),
    record_sha256 TEXT    NOT NULL UNIQUE
                  CHECK (
                      length(record_sha256) = 71
                      AND substr(record_sha256, 1, 7) = 'sha256:'
                      AND substr(record_sha256, 8) NOT GLOB '*[^0-9a-f]*'
                  ),
    prev_sha256   TEXT    NOT NULL
                  CHECK (
                      length(prev_sha256) = 71
                      AND substr(prev_sha256, 1, 7) = 'sha256:'
                      AND substr(prev_sha256, 8) NOT GLOB '*[^0-9a-f]*'
                  ),
    created_at    TEXT    NOT NULL CHECK (length(created_at) >= 1),
    flushed_at    TEXT    CHECK (flushed_at IS NULL OR length(flushed_at) >= 1)
);

CREATE INDEX outbox_unflushed
    ON record_outbox (seq)
    WHERE flushed_at IS NULL;

-- Outbox records are append-only; only transitioning flushed_at NULL -> timestamp is legal
CREATE TRIGGER outbox_immutable_update
BEFORE UPDATE ON record_outbox
BEGIN
    SELECT CASE
        WHEN NEW.seq != OLD.seq
          OR COALESCE(NEW.job_id, '') != COALESCE(OLD.job_id, '')
          OR NEW.record_json != OLD.record_json
          OR NEW.record_sha256 != OLD.record_sha256
          OR NEW.prev_sha256 != OLD.prev_sha256
          OR NEW.created_at != OLD.created_at
          OR OLD.flushed_at IS NOT NULL
          OR NEW.flushed_at IS NULL
        THEN RAISE(ABORT, 'outbox_immutable')
    END;
END;

CREATE TRIGGER outbox_no_delete
BEFORE DELETE ON record_outbox
BEGIN
    SELECT RAISE(ABORT, 'outbox_immutable');
END;
