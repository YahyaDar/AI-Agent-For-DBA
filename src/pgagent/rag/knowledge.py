from __future__ import annotations

from dataclasses import dataclass, field
from typing import Literal


@dataclass(frozen=True)
class KnowledgeChunkDoc:
    source_key: str
    source_type: Literal["runbook", "doc", "adr"]
    title: str
    content: str
    topic_tags: tuple[str, ...]
    pg_version: str = "17"
    metadata: dict[str, object] = field(default_factory=dict)


CURATED_RUNBOOKS: tuple[KnowledgeChunkDoc, ...] = (
    KnowledgeChunkDoc(
        source_key="runbook:lock_wait:triage",
        source_type="runbook",
        title="Lock Wait Queues & Transitive Blocking Chains",
        topic_tags=("lock_wait", "locks", "blocking", "pg_locks", "contention"),
        pg_version="17",
        metadata={"finding_type": "lock_wait", "risk_tier": "high"},
        content=(
            "Symptom: Multiple client backends pile up in wait_event_type = 'Lock' behind a root blocker PID "
            "(lock_wait finding). In PostgreSQL, an AccessExclusiveLock waiter (such as ALTER TABLE, TRUNCATE, "
            "or VACUUM FULL) queues behind any active reader and blocks all subsequent SELECT/DML queries, "
            "creating a multi-hop transitive lock queue.\n"
            "Live Investigation:\n"
            "1. Inspect pg_stat_activity joined with pg_blocking_pids(pid) to walk the blocking graph to the "
            "root blocker (a session whose pg_blocking_pids is empty yet blocks direct and transitive waiters).\n"
            "2. Query pg_locks joined with pg_class to verify lock mode (AccessExclusiveLock, RowExclusiveLock, "
            "ShareLock) and whether locks are granted or waiting.\n"
            "3. Check the root blocker's state: 'idle in transaction' indicates an application forgot to COMMIT "
            "or ROLLBACK; 'active' indicates a slow query or heavy DDL.\n"
            "Safe Remediation:\n"
            "- Prefer cancelling or coordinating with the owning service before terminating active transactions.\n"
            "- Enforce lock_timeout (for example 2s-5s) on DDL migrations so queued AccessExclusiveLock requests "
            "fail fast instead of starving all application traffic.\n"
            "- Set idle_in_transaction_session_timeout to bound abandoned transactions holding locks."
        ),
    ),
    KnowledgeChunkDoc(
        source_key="runbook:deadlock:triage",
        source_type="runbook",
        title="Deadlocks & Cyclic Lock Ordering",
        topic_tags=("deadlock", "locks", "pg_stat_database", "deadlock_timeout"),
        pg_version="17",
        metadata={"finding_type": "deadlock", "risk_tier": "high"},
        content=(
            "Symptom: pg_stat_database.deadlocks increments (deadlock finding) and client transactions abort "
            "with SQLSTATE 40P01 (deadlock detected). PostgreSQL detects cyclic lock waits automatically after "
            "deadlock_timeout (default 1s) and aborts one participant to break the cycle.\n"
            "Live Investigation:\n"
            "1. Review PostgreSQL server logs around the deadlock timestamp (enable log_lock_waits = on) to "
            "extract the exact two or more statements, lock modes (ShareLock, ExclusiveLock, RowExclusiveLock), "
            "and tuple/relation targets participating in the cycle.\n"
            "2. Check for foreign-key lock upgrades (FOR KEY SHARE vs FOR UPDATE) and missing indexes on "
            "referencing foreign-key columns.\n"
            "3. Inspect pg_stat_statements for high-concurrency multi-row UPDATE or INSERT ... ON CONFLICT "
            "patterns touching overlapping primary keys in inconsistent order.\n"
            "Safe Remediation:\n"
            "- Enforce a deterministic lock acquisition order across all application transactions (for example "
            "sorting batch IDs before SELECT ... FOR UPDATE or multi-row UPDATE).\n"
            "- Keep transactions short, avoid interleaving external RPC calls inside open transactions, and "
            "add application-level idempotent retry logic for SQLSTATE 40P01."
        ),
    ),
    KnowledgeChunkDoc(
        source_key="runbook:replication_lag:triage",
        source_type="runbook",
        title="Streaming Replication Lag Diagnosis",
        topic_tags=("replication_lag", "replication", "standby", "pg_stat_replication", "wal"),
        pg_version="17",
        metadata={"finding_type": "replication_lag", "risk_tier": "high"},
        content=(
            "Symptom: Byte or time lag grows between primary and streaming replica in pg_stat_replication "
            "(replication_lag finding), measured via pg_wal_lsn_diff(pg_current_wal_lsn(), replay_lsn).\n"
            "Live Investigation:\n"
            "1. Decompose lag in pg_stat_replication into send lag (pg_current_wal_lsn - sent_lsn), write/flush "
            "lag (sent_lsn - flush_lsn), and apply/replay lag (flush_lsn - replay_lsn).\n"
            "2. High send/write lag points to network bandwidth saturation, primary WAL burst (bulk load, "
            "REINDEX, VACUUM FULL), or replica disk write bottleneck.\n"
            "3. High replay lag with low flush lag points to single-threaded WAL apply bottleneck, long-running "
            "read queries on the hot standby pausing WAL replay (max_standby_streaming_delay), or recovery "
            "lock conflicts (pg_stat_database_conflicts).\n"
            "Safe Remediation:\n"
            "- Pause or throttle heavy batch writes and maintenance (VACUUM/REINDEX) on the primary until lag clears.\n"
            "- Tune max_standby_streaming_delay and evaluate hot_standby_feedback carefully (remembering that "
            "hot_standby_feedback can pin primary OldestXmin and cause table bloat).\n"
            "- Do not switch read traffic or promote a lagging replica without measuring acceptable RPO."
        ),
    ),
    KnowledgeChunkDoc(
        source_key="runbook:inactive_replication_slot:triage",
        source_type="runbook",
        title="Inactive Replication Slots & Unbounded WAL Retention",
        topic_tags=("inactive_replication_slot", "replication_slot", "pg_replication_slots", "wal"),
        pg_version="17",
        metadata={"finding_type": "inactive_replication_slot", "risk_tier": "high"},
        content=(
            "Symptom: A replication slot in pg_replication_slots has active = false while retaining large WAL "
            "volumes (pg_wal_lsn_diff(pg_current_wal_lsn(), restart_lsn)) or pinning xmin/catalog_xmin "
            "(inactive_replication_slot finding). Left unchecked, pg_wal grows until the primary disk fills "
            "and PostgreSQL crashes.\n"
            "Live Investigation:\n"
            "1. Query pg_replication_slots for slot_name, slot_type (physical vs logical), active, restart_lsn, "
            "confirmed_flush_lsn, xmin, catalog_xmin, and wal_status ('reserved', 'extended', 'unreserved', 'lost').\n"
            "2. Determine whether the downstream consumer (standby replica, Debezium/CDC connector, or logical "
            "subscriber) is temporarily down or permanently decommissioned.\n"
            "3. Check whether xmin or catalog_xmin on the slot is also causing Vacuum Futility on the primary.\n"
            "Safe Remediation:\n"
            "- First attempt to restore the downstream replica or logical consumer so the slot advances naturally.\n"
            "- Only after explicit human confirmation that the consumer is abandoned or can be re-bootstrapped "
            "(via pg_basebackup or fresh logical snapshot), drop the slot with SELECT pg_drop_replication_slot('<name>').\n"
            "- Configure max_slot_wal_keep_size as a safety ceiling to prevent primary disk exhaustion."
        ),
    ),
    KnowledgeChunkDoc(
        source_key="runbook:xid_wraparound:triage",
        source_type="runbook",
        title="Transaction ID (XID) Wraparound & Vacuum Futility",
        topic_tags=("xid_wraparound", "vacuum_freeze", "relfrozenxid", "oldestxmin", "vacuum_futility"),
        pg_version="17",
        metadata={"finding_type": "xid_wraparound", "risk_tier": "medium"},
        content=(
            "Symptom: Table age(pg_class.relfrozenxid) or database age(pg_database.datfrozenxid) approaches or "
            "exceeds autovacuum_freeze_max_age (xid_wraparound finding). If XID age reaches 2 billion, PostgreSQL "
            "refuses new writes to prevent transaction ID wraparound data corruption.\n"
            "Live Investigation:\n"
            "1. Rank oldest relations by age(relfrozenxid) and check pg_stat_progress_vacuum to see if an "
            "anti-wraparound autovacuum worker is already running or throttled.\n"
            "2. Check for Vacuum Futility blockers pinning OldestXmin: long-running open transactions in "
            "pg_stat_activity (age(backend_xid) or age(backend_xmin)), orphaned 2PC entries in pg_prepared_xacts, "
            "and replication slots with old xmin/catalog_xmin in pg_replication_slots.\n"
            "3. Verify autovacuum_vacuum_cost_limit and autovacuum_vacuum_cost_delay are not starving freeze I/O.\n"
            "Safe Remediation:\n"
            "- Clear any OldestXmin horizon pin first; running VACUUM FREEZE while OldestXmin is pinned cannot "
            "advance relfrozenxid.\n"
            "- Below emergency ceilings under healthy load, run VACUUM (FREEZE) on the oldest table.\n"
            "- Above emergency ceilings or under high load/replication lag, escalate to a human DBA to coordinate "
            "a maintenance window, adjust vacuum_cost_limit, or run manual VACUUM (FREEZE, VERBOSE) with monitoring."
        ),
    ),
    KnowledgeChunkDoc(
        source_key="runbook:prepared_xact:triage",
        source_type="runbook",
        title="Orphaned Prepared Transactions (2PC / pg_prepared_xacts)",
        topic_tags=("prepared_xact", "2pc", "pg_prepared_xacts", "oldestxmin", "locks"),
        pg_version="17",
        metadata={"finding_type": "prepared_xact", "risk_tier": "high"},
        content=(
            "Symptom: One or more two-phase commit (2PC) entries remain in pg_prepared_xacts past the expected "
            "commit window (prepared_xact finding). Prepared transactions persist across client disconnects and "
            "server restarts, holding locks indefinitely and pinning OldestXmin so VACUUM cannot reclaim dead "
            "tuples or freeze XIDs (causing Vacuum Futility and XID wraparound risk).\n"
            "Live Investigation:\n"
            "1. Query pg_prepared_xacts for gid, prepared timestamp, owner, database, and age(transaction).\n"
            "2. Join pg_locks on virtualtransaction / transactionid to identify every relation and row lock held "
            "by the prepared transaction.\n"
            "3. Check the external distributed transaction coordinator (XA/JTA manager or application logs) to "
            "determine whether the global transaction committed or aborted on peer participants.\n"
            "Safe Remediation:\n"
            "- NEVER autonomously roll back or commit a prepared transaction without coordinator verification; "
            "choosing the wrong outcome causes cross-system data inconsistency.\n"
            "- Once the human DBA confirms global state with the transaction manager, execute COMMIT PREPARED '<gid>' "
            "or ROLLBACK PREPARED '<gid>' manually.\n"
            "- Set max_prepared_transactions = 0 on clusters that do not use 2PC."
        ),
    ),
    KnowledgeChunkDoc(
        source_key="runbook:sequence_exhaustion:triage",
        source_type="runbook",
        title="Sequence Exhaustion & 32-Bit Integer Overflow",
        topic_tags=("sequence_exhaustion", "sequences", "pg_sequences", "int4", "bigint"),
        pg_version="17",
        metadata={"finding_type": "sequence_exhaustion", "risk_tier": "high"},
        content=(
            "Symptom: A non-cycling sequence's last_value approaches max_value in pg_sequences "
            "(sequence_exhaustion finding), most commonly a 32-bit int4/serial primary key approaching "
            "2,147,483,647. Once exhausted, all INSERT statements calling nextval() fail immediately with "
            "'nextval: reached maximum value of sequence'.\n"
            "Live Investigation:\n"
            "1. Query pg_sequences for schemaname, sequencename, data_type, last_value, max_value, increment_by, "
            "and cycle, and estimate time-to-exhaustion from recent insert rate.\n"
            "2. Identify all owning table columns and referencing foreign-key columns via pg_depend and "
            "information_schema.columns to check whether the columns are integer (int4) or bigint (int8).\n"
            "Safe Remediation:\n"
            "- If the column is already bigint but the sequence is int4, run ALTER SEQUENCE <schema>.<seq> AS bigint "
            "MAXVALUE 9223372036854775807.\n"
            "- If the owning table column is int4, DO NOT run ALTER TABLE ... ALTER COLUMN TYPE bigint blindly "
            "on a large live table (it requires an AccessExclusiveLock and full table rewrite).\n"
            "- Plan an online expand-and-contract migration: add a nullable bigint shadow column, backfill in "
            "batches with a sync trigger, build a unique index CONCURRENTLY, and swap during a brief maintenance window."
        ),
    ),
    KnowledgeChunkDoc(
        source_key="runbook:index_bloat:triage",
        source_type="runbook",
        title="B-Tree Index Bloat & Invalid Indexes",
        topic_tags=("index_bloat", "reindex", "reindex_concurrently", "pgstattuple", "invalid_index"),
        pg_version="17",
        metadata={"finding_type": "index_bloat", "risk_tier": "medium"},
        content=(
            "Symptom: B-tree index size grows disproportionately to live data with low avg_leaf_density in "
            "pgstatindex / pgstattuple, or an index is marked indisvalid = false after an interrupted concurrent "
            "build (index_bloat finding).\n"
            "Live Investigation:\n"
            "1. Check pg_index.indisvalid and pg_index.indisready for any INVALID indexes that consume write "
            "overhead and disk space without serving queries.\n"
            "2. Measure index size (pg_relation_size) and leaf density (pgstatindex) and verify available disk "
            "headroom (REINDEX CONCURRENTLY temporarily requires ~2x index size).\n"
            "3. Check active connection load, replication lag, and lock waiters before scheduling a rebuild.\n"
            "Safe Remediation:\n"
            "- Use REINDEX INDEX CONCURRENTLY (or REINDEX TABLE CONCURRENTLY under safe size/load gates) so "
            "reads and writes are not blocked.\n"
            "- If a previous REINDEX CONCURRENTLY failed leaving a *_ccnew INVALID index, inspect pg_index and "
            "drop the invalid leftover with DROP INDEX CONCURRENTLY after confirming the original valid index remains."
        ),
    ),
    KnowledgeChunkDoc(
        source_key="runbook:index_waste:triage",
        source_type="runbook",
        title="Duplicate & Large Unused Indexes (Index Waste)",
        topic_tags=("index_waste", "unused_index", "duplicate_index", "idx_scan", "pg_stat_user_indexes"),
        pg_version="17",
        metadata={"finding_type": "index_waste", "risk_tier": "high"},
        content=(
            "Symptom: A table carries duplicate indexes (identical indrelid, indkey, indclass, and indpred) or "
            "large non-unique indexes with idx_scan = 0 in pg_stat_user_indexes (index_waste finding). Redundant "
            "indexes amplify write I/O, slow VACUUM, inflate WAL volume, and waste shared_buffers.\n"
            "Live Investigation:\n"
            "1. Verify pg_stat_database.stats_reset to confirm statistics have accumulated across a full "
            "business cycle (daily/weekly/monthly reporting jobs).\n"
            "2. Check idx_scan on ALL read replicas as well as the primary; an index unused on the primary may "
            "be critical for analytical queries running on a hot standby.\n"
            "3. Confirm the candidate index is NOT backing a UNIQUE constraint, PRIMARY KEY, or EXCLUSION constraint "
            "(pg_index.indisunique = false and indisprimary = false).\n"
            "Safe Remediation:\n"
            "- Escalate to human DBA review before dropping any index (never drop autonomously).\n"
            "- Once verified unused on primary and all replicas, remove safely with DROP INDEX CONCURRENTLY."
        ),
    ),
    KnowledgeChunkDoc(
        source_key="runbook:table_bloat_autovacuum:triage",
        source_type="runbook",
        title="Table Bloat, Stale Statistics & Autovacuum Tuning",
        topic_tags=("table_bloat", "stale_stats", "autovacuum_lag", "vacuum", "analyze"),
        pg_version="17",
        metadata={"finding_type": "table_bloat", "risk_tier": "low"},
        content=(
            "Symptom: High n_dead_tup ratio in pg_stat_user_tables (table_bloat), high n_mod_since_analyze "
            "(stale_stats), or dead tuples exceeding autovacuum thresholds without timely cleanup (autovacuum_lag).\n"
            "Live Investigation:\n"
            "1. Check pg_stat_user_tables for n_live_tup, n_dead_tup, n_mod_since_analyze, last_vacuum, "
            "last_autovacuum, and reloptions overrides on pg_class.\n"
            "2. Verify no OldestXmin pin (open transaction, prepared transaction, or replication slot) is causing "
            "Vacuum Futility.\n"
            "3. Inspect pg_stat_progress_vacuum to see if autovacuum workers are saturated on other large tables.\n"
            "Safe Remediation:\n"
            "- Plain VACUUM reclaims dead tuple space for reuse under SHARE UPDATE EXCLUSIVE without blocking DML; "
            "ANALYZE refreshes planner statistics.\n"
            "- For high-churn large tables where default 20% autovacuum_vacuum_scale_factor triggers too late, "
            "set tighter per-table autovacuum_vacuum_scale_factor (for example 0.02) and threshold, and revert "
            "with reset-autovacuum if no longer needed."
        ),
    ),
    KnowledgeChunkDoc(
        source_key="runbook:connections_runaway:triage",
        source_type="runbook",
        title="Connection Exhaustion, Idle-in-Transaction & Runaway Queries",
        topic_tags=("conn_exhaustion", "idle_in_txn", "runaway_query", "pg_stat_activity", "pooler"),
        pg_version="17",
        metadata={"finding_type": "conn_exhaustion", "risk_tier": "medium"},
        content=(
            "Symptom: Active connections approach max_connections (conn_exhaustion), sessions sit idle in "
            "transaction holding locks/OldestXmin (idle_in_txn), or single queries run far past normal latency "
            "(runaway_query).\n"
            "Live Investigation:\n"
            "1. Group pg_stat_activity by state, usename, application_name, and wait_event_type to identify "
            "whether saturation comes from idle pooled connections, blocked waiters, or CPU/IO-bound queries.\n"
            "2. Inspect EXPLAIN (without ANALYZE) and pg_stat_statements for runaway queries to spot sequential "
            "scans, stale statistics, or missing indexes.\n"
            "Safe Remediation:\n"
            "- Cancel runaway queries with pg_cancel_backend(pid) first; terminate only verified allowlisted "
            "idle or idle-in-transaction sessions to avoid connection-pooler reconnect storms.\n"
            "- Deploy transaction-mode connection pooling (PgBouncer) and configure statement_timeout and "
            "idle_in_transaction_session_timeout."
        ),
    ),
    KnowledgeChunkDoc(
        source_key="doc:pg17:locks_and_deadlocks",
        source_type="doc",
        title="PostgreSQL 17 Reference: Lock Modes, Lock Queues & Deadlock Detection",
        topic_tags=("lock_wait", "deadlock", "pg_locks", "documentation"),
        pg_version="17",
        metadata={"category": "postgresql_docs"},
        content=(
            "PostgreSQL 17 Lock Reference: Table-level lock modes range from ACCESS SHARE (acquired by SELECT) "
            "through ROW EXCLUSIVE (UPDATE/DELETE/INSERT), SHARE UPDATE EXCLUSIVE (VACUUM, ANALYZE, CREATE INDEX "
            "CONCURRENTLY, REINDEX CONCURRENTLY), SHARE, SHARE ROW EXCLUSIVE, EXCLUSIVE, up to ACCESS EXCLUSIVE "
            "(ALTER TABLE, DROP TABLE, TRUNCATE, VACUUM FULL). Lock acquisition is strictly FIFO: an ungranted "
            "ACCESS EXCLUSIVE waiter blocks all newly arriving ACCESS SHARE readers even while waiting on an "
            "older reader. Deadlock detection runs after deadlock_timeout (default 1s), scans the wait-for graph "
            "across pg_locks, and aborts one transaction with SQLSTATE 40P01 while logging details when "
            "log_lock_waits = on."
        ),
    ),
    KnowledgeChunkDoc(
        source_key="doc:pg17:mvcc_freeze_and_2pc",
        source_type="doc",
        title="PostgreSQL 17 Reference: MVCC Visibility, XID Freezing & Prepared Transactions",
        topic_tags=("xid_wraparound", "prepared_xact", "vacuum_futility", "documentation"),
        pg_version="17",
        metadata={"category": "postgresql_docs"},
        content=(
            "PostgreSQL 17 MVCC & XID Reference: Transaction IDs (XIDs) are 32-bit counters compared modulo 2^32, "
            "giving 2^31 (~2 billion) transactions in the past and future. VACUUM marks old tuples as frozen and "
            "advances pg_class.relfrozenxid and pg_database.datfrozenxid; autovacuum forces anti-wraparound "
            "vacuuming once age(relfrozenxid) exceeds autovacuum_freeze_max_age (default 200M). However, VACUUM "
            "cannot reclaim dead tuples newer than the cluster OldestXmin horizon, which is pinned by the oldest "
            "active transaction (pg_stat_activity.backend_xmin), any prepared two-phase transaction in "
            "pg_prepared_xacts, or a replication slot xmin/catalog_xmin in pg_replication_slots."
        ),
    ),
    KnowledgeChunkDoc(
        source_key="doc:pg17:replication_slots_and_wal",
        source_type="doc",
        title="PostgreSQL 17 Reference: Streaming Replication, LSN Lag & Replication Slots",
        topic_tags=("replication_lag", "inactive_replication_slot", "wal", "documentation"),
        pg_version="17",
        metadata={"category": "postgresql_docs"},
        content=(
            "PostgreSQL 17 Streaming Replication Reference: pg_stat_replication exposes sent_lsn, write_lsn, "
            "flush_lsn, and replay_lsn for connected standbys; pg_wal_lsn_diff(pg_current_wal_lsn(), replay_lsn) "
            "measures total byte lag. Hot standby read queries can conflict with WAL replay (controlled by "
            "max_standby_streaming_delay and hot_standby_feedback). Physical and logical replication slots in "
            "pg_replication_slots guarantee the primary retains all WAL segments from restart_lsn forward; an "
            "inactive slot (active = false) prevents WAL recycling up to max_slot_wal_keep_size and can exhaust "
            "primary disk space."
        ),
    ),
    KnowledgeChunkDoc(
        source_key="doc:pg17:sequences_and_indexes",
        source_type="doc",
        title="PostgreSQL 17 Reference: Sequence Limits, B-Tree Bloat & Index Maintenance",
        topic_tags=("sequence_exhaustion", "index_bloat", "index_waste", "documentation"),
        pg_version="17",
        metadata={"category": "postgresql_docs"},
        content=(
            "PostgreSQL 17 Sequences & Indexes Reference: pg_sequences exposes data_type, last_value, max_value, "
            "and cycle; 32-bit integer sequences cap at 2,147,483,647 while bigint sequences cap at 2^63-1. "
            "For B-tree indexes, pgstattuple/pgstatindex inspects avg_leaf_density and dead_leaf_pages, while "
            "pg_index.indisvalid = false identifies broken indexes left by interrupted CREATE/REINDEX CONCURRENTLY. "
            "pg_stat_user_indexes.idx_scan counts index scans on the local node only (excluding replica queries)."
        ),
    ),
)


def load_curated_runbooks() -> list[KnowledgeChunkDoc]:
    """Return the curated PostgreSQL troubleshooting runbooks and reference chunks."""
    return list(CURATED_RUNBOOKS)
