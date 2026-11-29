# pgAgent Policy Reference

This document is the authoritative reference for every **Finding**, autonomous remediation policy, **Policy Engine** precondition, fixed SQL template, least-privilege boundary, and high-risk escalation boundary in `pgagent`.

All terminology follows [GLOSSARY.md](../GLOSSARY.md), and safety invariants follow [ADR-0001](adr/0001-deterministic-policy-engine.md), [ADR-0002](adr/0002-dual-database-target-store-split.md), [ADR-0003](adr/0003-immediate-escalation-on-demand-copilot.md), and [ADR-0004](adr/0004-security-definer-autovacuum-tuning.md). See also [ADR-0005](adr/0005-policy-preconditions-escalate-on-gate-block.md) for the planned upgrade of the **Load Gate**, **Lock-Wait Gate**, and **Pooler Cap** preconditions to return `escalate` on gate block (tracked in Issues #16–#18).

---

## 1. Risk Tiers & Decision Flow

The **Policy Engine** (`src/pgagent/policy/engine.py`) is deterministic, code-only, and default-deny. No LLM can synthesize SQL or upgrade a `deny`/`escalate` **Verdict** to `allow`.

| Risk Tier | Autonomous Execution | Evaluation Path |
|---|---|---|
| `low` (`RiskTier.LOW`) | Yes | Rules propose action → Policy Engine checks catalog, params, rate limits, table guards, Vacuum Futility → Execute via `agent_exec` → Post-condition check → Audit in `appdb.agent.audit` |
| `medium` (`RiskTier.MEDIUM`) | Yes (guarded) | Same pipeline plus live state re-checks, **Load Gate** checks, allowlists, emergency ceilings, **Victim Record** snapshots, and atomic TOCTOU-safe SQL. If an escalate-configured Policy Engine check fails (`vacuum_futility`, `xid_emergency_ceiling`), `evaluate()` returns `Verdict.ESCALATE` preserving the action's `tier` and recording `action` in `appdb.agent.audit`. |
| `high` (`RiskTier.HIGH`) | **Never** | `healer.propose()` returns `None` → Immediate `Verdict.ESCALATE` (`tier="high"`, `action=None`) recorded in `appdb.agent.audit` → Human DBA / **Advisory Copilot** |

### Summary Matrix

| Finding Type | Risk Tier | Action ID | Default Verdict | Target Format |
|---|---|---|---|---|
| `table_bloat` | `low` | `vacuum_table` | `allow` (escalates on Vacuum Futility) | `<schema>.<table>` |
| `stale_stats` | `low` | `analyze_table` | `allow` | `<schema>.<table>` |
| `idle_in_txn` | `medium` | `terminate_backend` | `allow` | `pid:<pid>` |
| `xid_wraparound` | `medium` | `vacuum_freeze` | `allow` (escalates on emergency ceiling or Vacuum Futility) | `<schema>.<table>` |
| `index_bloat` | `medium` | `reindex_concurrently` | `allow` | `<schema>.<table>` |
| `conn_exhaustion` | `medium` | `terminate_idle_conn` | `allow` (`escalate` when target is `cluster:connections`) | `pid:<pid>` or `cluster:connections` |
| `runaway_query` | `medium` | `cancel_backend` | `allow` | `pid:<pid>` |
| `autovacuum_lag` | `medium` | `tune_autovacuum` / `reset_autovacuum` | `allow` | `<schema>.<table>` |
| `lock_wait` | `high` | _None_ | `escalate` | `pid:<root_blocker_pid>` |
| `replication_lag` | `high` | _None_ | `escalate` | `replica:<application_name>` |
| `inactive_replication_slot` | `high` | _None_ | `escalate` | `slot:<slot_name>` |
| `prepared_xact` | `high` | _None_ | `escalate` | `prepared_xact:<gid>` |
| `sequence_exhaustion` | `high` | _None_ | `escalate` | `<schema>.<sequence>` |
| `deadlock` | `high` | _None_ | `escalate` | `db:<database_name>` |
| `index_waste` | `high` | _None_ | `escalate` | `<schema>.<table>` |

---

## 2. Global Policy Engine Guards & Execution Invariants

Every autonomous action passes through these layers in order before any SQL runs on the **Monitored Target** (`bluebox`):

1. **Whitelist Catalog (`src/pgagent/policy/catalog.py`)**: Action must exist in `CATALOG` (else `deny`: default deny).
2. **Strict Parameter Validation**: Pydantic `Strict` (`extra="forbid"`). Table identifiers match `^[A-Za-z_][A-Za-z0-9_]*$` (max 63 chars); PIDs must be strictly positive integers (`pid > 0`); autovacuum tuning bounds are `0.001 <= scale_factor <= 0.2` and `0 <= threshold <= 10000`.
3. **Risk Tier Gate**: Only `RiskTier.LOW` and `RiskTier.MEDIUM` are in `AUTONOMOUS_TIERS`. Any `RiskTier.HIGH` action returns `Verdict.ESCALATE`.
4. **Finding Justification & Target Binding**: `finding.type == spec.finding_type`, `finding.id == action.finding_id`, and `action_target == finding.target`.
5. **Rate Limits (Rolling 1-Hour Window in `appdb.agent.audit`)**:
   - Cluster-wide cap: `max_actions_per_hour = 20` (counts only `status = 'success'`).
   - Per-action cap (`per_action_max_per_hour`): `10/hr` for `analyze_table` and `vacuum_table`; `5/hr` for `reindex_concurrently`, `terminate_backend`, `vacuum_freeze`, `terminate_idle_conn`, `cancel_backend`, `tune_autovacuum`, and `reset_autovacuum`.
6. **Cooldown (`cooldown_s = 120`)**: The **Healer** skips any `(finding_type, target)` pair already audited in the last 120 seconds, excluding `dry_run` entries (`status IS DISTINCT FROM 'skipped'`).
7. **Protected Schemas & Object Kind**: Table actions reject `pg_catalog`, `information_schema`, `pg_toast`, and `agent`, and require `pg_class.relkind = 'r'` (ordinary tables only; views, partitioned parents, and missing objects are denied).
8. **Vacuum Futility Guard (`vacuum_futility` → `escalate`)**: For `vacuum_table` and `vacuum_freeze`, checks `pg_stat_activity` (open transactions with `age(backend_xid/xmin) > 0`), `pg_prepared_xacts` (`age(transaction) > 0`), and `pg_replication_slots` (`NOT active OR xmin IS NOT NULL OR catalog_xmin IS NOT NULL`). If any blocker pins `OldestXmin`, the Policy Engine escalates rather than executing a futile vacuum.
9. **Heavy-Maintenance Load Gate (`load_guard_connections`, `load_guard_replication_lag`)**: For `vacuum_freeze` and `reindex_concurrently`, verifies `active_conns / max_conns <= load_guard_max_conn_ratio` (`0.80`) and `max(repl_lag_bytes) <= load_guard_max_repl_lag_bytes` (`256 MiB`). Currently returns `Verdict.DENY` on breach; [ADR-0005](adr/0005-policy-preconditions-escalate-on-gate-block.md) (Issues #16–#18) tracks upgrading the **Load Gate** (and adding the **Lock-Wait Gate** and **Pooler Cap**) to return `Verdict.ESCALATE`.
10. **Fixed SQL Templates + AST Validation (`pglast`)**: SQL is rendered strictly from fixed code-owned templates (`psycopg.sql` for table/wrapper/cancel/idle-conn actions and validated integer-formatted SQL for `terminate_backend`, never LLM text) and parsed with PostgreSQL's real parser (`pglast.parse_sql`) to guarantee exactly one statement of the expected AST type (`VacuumStmt`, `ReindexStmt`, or `SelectStmt`).
11. **Bounded Execution Timeouts**: `agent_exec` connects with `autocommit=True`, `application_name=pgagent_exec`, `lock_timeout=5000ms`, and `statement_timeout=600000ms`.
12. **Before/After Snapshots & Post-Condition Verification**: Every execution captures live before/after metrics (including full **Victim Record** with direct/transitive waiters and held locks for PID actions) and marks `status="failed"` if the target metric did not improve.

---

## 3. Low-Risk Autonomous Policies (`RiskTier.LOW`)

### 3.1 `table_bloat` → `vacuum_table`

- **Detection Formula (`check_tables`)**:
  - Source: `pg_stat_user_tables` (excluding schema `agent`).
  - Condition: `n_dead_tup >= bloat_min_dead` (`10,000`) **and** `n_dead_tup / (n_live_tup + n_dead_tup) >= bloat_dead_ratio` (`0.20`).
  - Severity: `critical` if `dead_ratio >= 0.50`, else `warning`.
- **Policy Engine Preconditions**:
  - `params_valid`, `finding_justifies_action`, `rate_limit`, `action_rate_limit` (`10/hr`), `target_matches_finding`, `schema_allowed`, `is_ordinary_table`, `vacuum_futility` (escalates if `OldestXmin` is pinned).
- **SQL Template & AST**:
  - `VACUUM "<schema>"."<table>"` (`VacuumStmt`).
- **Post-Condition**: `after.dead < before.dead` (or `last_vacuum` advances if `before.dead == 0`).
- **Blast Radius**: Low. Plain `VACUUM` takes only `SHARE UPDATE EXCLUSIVE`, does not block reads or writes, and runs under `lock_timeout=5s`. Main risk is background I/O and futility under pinned `OldestXmin` (mitigated by `vacuum_futility`).

### 3.2 `stale_stats` → `analyze_table`

- **Detection Formula (`check_tables`)**:
  - Source: `pg_stat_user_tables` (excluding schema `agent`).
  - Condition: `n_mod_since_analyze >= stale_min_mod` (`1,000`) **and** `n_mod_since_analyze >= stale_mod_ratio * max(n_live_tup, 1)` (`stale_mod_ratio = 0.20`).
  - Severity: `warning`.
- **Policy Engine Preconditions**:
  - `params_valid`, `finding_justifies_action`, `rate_limit`, `action_rate_limit` (`10/hr`), `target_matches_finding`, `schema_allowed`, `is_ordinary_table`.
- **SQL Template & AST**:
  - `ANALYZE "<schema>"."<table>"` (`VacuumStmt`).
- **Post-Condition**: `last_analyze` advances **or** `mod_since_analyze` decreases.
- **Blast Radius**: Very low. Samples table pages with `SHARE UPDATE EXCLUSIVE` lock; never rewrites data or blocks DML.

---

## 4. Medium-Risk Autonomous Policies (`RiskTier.MEDIUM`)

### 4.1 `idle_in_txn` → `terminate_backend`

- **Detection Formula (`check_sessions`)**:
  - Source: `pg_stat_activity` (`backend_type = 'client backend'`, `datname = current_database()`, excluding self and `pgagent%`).
  - Condition: `state = 'idle in transaction'` **and** `EXTRACT(EPOCH FROM now() - state_change) >= idle_txn_seconds` (`30s`).
  - Severity: `warning`.
- **Policy Engine Preconditions**:
  - `params_valid`, `finding_justifies_action`, `rate_limit`, `action_rate_limit` (`5/hr`), `target_matches_finding`, `backend_exists`, `is_client_backend`, `not_agent_session`, `still_idle_in_txn`, `idle_long_enough` (`>= 30s`), and optionally `is_blocking_others` when `kill_requires_blocking=True`.
- **SQL Template & AST**:
  - Single atomic TOCTOU-safe statement (`SelectStmt`):
    ```sql
    SELECT pg_terminate_backend(pid) FROM pg_stat_activity
    WHERE pid = <pid> AND backend_type = 'client backend'
      AND state = 'idle in transaction'
      AND state_change < now() - make_interval(secs => <idle_txn_seconds>)
      AND application_name NOT LIKE 'pgagent%'
      [AND EXISTS (SELECT 1 FROM pg_stat_activity w WHERE pg_stat_activity.pid = ANY(pg_blocking_pids(w.pid)))]
    ```
- **Post-Condition**: Backend no longer exists or exited `idle in transaction`. Full **Victim Record** captured before signaling.
- **Blast Radius**: Medium. Aborts the victim's uncommitted transaction and closes its connection; atomic predicate prevents killing a session that committed or resumed active work between decision and execution.

### 4.2 `xid_wraparound` → `vacuum_freeze`

- **Detection Formula (`check_tables`)**:
  - Source: `pg_class.relfrozenxid` joined with `pg_stat_user_tables`.
  - Condition: `age(c.relfrozenxid) >= xid_age_warn` (`100,000,000`).
  - Severity: `critical` if `xid_age >= xid_age_emergency` (`200,000,000`), else `warning`.
- **Policy Engine Preconditions**:
  - Standard table checks + `action_rate_limit` (`5/hr`) + `xid_emergency_ceiling` (`age(relfrozenxid) < 200,000,000`; escalates if breached) + `load_guard_connections` (`<= 0.80`) + `load_guard_replication_lag` (`<= 256 MiB`) + `vacuum_futility` (escalates if `OldestXmin` pinned).
- **SQL Template & AST**:
  - `VACUUM (FREEZE) "<schema>"."<table>"` (`VacuumStmt`).
- **Post-Condition**: `after.xid_age < before.xid_age`.
- **Blast Radius**: Medium. Generates heavier WAL and disk I/O than regular `VACUUM` while freezing all-visible pages; guarded by connection load, replication lag, Vacuum Futility, and an emergency ceiling that escalates near wraparound crisis.

### 4.3 `index_bloat` → `reindex_concurrently`

- **Detection Formula (`check_indexes`)**:
  - Source: `pg_index`, `pg_class`, `pg_am`, and `pgstatindex()` (`pgstattuple`).
  - Condition: Either any index on the table has `indisvalid = false` (`severity="critical"`, `reason="invalid_index"`), **or** any B-tree index with `pg_relation_size >= index_bloat_min_bytes` (`1 MiB`) has `(100 - avg_leaf_density) / 100 >= index_bloat_ratio` (`0.30`; `critical` if `>= 0.50`).
- **Policy Engine Preconditions**:
  - Standard table checks + `action_rate_limit` (`5/hr`) + `size_limit` (`pg_total_relation_size <= reindex_max_bytes`, default `1 GB`) + `load_guard_connections` (`<= 0.80`) + `load_guard_replication_lag` (`<= 256 MiB`).
- **SQL Template & AST**:
  - `REINDEX TABLE CONCURRENTLY "<schema>"."<table>"` (`ReindexStmt`).
- **Post-Condition**: `after.invalid_indexes == 0` and (when rebuilding bloated valid indexes) `after.index_bytes <= before.index_bytes`.
- **Blast Radius**: Medium. Non-blocking for reads/writes, but doubles index disk footprint transiently and adds WAL/I/O pressure; bounded by `reindex_max_bytes` and the **Load Gate** checks (`load_guard_connections`, `load_guard_replication_lag`).

### 4.4 `conn_exhaustion` → `terminate_idle_conn`

- **Detection Formula (`check_sessions`)**:
  - Source: `pg_stat_activity` + `current_setting('max_connections')`.
  - Condition: `active_conns / max_conns >= conn_usage_ratio` (`0.80`).
  - Emits one finding per eligible idle session (`state = 'idle'`, non-superuser, non-`pgagent%`, `application_name IN killable_idle_apps`, `state_age_s >= idle_conn_seconds` (`300s`)), ordered oldest-idle first.
  - If pressure is above threshold with **zero** eligible allowlisted idle sessions, emits a single `target="cluster:connections"` (`severity="critical"`) finding with `pid=None`; `propose()` returns `None` → immediate **escalate**.
- **Policy Engine Preconditions**:
  - Standard PID checks + `action_rate_limit` (`5/hr`) + `not_superuser` + `still_plain_idle` (`state == 'idle'`) + `idle_long_enough` (`>= 300s`) + `app_in_allowlist` (`killable_idle_apps`) + `conn_pressure_above_threshold` (`active_conns / max_conns >= 0.80`).
- **SQL Template & AST**:
  - Single atomic TOCTOU-safe statement (`SelectStmt`) re-verifying `pid`, `backend_type`, `state = 'idle'`, `state_change`, `application_name NOT LIKE 'pgagent%'`, `NOT r.rolsuper`, `application_name IN (...)`, and live cluster connection pressure `>= conn_usage_ratio`.
- **Post-Condition**: Backend no longer exists or is no longer plain `idle`. **Victim Record** captured before termination.
- **Blast Radius**: Medium. Drops idle TCP sessions only for explicitly allowlisted apps (`scenario_idle_conn`, `workload_chaos`, `bluebox_app` by default); never terminates active queries, open transactions, superusers, or unlisted critical apps.

### 4.5 `runaway_query` → `cancel_backend`

- **Detection Formula (`check_sessions`)**:
  - Source: `pg_stat_activity` joined with `pg_roles`.
  - Condition: `state = 'active'`, `NOT is_superuser`, `application_name NOT LIKE 'pgagent%'`, `query_age_s >= runaway_query_seconds` (`60s`), and query does not match maintenance regex (`^\s*(?:/\*.*?\*/\s*|--[^\n]*\n\s*)*(?:VACUUM|ANALYZE|REINDEX|COPY)\b`).
  - Severity: `critical` if `query_age_s >= 2 * runaway_query_seconds`, else `warning`.
- **Policy Engine Preconditions**:
  - Standard PID checks + `action_rate_limit` (`5/hr`) + `not_superuser` + `still_active` + `query_long_enough` (`>= 60s`) + `not_maintenance_query`.
- **SQL Template & AST**:
  - Single atomic TOCTOU-safe statement (`SelectStmt`) calling `pg_cancel_backend(a.pid)` with `state = 'active'`, `query_start`, `NOT r.rolsuper`, `application_name NOT LIKE 'pgagent%'`, and PostgreSQL regex exclusion `COALESCE(a.query, '') !~* PG_MAINTENANCE_QUERY_PATTERN`.
- **Post-Condition**: Session is no longer active running the same query (connection stays open).
- **Blast Radius**: Medium. Cancels only the current statement (`SIGINT`), leaving the client connection intact; protects maintenance jobs (`VACUUM`, `ANALYZE`, `REINDEX`, `COPY`), superusers, and agent sessions.

### 4.6 `autovacuum_lag` → `tune_autovacuum` (and reversible `reset_autovacuum`)

- **Detection Formula (`check_tables`)**:
  - Source: `pg_stat_user_tables`, `pg_class.reloptions`, and cluster defaults (`autovacuum_vacuum_scale_factor`, `autovacuum_vacuum_threshold`).
  - Condition: Table has no custom `autovacuum_vacuum_scale_factor=` / `autovacuum_vacuum_threshold=` reloptions, `n_dead_tup >= autovacuum_lag_min_dead` (`10,000`), **and** `n_dead_tup >= (default_av_threshold + default_av_scale_factor * n_live_tup) * autovacuum_lag_multiplier` (`2.0`).
  - Severity: `warning`.
- **Policy Engine Preconditions**:
  - Standard table checks + `action_rate_limit` (`5/hr`) + parameter range bounds (`0.001 <= scale_factor <= 0.2`, `0 <= threshold <= 10000`).
- **SQL Template & AST**:
  - `SELECT public.agent_set_autovacuum('<schema>', '<table>', <scale_factor>, <threshold>)` (`SelectStmt`, default `0.02` and `50`).
  - Reversion (`pgagent reset-autovacuum <schema>.<table>`): `SELECT public.agent_reset_autovacuum('<schema>', '<table>')` (`SelectStmt`).
- **Post-Condition**: `after.reloptions` matches requested `autovacuum_vacuum_scale_factor` and `autovacuum_vacuum_threshold` (or omits both after reset), while preserving unrelated reloptions (e.g. `fillfactor`).
- **Blast Radius**: Medium, strictly bounded and reversible. Uses narrow `SECURITY DEFINER` wrappers owned by `bluebox_owner` ([ADR-0004](adr/0004-security-definer-autovacuum-tuning.md)) that validate identifiers, protected schemas, table `relkind`, and parameter ranges in SQL before executing `ALTER TABLE ... SET/RESET`, without granting table ownership to `agent_exec`.

---

## 5. High-Risk Escalate-Only Policies (`RiskTier.HIGH`)

All policies below have **no autonomous action** (`healer.propose()` returns `None`). When detected, the **Healer** immediately emits an `AuditRecord` with `verdict = "escalate"`, `tier = "high"`, `action = None`, and `result = None` in `appdb.agent.audit`, handing off to the human DBA and on-demand **Advisory Copilot** ([ADR-0003](adr/0003-immediate-escalation-on-demand-copilot.md)).

### 5.1 `lock_wait` (Transitive Root-Blocker Lock Queue)

- **Detection Formula (`check_sessions`)**:
  - Source: `pg_stat_activity` + `pg_blocking_pids(pid)`.
  - Builds the full blocking graph across active sessions and walks `blocked_by` edges upward (cycle-safe for transient deadlocks) to collapse multi-hop queues (`holder <- w1 <- w2`) onto their **root blocker(s)**.
  - Triggered whenever any waiter in the chain has `wait_event_type = 'Lock'` and `query_age_s >= lock_wait_seconds` (`5s`).
  - Emits one `Finding` per root blocker (`target="pid:<root_pid>"`), recording `direct_waiters`, `transitive_waiters` (total blocked in chain), `waiters`, `waiter_pids`, and `max_wait_s`.
  - Severity: `critical` if `transitive_waiters >= 3`, else `warning`.
- **Why Human Boundary**: Unlike `idle_in_txn`, a root blocker in `lock_wait` may be an active write transaction, a schema migration (`ALTER TABLE`), or a batch job holding legitimate locks. Terminating it blindly can cause partial batch failures or cascade retries.

### 5.2 `replication_lag`

- **Detection Formula (`check_replication`)**:
  - Source: `pg_stat_replication`.
  - Condition: `pg_wal_lsn_diff(pg_current_wal_lsn(), replay_lsn) >= repl_lag_bytes` (`8 MiB`).
  - Target: `replica:<application_name>`. Severity: `critical`.
- **Why Human Boundary**: Lag can stem from paused replay, standby I/O saturation, network partition, or hot-standby query conflicts. Autonomous intervention cannot distinguish intentional maintenance pauses from failover-threatening saturation, and changing replication topology or cancelling standby queries requires operator context.

### 5.3 `inactive_replication_slot`

- **Detection Formula (`check_replication`)**:
  - Source: `pg_replication_slots` + `pg_wal_lsn_diff(pg_current_wal_lsn(), restart_lsn)`.
  - Condition: `active = false`, `retained_wal_bytes IS NOT NULL`, and `retained_wal_bytes >= slot_retained_wal_bytes` (`256 MiB`).
  - Target: `slot:<slot_name>`. Severity: `critical` if `retained_wal_bytes >= 4 * slot_retained_wal_bytes` or `wal_status IN ('unreserved', 'lost')`, else `warning`.
- **Why Human Boundary**: Dropping a slot with `pg_drop_replication_slot()` is irreversible: if the downstream standby or logical/CDC consumer is merely restarting or temporarily disconnected, dropping its slot forces a full basebackup/resync or causes permanent CDC data loss.

### 5.4 `prepared_xact` (Orphaned Two-Phase Commit)

- **Detection Formula (`check_prepared_xacts`)**:
  - Source: `pg_prepared_xacts`.
  - Condition: `EXTRACT(EPOCH FROM now() - prepared) >= prepared_xact_seconds` (`300s`).
  - Target: `prepared_xact:<gid>`. Severity: `critical` if `age_s >= 5 * prepared_xact_seconds`, else `warning`.
- **Why Human Boundary**: Prepared transactions hold locks and pin `OldestXmin` indefinitely, but PostgreSQL cannot know whether the external distributed transaction coordinator decided to commit or abort. Choosing `COMMIT PREPARED` vs. `ROLLBACK PREPARED` autonomously risks cross-service data corruption.

### 5.5 `sequence_exhaustion`

- **Detection Formula (`check_sequences`)**:
  - Source: `pg_sequences` (excluding system/agent schemas; requires read-only `SELECT` on sequences granted to `agent_ro`).
  - Condition: Ascending non-cycling sequence (`cycle = false`, `increment_by > 0`, `last_value IS NOT NULL`, `max_value > 0`) where `last_value / max_value >= seq_exhaustion_ratio` (`0.75`).
  - Target: `<schema>.<sequencename>`. Severity: `critical` if `ratio >= 0.90`, else `warning`.
- **Why Human Boundary**: Fixing an exhausting `smallint`/`integer` sequence requires coordinated DDL (`ALTER SEQUENCE ... AS bigint`, `ALTER TABLE ... ALTER COLUMN ... TYPE bigint`), which takes `ACCESS EXCLUSIVE` locks and must be aligned with application types, ORMs, APIs, and downstream schemas.

### 5.6 `deadlock`

- **Detection Formula (`check_deadlocks`)**:
  - Source: `pg_stat_database` for `current_database()`.
  - Tracks an in-memory per-database `(deadlocks, stats_reset)` baseline across continuous check cycles (`pgagent run`). The first cycle after process startup establishes the baseline (one-shot `pgagent once` invocations start fresh); `stats_reset` changes or counter decreases reset the baseline without false positives.
  - Condition: `current_deadlocks - prev_deadlocks >= deadlock_delta_threshold` (`1`).
  - Target: `db:<datname>`. Severity: `critical` if `deadlocks_delta >= 5`, else `warning`.
- **Why Human Boundary**: PostgreSQL's built-in deadlock detector already aborts one participant. Recurring deadlocks indicate conflicting lock-acquisition ordering in application transactions or missing indexes on foreign keys, which require code/query changes and DBA log review rather than automated DDL or kills.

### 5.7 `index_waste` (Duplicate & Large Unused Non-Unique Indexes)

- **Detection Formula (`check_indexes`)**:
  - Source: `pg_index`, `pg_class`, `pg_am`, `pg_constraint`, and `pg_stat_user_indexes`.
  - Checks two waste classes per table (valid indexes only):
    1. **Duplicate indexes**: Two or more valid indexes on the same table sharing identical `(amname, indkey, indnkeyatts, indclass, indcollation, indoption, indexprs, indpred)`.
    2. **Large unused non-unique indexes**: `idx_scan = 0`, `indisunique = false`, `indisprimary = false`, not backing any `pg_constraint`, and `pg_relation_size >= unused_index_min_bytes` (`10 MiB`).
  - Target: `<schema>.<table>`. Severity: `warning`.
- **Why Human Boundary**: `DROP INDEX CONCURRENTLY` is destructive and slow to reverse on large tables. An index with `idx_scan = 0` on the primary may have been reset recently (`pg_stat_reset()`), may only be queried during monthly/quarterly batch jobs, or may be actively scanned on a read replica whose stats are not reflected on the primary.

---

## 6. Role & Privilege Boundaries

`postgres` superuser credentials are forbidden anywhere under `src/pgagent/` (enforced by `tests/test_guard.py`). All database access is partitioned across three least-privilege roles ([ADR-0002](adr/0002-dual-database-target-store-split.md)):

| Role | Databases | Grants | Explicitly Forbidden |
|---|---|---|---|
| `agent_ro` | `bluebox`, `appdb` | `pg_monitor`, `default_transaction_read_only = on`, `statement_timeout = 5s`, `USAGE` on target schemas, `SELECT` on sequences (read-only `last_value` metadata) | `SELECT` on user tables, `USAGE`/`UPDATE` on sequences, `SELECT`/`INSERT`/`UPDATE`/`DELETE` on `agent.audit`, any DDL/DML |
| `agent_exec` | `bluebox` only | `NOSUPERUSER`, `pg_maintain`, `pg_signal_backend`, `pg_read_all_stats`, `USAGE` on target schemas, `EXECUTE` on `public.agent_set_autovacuum` & `public.agent_reset_autovacuum` | `CONNECT` on `appdb`, `SELECT`/`INSERT`/`UPDATE`/`DELETE`/`DROP`/`CREATE`/`ALTER` on user tables, signaling superusers |
| `agent_store` | `appdb` only | `NOSUPERUSER`, `USAGE` on `agent`, `INSERT`/`SELECT` on `agent.audit`, `SELECT`/`INSERT`/`UPDATE` on `agent.kb_chunks` & `agent.incidents` | `CONNECT` on `bluebox`, `UPDATE`/`DELETE`/`DROP` on `agent.audit` (enforced by both grants and `audit_no_mod` trigger), `DELETE`/`DROP` on RAG tables |

---

## 7. Configuration Thresholds Quick Reference (`src/pgagent/config.py`)

| Setting | Default | Used By |
|---|---|---|
| `bloat_dead_ratio` / `bloat_min_dead` | `0.2` / `10,000` | `table_bloat` |
| `stale_mod_ratio` / `stale_min_mod` | `0.2` / `1,000` | `stale_stats` |
| `idle_txn_seconds` / `kill_requires_blocking` | `30` / `False` | `idle_in_txn` |
| `lock_wait_seconds` | `5` | `lock_wait` |
| `repl_lag_bytes` | `8 MiB` | `replication_lag` |
| `xid_age_warn` / `xid_age_emergency` | `100,000,000` / `200,000,000` | `xid_wraparound` |
| `index_bloat_ratio` / `index_bloat_min_bytes` | `0.3` / `1 MiB` | `index_bloat` |
| `conn_usage_ratio` / `idle_conn_seconds` | `0.8` / `300` | `conn_exhaustion` |
| `killable_idle_apps` | `["scenario_idle_conn", "workload_chaos", "bluebox_app"]` | `conn_exhaustion` |
| `runaway_query_seconds` | `60` | `runaway_query` |
| `autovacuum_lag_multiplier` / `autovacuum_lag_min_dead` | `2.0` / `10,000` | `autovacuum_lag` |
| `autovacuum_tune_scale_factor` / `autovacuum_tune_threshold` | `0.02` / `50` | `tune_autovacuum` |
| `slot_retained_wal_bytes` | `256 MiB` | `inactive_replication_slot` |
| `prepared_xact_seconds` | `300` | `prepared_xact` |
| `seq_exhaustion_ratio` | `0.75` | `sequence_exhaustion` |
| `deadlock_delta_threshold` | `1` | `deadlock` |
| `unused_index_min_bytes` | `10 MiB` | `index_waste` |
| `max_actions_per_hour` / `per_action_max_per_hour` | `20` / `10` (low), `5` (medium) | Policy Engine rate limits |
| `reindex_max_bytes` | `1,000,000,000` (`1 GB`) | `reindex_concurrently` |
| `load_guard_max_conn_ratio` / `load_guard_max_repl_lag_bytes` | `0.8` / `256 MiB` | Heavy-maintenance **Load Gate** |
| `cooldown_s` | `120` | Healer cooldown |
