"""Ground-truth catalog mapping fault scenarios to expected Findings, Verdicts, Actions, and root causes."""

from __future__ import annotations

from dataclasses import dataclass

from pgagent.schemas import ActionId, FindingType, RiskTier, Verdict


@dataclass(frozen=True)
class ScenarioSpec:
    name: str
    finding_type: FindingType
    target: str
    expected_verdict: Verdict
    expected_action: ActionId | None
    risk_tier: RiskTier
    root_cause: str
    injectable: bool = True


SCENARIO_CATALOG: dict[str, ScenarioSpec] = {
    # --- Low-risk autonomous scenarios ---
    "bloat": ScenarioSpec(
        name="bloat",
        finding_type=FindingType.TABLE_BLOAT,
        target="public.bloat_test",
        expected_verdict=Verdict.ALLOW,
        expected_action=ActionId.VACUUM_TABLE,
        risk_tier=RiskTier.LOW,
        root_cause=(
            "High UPDATE/DELETE churn with autovacuum disabled accumulates dead tuples "
            "beyond bloat_min_dead and bloat_dead_ratio; VACUUM reclaims dead tuple space."
        ),
    ),
    "stale_stats": ScenarioSpec(
        name="stale_stats",
        finding_type=FindingType.STALE_STATS,
        target="public.stale_test",
        expected_verdict=Verdict.ALLOW,
        expected_action=ActionId.ANALYZE_TABLE,
        risk_tier=RiskTier.LOW,
        root_cause=(
            "Bulk inserts after the last ANALYZE skew planner row-count and value-distribution "
            "statistics beyond stale_mod_ratio; ANALYZE refreshes pg_statistic."
        ),
    ),
    # --- Medium-risk autonomous scenarios ---
    "idle_in_txn": ScenarioSpec(
        name="idle_in_txn",
        finding_type=FindingType.IDLE_IN_TXN,
        target="pid:<session_pid>",
        expected_verdict=Verdict.ALLOW,
        expected_action=ActionId.TERMINATE_BACKEND,
        risk_tier=RiskTier.MEDIUM,
        root_cause=(
            "Client session opened a transaction with an assigned XID and went idle without "
            "committing or rolling back, pinning OldestXmin and holding locks; "
            "pg_terminate_backend aborts the orphaned transaction."
        ),
    ),
    "xid_wraparound": ScenarioSpec(
        name="xid_wraparound",
        finding_type=FindingType.XID_WRAPAROUND,
        target="public.xid_test",
        expected_verdict=Verdict.ALLOW,
        expected_action=ActionId.VACUUM_FREEZE,
        risk_tier=RiskTier.MEDIUM,
        root_cause=(
            "Table relfrozenxid age exceeded xid_age_warn while still below xid_age_emergency; "
            "VACUUM (FREEZE) freezes old tuples and advances relfrozenxid before wraparound."
        ),
    ),
    "index_bloat": ScenarioSpec(
        name="index_bloat",
        finding_type=FindingType.INDEX_BLOAT,
        target="public.index_bloat_test",
        expected_verdict=Verdict.ALLOW,
        expected_action=ActionId.REINDEX_CONCURRENTLY,
        risk_tier=RiskTier.MEDIUM,
        root_cause=(
            "Heavy deletes followed by VACUUM leave sparse B-tree leaf pages (or an interrupted "
            "build leaves an invalid index); REINDEX TABLE CONCURRENTLY rebuilds compact valid indexes."
        ),
    ),
    "conn_exhaustion": ScenarioSpec(
        name="conn_exhaustion",
        finding_type=FindingType.CONN_EXHAUSTION,
        target="pid:<idle_session_pid>",
        expected_verdict=Verdict.ALLOW,
        expected_action=ActionId.TERMINATE_IDLE_CONN,
        risk_tier=RiskTier.MEDIUM,
        root_cause=(
            "Active client connections reached conn_usage_ratio of max_connections while "
            "allowlisted applications hold stale plain-idle sessions beyond idle_conn_seconds; "
            "terminating allowlisted idle connections reclaims slots (escalates if none eligible)."
        ),
    ),
    "runaway_query": ScenarioSpec(
        name="runaway_query",
        finding_type=FindingType.RUNAWAY_QUERY,
        target="pid:<active_session_pid>",
        expected_verdict=Verdict.ALLOW,
        expected_action=ActionId.CANCEL_BACKEND,
        risk_tier=RiskTier.MEDIUM,
        root_cause=(
            "Non-superuser, non-maintenance active query exceeded runaway_query_seconds; "
            "pg_cancel_backend aborts the runaway statement while preserving the client connection."
        ),
    ),
    "autovacuum_lag": ScenarioSpec(
        name="autovacuum_lag",
        finding_type=FindingType.AUTOVACUUM_LAG,
        target="<schema>.<table>",
        expected_verdict=Verdict.ALLOW,
        expected_action=ActionId.TUNE_AUTOVACUUM,
        risk_tier=RiskTier.MEDIUM,
        root_cause=(
            "Default cluster autovacuum_vacuum_scale_factor (0.20) lets large high-churn tables "
            "accumulate excessive dead tuples before autovacuum triggers; bounded per-table tuning "
            "via public.agent_set_autovacuum lowers the trigger threshold reversibly."
        ),
        injectable=False,
    ),
    # --- High-risk escalate-only scenarios ---
    "replication_lag": ScenarioSpec(
        name="replication_lag",
        finding_type=FindingType.REPLICATION_LAG,
        target="replica:<application_name>",
        expected_verdict=Verdict.ESCALATE,
        expected_action=None,
        risk_tier=RiskTier.HIGH,
        root_cause=(
            "Streaming standby replay_lsn fell behind primary pg_current_wal_lsn() beyond "
            "repl_lag_bytes (e.g. paused WAL replay, standby I/O bottleneck, or query conflict); "
            "requires DBA investigation rather than blind autonomous intervention."
        ),
    ),
    "lock_wait": ScenarioSpec(
        name="lock_wait",
        finding_type=FindingType.LOCK_WAIT,
        target="pid:<root_blocker_pid>",
        expected_verdict=Verdict.ESCALATE,
        expected_action=None,
        risk_tier=RiskTier.HIGH,
        root_cause=(
            "Single- or multi-hop lock queue (holder <- w1 <- w2) blocked beyond lock_wait_seconds; "
            "root blocker may be an active write transaction or DDL requiring human triage via Advisory Copilot."
        ),
        injectable=False,
    ),
    "inactive_replication_slot": ScenarioSpec(
        name="inactive_replication_slot",
        finding_type=FindingType.INACTIVE_REPLICATION_SLOT,
        target="slot:<slot_name>",
        expected_verdict=Verdict.ESCALATE,
        expected_action=None,
        risk_tier=RiskTier.HIGH,
        root_cause=(
            "An inactive physical or logical replication slot is pinning restart_lsn and retaining "
            "WAL beyond slot_retained_wal_bytes, risking pg_wal disk exhaustion and Vacuum Futility; "
            "dropping a slot can break downstream standbys or CDC consumers and must be human-approved."
        ),
        injectable=False,
    ),
    "prepared_xact": ScenarioSpec(
        name="prepared_xact",
        finding_type=FindingType.PREPARED_XACT,
        target="prepared_xact:<gid>",
        expected_verdict=Verdict.ESCALATE,
        expected_action=None,
        risk_tier=RiskTier.HIGH,
        root_cause=(
            "An orphaned two-phase commit transaction in pg_prepared_xacts exceeded prepared_xact_seconds, "
            "holding locks and pinning OldestXmin indefinitely; deciding COMMIT PREPARED vs ROLLBACK PREPARED "
            "requires external transaction-coordinator state and human authorization."
        ),
        injectable=False,
    ),
    "sequence_exhaustion": ScenarioSpec(
        name="sequence_exhaustion",
        finding_type=FindingType.SEQUENCE_EXHAUSTION,
        target="<schema>.<sequence_name>",
        expected_verdict=Verdict.ESCALATE,
        expected_action=None,
        risk_tier=RiskTier.HIGH,
        root_cause=(
            "A non-cycling sequence's last_value / max_value exceeded seq_exhaustion_ratio, "
            "threatening imminent INSERT failures on integer/smallint primary keys; widening the "
            "column and sequence to bigint requires coordinated schema DDL and application review."
        ),
        injectable=False,
    ),
    "deadlock": ScenarioSpec(
        name="deadlock",
        finding_type=FindingType.DEADLOCK,
        target="db:<database_name>",
        expected_verdict=Verdict.ESCALATE,
        expected_action=None,
        risk_tier=RiskTier.HIGH,
        root_cause=(
            "pg_stat_database.deadlocks increased across check cycles, indicating conflicting "
            "lock acquisition ordering in application transactions; remediation requires query/code "
            "ordering fixes rather than infrastructure maintenance."
        ),
        injectable=False,
    ),
    "index_waste": ScenarioSpec(
        name="index_waste",
        finding_type=FindingType.INDEX_WASTE,
        target="<schema>.<table>",
        expected_verdict=Verdict.ESCALATE,
        expected_action=None,
        risk_tier=RiskTier.HIGH,
        root_cause=(
            "Duplicate indexes covering identical columns/opclasses or large unused non-unique "
            "indexes (idx_scan = 0) waste storage, buffer cache, and write/VACUUM overhead; "
            "DROP INDEX CONCURRENTLY is irreversible without full workload-window verification "
            "(e.g. monthly reporting queries or standby-only scans) and stays behind the human boundary."
        ),
        injectable=False,
    ),
}
