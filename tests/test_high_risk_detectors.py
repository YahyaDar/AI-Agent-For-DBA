import pytest

from pgagent.checks.health import check_sessions
from pgagent.config import settings
from pgagent.schemas import FindingType


class _FakeCursor:
    def __init__(self, rows):
        self._rows = rows

    def fetchone(self):
        return self._rows[0] if self._rows else None

    def fetchall(self):
        return list(self._rows)


class _FakeConn:
    def __init__(self, handler):
        self._handler = handler

    def execute(self, sql, params=()):
        return _FakeCursor(self._handler(sql, params))


def _activity_row(
    pid: int,
    *,
    state: str = "active",
    wait_event_type: str | None = None,
    query_age_s: float = 0.0,
    state_age_s: float = 0.0,
    blocked_by: list[int] | None = None,
    query: str = "UPDATE public.t SET v = v + 1",
) -> dict:
    return {
        "pid": pid,
        "usename": "bluebox_owner",
        "application_name": f"app_{pid}",
        "state": state,
        "wait_event_type": wait_event_type,
        "wait_event": "transactionid" if wait_event_type == "Lock" else None,
        "is_superuser": False,
        "xact_age_s": query_age_s,
        "state_age_s": state_age_s,
        "query_age_s": query_age_s,
        "blocked_by": blocked_by or [],
        "query": query,
    }


@pytest.mark.pure
def test_lock_wait_collapses_multihop_chain_to_root_blocker(monkeypatch):
    monkeypatch.setattr(settings, "lock_wait_seconds", 5)
    monkeypatch.setattr(settings, "idle_txn_seconds", 300)
    monkeypatch.setattr(settings, "runaway_query_seconds", 300)

    # 3-hop chain: 100 (root holder) <- 101 (w1) <- 102 (w2) <- 103 (w3)
    rows = [
        _activity_row(100, state="idle in transaction", state_age_s=10.0, query_age_s=10.0),
        _activity_row(101, wait_event_type="Lock", query_age_s=12.0, blocked_by=[100]),
        _activity_row(102, wait_event_type="Lock", query_age_s=9.0, blocked_by=[101]),
        _activity_row(103, wait_event_type="Lock", query_age_s=6.0, blocked_by=[102]),
    ]

    def handler(sql, params):
        if "max_connections" in sql:
            return [{"active_conns": 10, "max_conns": 100}]
        if "pg_stat_activity" in sql:
            return rows
        return []

    findings = check_sessions(_FakeConn(handler))
    lock_findings = [f for f in findings if f.type == FindingType.LOCK_WAIT]

    assert len(lock_findings) == 1
    f = lock_findings[0]
    assert f.target == "pid:100"
    assert f.severity == "critical"  # 3 transitive waiters
    assert f.evidence["blocker_pid"] == 100
    assert f.evidence["direct_waiters"] == 1
    assert f.evidence["transitive_waiters"] == 3
    assert f.evidence["waiters"] == 3
    assert set(f.evidence["waiter_pids"]) == {101, 102, 103}
    assert f.evidence["max_wait_s"] == 12.0


@pytest.mark.pure
def test_lock_wait_handles_diamond_and_cycle_without_infinite_loop(monkeypatch):
    monkeypatch.setattr(settings, "lock_wait_seconds", 5)
    monkeypatch.setattr(settings, "idle_txn_seconds", 300)
    monkeypatch.setattr(settings, "runaway_query_seconds", 300)

    # Diamond under root 200: 200 <- 201, 200 <- 202, and 203 blocked by both 201 and 202
    # Plus a transient deadlock cycle: 300 <-> 301
    rows = [
        _activity_row(200, state="idle in transaction", state_age_s=10.0),
        _activity_row(201, wait_event_type="Lock", query_age_s=8.0, blocked_by=[200]),
        _activity_row(202, wait_event_type="Lock", query_age_s=7.0, blocked_by=[200]),
        _activity_row(203, wait_event_type="Lock", query_age_s=6.0, blocked_by=[201, 202]),
        _activity_row(300, wait_event_type="Lock", query_age_s=11.0, blocked_by=[301]),
        _activity_row(301, wait_event_type="Lock", query_age_s=10.0, blocked_by=[300]),
    ]

    def handler(sql, params):
        if "max_connections" in sql:
            return [{"active_conns": 10, "max_conns": 100}]
        if "pg_stat_activity" in sql:
            return rows
        return []

    findings = check_sessions(_FakeConn(handler))
    lock_findings = {f.target: f for f in findings if f.type == FindingType.LOCK_WAIT}

    assert "pid:200" in lock_findings
    assert "pid:201" not in lock_findings
    assert "pid:202" not in lock_findings
    f200 = lock_findings["pid:200"]
    assert f200.evidence["direct_waiters"] == 2
    assert f200.evidence["transitive_waiters"] == 3
    assert set(f200.evidence["waiter_pids"]) == {201, 202, 203}

    # Cycle resolves deterministically to a single finding on min pid in cycle (300)
    # and max_wait_s reflects the full cycle including root 300's wait time (11.0s)
    assert "pid:300" in lock_findings
    assert "pid:301" not in lock_findings
    assert lock_findings["pid:300"].evidence["transitive_waiters"] >= 1
    assert lock_findings["pid:300"].evidence["max_wait_s"] == 11.0


@pytest.mark.pure
def test_lock_wait_respects_threshold_and_counts_intermediate_waiter(monkeypatch):
    monkeypatch.setattr(settings, "lock_wait_seconds", 5)
    monkeypatch.setattr(settings, "idle_txn_seconds", 300)
    monkeypatch.setattr(settings, "runaway_query_seconds", 300)

    # Chain A (below threshold): 400 <- 401 (2s) -> no finding
    # Chain B: 500 <- 501 (3s, below threshold) <- 502 (8s, above threshold) -> root 500
    rows = [
        _activity_row(400, state="idle in transaction", state_age_s=5.0),
        _activity_row(401, wait_event_type="Lock", query_age_s=2.0, blocked_by=[400]),
        _activity_row(500, state="idle in transaction", state_age_s=15.0),
        _activity_row(501, wait_event_type="Lock", query_age_s=3.0, blocked_by=[500]),
        _activity_row(502, wait_event_type="Lock", query_age_s=8.0, blocked_by=[501]),
    ]

    def handler(sql, params):
        if "max_connections" in sql:
            return [{"active_conns": 10, "max_conns": 100}]
        if "pg_stat_activity" in sql:
            return rows
        return []

    findings = check_sessions(_FakeConn(handler))
    lock_findings = [f for f in findings if f.type == FindingType.LOCK_WAIT]

    assert len(lock_findings) == 1
    assert lock_findings[0].target == "pid:500"
    assert lock_findings[0].severity == "warning"
    assert lock_findings[0].evidence["direct_waiters"] == 1
    assert lock_findings[0].evidence["transitive_waiters"] == 2
    assert set(lock_findings[0].evidence["waiter_pids"]) == {501, 502}
    assert lock_findings[0].evidence["max_wait_s"] == 8.0


@pytest.mark.pure
def test_inactive_replication_slot_detector_flags_wal_retaining_inactive_slots(monkeypatch):
    from pgagent.checks.health import check_replication

    monkeypatch.setattr(settings, "slot_retained_wal_bytes", 100_000_000)

    slot_rows = [
        # Flagged: inactive and above threshold
        {
            "slot_name": "stale_slot",
            "slot_type": "physical",
            "active": False,
            "wal_status": "reserved",
            "retained_wal_bytes": 250_000_000,
            "xmin": None,
            "catalog_xmin": None,
        },
        # Spared: active slot even if retaining WAL
        {
            "slot_name": "replica_slot",
            "slot_type": "physical",
            "active": True,
            "wal_status": "reserved",
            "retained_wal_bytes": 500_000_000,
            "xmin": None,
            "catalog_xmin": None,
        },
        # Spared: inactive but below threshold
        {
            "slot_name": "small_slot",
            "slot_type": "logical",
            "active": False,
            "wal_status": "reserved",
            "retained_wal_bytes": 10_000_000,
            "xmin": None,
            "catalog_xmin": "500",
        },
        # Spared: inactive with NULL restart_lsn (retained_wal_bytes is None)
        {
            "slot_name": "uninitialized_slot",
            "slot_type": "physical",
            "active": False,
            "wal_status": None,
            "retained_wal_bytes": None,
            "xmin": None,
            "catalog_xmin": None,
        },
    ]

    def handler(sql, params):
        if "pg_replication_slots" in sql:
            return slot_rows
        return []

    findings = check_replication(_FakeConn(handler))
    slot_findings = [f for f in findings if f.type == FindingType.INACTIVE_REPLICATION_SLOT]
    assert len(slot_findings) == 1
    f = slot_findings[0]
    assert f.target == "slot:stale_slot"
    assert f.severity in ("warning", "critical")
    assert f.evidence["slot_name"] == "stale_slot"
    assert f.evidence["slot_type"] == "physical"
    assert f.evidence["retained_wal_bytes"] == 250_000_000
    assert f.evidence["threshold_bytes"] == 100_000_000


@pytest.mark.pure
def test_prepared_xact_detector_flags_orphaned_2pc_and_spares_fresh(monkeypatch):
    from pgagent.checks.health import check_prepared_xacts

    monkeypatch.setattr(settings, "prepared_xact_seconds", 60)

    prep_rows = [
        # Flagged: orphaned 2PC older than threshold
        {
            "gid": "orphan_tx_01",
            "xid": "12345",
            "owner": "bluebox_owner",
            "database": "bluebox",
            "age_s": 180.5,
        },
        # Spared: fresh 2PC below threshold
        {
            "gid": "fresh_tx_02",
            "xid": "12346",
            "owner": "bluebox_owner",
            "database": "bluebox",
            "age_s": 10.0,
        },
    ]

    def handler(sql, params):
        if "pg_prepared_xacts" in sql:
            return prep_rows
        return []

    findings = check_prepared_xacts(_FakeConn(handler))
    assert len(findings) == 1
    f = findings[0]
    assert f.type == FindingType.PREPARED_XACT
    assert f.target == "prepared_xact:orphan_tx_01"
    assert f.severity == "warning"
    assert f.evidence["gid"] == "orphan_tx_01"
    assert f.evidence["xid"] == "12345"
    assert f.evidence["age_s"] == 180.5
    assert f.evidence["database"] == "bluebox"


@pytest.mark.pure
def test_sequence_exhaustion_detector_flags_near_max_and_spares_safe_sequences(monkeypatch):
    from pgagent.checks.health import check_sequences

    monkeypatch.setattr(settings, "seq_exhaustion_ratio", 0.75)

    seq_rows = [
        # Flagged (critical): 92% of int4 max
        {
            "schemaname": "public",
            "sequencename": "orders_id_seq",
            "data_type": "integer",
            "last_value": 1_975_684_956,
            "max_value": 2_147_483_647,
            "increment_by": 1,
            "cycle": False,
        },
        # Flagged (warning): 80% of max
        {
            "schemaname": "bluebox",
            "sequencename": "ticket_seq",
            "data_type": "smallint",
            "last_value": 26_214,
            "max_value": 32_767,
            "increment_by": 1,
            "cycle": False,
        },
        # Spared: below threshold
        {
            "schemaname": "public",
            "sequencename": "healthy_seq",
            "data_type": "bigint",
            "last_value": 1000,
            "max_value": 9_223_372_036_854_775_807,
            "increment_by": 1,
            "cycle": False,
        },
        # Spared: cycling sequence
        {
            "schemaname": "public",
            "sequencename": "cyclic_seq",
            "data_type": "smallint",
            "last_value": 32_000,
            "max_value": 32_767,
            "increment_by": 1,
            "cycle": True,
        },
        # Spared: unused / unreadable sequence (last_value is None)
        {
            "schemaname": "public",
            "sequencename": "unused_seq",
            "data_type": "integer",
            "last_value": None,
            "max_value": 2_147_483_647,
            "increment_by": 1,
            "cycle": False,
        },
    ]

    def handler(sql, params):
        if "pg_sequences" in sql:
            return seq_rows
        return []

    findings = check_sequences(_FakeConn(handler))
    by_target = {f.target: f for f in findings}
    assert set(by_target.keys()) == {"public.orders_id_seq", "bluebox.ticket_seq"}

    f_crit = by_target["public.orders_id_seq"]
    assert f_crit.type == FindingType.SEQUENCE_EXHAUSTION
    assert f_crit.severity == "critical"
    assert f_crit.evidence["last_value"] == 1_975_684_956
    assert f_crit.evidence["max_value"] == 2_147_483_647
    assert f_crit.evidence["ratio"] == pytest.approx(0.92, abs=0.001)

    f_warn = by_target["bluebox.ticket_seq"]
    assert f_warn.severity == "warning"
    assert f_warn.evidence["ratio"] == pytest.approx(0.8, abs=0.001)


@pytest.mark.pure
def test_deadlock_detector_tracks_deltas_across_cycles_and_handles_stats_reset(monkeypatch):
    from pgagent.checks.health import check_deadlocks, reset_deadlock_baseline

    monkeypatch.setattr(settings, "deadlock_delta_threshold", 1)
    reset_deadlock_baseline()

    samples = iter([
        {"datname": "bluebox", "deadlocks": 10, "stats_reset": "2026-01-01T00:00:00Z"},
        {"datname": "bluebox", "deadlocks": 10, "stats_reset": "2026-01-01T00:00:00Z"},
        {"datname": "bluebox", "deadlocks": 13, "stats_reset": "2026-01-01T00:00:00Z"},
        {"datname": "bluebox", "deadlocks": 0, "stats_reset": "2026-02-01T00:00:00Z"},
        {"datname": "bluebox", "deadlocks": 2, "stats_reset": "2026-02-01T00:00:00Z"},
    ])

    def handler(sql, params):
        if "pg_stat_database" in sql:
            return [next(samples)]
        return []

    conn = _FakeConn(handler)

    # Cycle 1: establishes baseline -> no finding
    assert check_deadlocks(conn) == []
    # Cycle 2: no new deadlocks -> no finding
    assert check_deadlocks(conn) == []
    # Cycle 3: +3 deadlocks -> finding emitted
    f3 = check_deadlocks(conn)
    assert len(f3) == 1
    assert f3[0].type == FindingType.DEADLOCK
    assert f3[0].target == "db:bluebox"
    assert f3[0].evidence["database"] == "bluebox"
    assert f3[0].evidence["deadlocks_delta"] == 3
    assert f3[0].evidence["deadlocks_total"] == 13
    assert f3[0].evidence["prev_deadlocks"] == 10
    # Cycle 4: stats reset -> baseline resets, no false positive
    assert check_deadlocks(conn) == []
    # Cycle 5: +2 deadlocks after reset -> finding emitted
    f5 = check_deadlocks(conn)
    assert len(f5) == 1
    assert f5[0].evidence["deadlocks_delta"] == 2
    assert f5[0].evidence["deadlocks_total"] == 2
    assert f5[0].evidence["prev_deadlocks"] == 0


def _index_row(
    table: str,
    index_name: str,
    *,
    index_oid: int = 1,
    index_bytes: int = 2_000_000,
    idx_scan: int = 0,
    is_valid: bool = True,
    is_unique: bool = False,
    is_primary: bool = False,
    has_constraint: bool = False,
    indkey: str = "1",
    indnkeyatts: int = 1,
    indclass: str = "1978",
    indcollation: str = "0",
    indoption: str = "0",
    indexprs: str = "",
    indpred: str = "",
) -> dict:
    return {
        "schema": "public",
        "table": table,
        "index_name": index_name,
        "index_oid": index_oid,
        "index_bytes": index_bytes,
        "is_valid": is_valid,
        "is_unique": is_unique,
        "is_primary": is_primary,
        "has_constraint": has_constraint,
        "idx_scan": idx_scan,
        "amname": "btree",
        "indkey": indkey,
        "indnkeyatts": indnkeyatts,
        "indclass": indclass,
        "indcollation": indcollation,
        "indoption": indoption,
        "indexprs": indexprs,
        "indpred": indpred,
    }


@pytest.mark.pure
def test_index_waste_detector_flags_duplicates_and_large_unused_non_unique_indexes(monkeypatch):
    from pgagent.checks.health import check_indexes

    monkeypatch.setattr(settings, "unused_index_min_bytes", 10_000_000)
    monkeypatch.setattr(settings, "index_bloat_min_bytes", 100_000_000)

    index_rows = [
        # Table 1: duplicate pair (same columns/opclasses) + distinct opclass index (not duplicate)
        _index_row(
            "orders", "idx_orders_cust_a", index_oid=101, idx_scan=500,
            indkey="2 3", indnkeyatts=2, indclass="1978 1978", indcollation="0 0", indoption="0 0",
        ),
        _index_row(
            "orders", "idx_orders_cust_b", index_oid=102, idx_scan=10,
            indkey="2 3", indnkeyatts=2, indclass="1978 1978", indcollation="0 0", indoption="0 0",
        ),
        # Different opclass -> NOT a duplicate
        _index_row(
            "orders", "idx_orders_cust_pattern", index_oid=103, idx_scan=25,
            indkey="2 3", indnkeyatts=2, indclass="1978 3126", indcollation="0 0", indoption="0 0",
        ),
        # Table 2: large unused non-unique (flagged), large unused unique (spared), small unused (spared)
        _index_row("events", "idx_events_unused_big", index_oid=201, index_bytes=25_000_000, indkey="4"),
        _index_row(
            "events", "events_ext_id_key", index_oid=202, index_bytes=30_000_000,
            is_unique=True, has_constraint=True, indkey="5",
        ),
        _index_row("events", "idx_events_unused_small", index_oid=203, index_bytes=500_000, indkey="6"),
    ]

    def handler(sql, params):
        if "pg_index" in sql:
            return index_rows
        return []

    findings = check_indexes(_FakeConn(handler))
    waste = {f.target: f for f in findings if f.type == FindingType.INDEX_WASTE}
    assert set(waste.keys()) == {"public.orders", "public.events"}

    f_orders = waste["public.orders"]
    assert f_orders.evidence["duplicate_groups"] == [["idx_orders_cust_a", "idx_orders_cust_b"]]
    assert f_orders.evidence["unused_indexes"] == []

    f_events = waste["public.events"]
    assert f_events.evidence["duplicate_groups"] == []
    assert len(f_events.evidence["unused_indexes"]) == 1
    assert f_events.evidence["unused_indexes"][0]["index_name"] == "idx_events_unused_big"
    assert f_events.evidence["unused_indexes"][0]["index_bytes"] == 25_000_000


@pytest.mark.pure
@pytest.mark.parametrize(
    "ftype,target,evidence",
    [
        (FindingType.INACTIVE_REPLICATION_SLOT, "slot:stale", {"slot_name": "stale", "retained_wal_bytes": 500_000_000}),
        (FindingType.PREPARED_XACT, "prepared_xact:orphan_1", {"gid": "orphan_1", "age_s": 600.0}),
        (FindingType.SEQUENCE_EXHAUSTION, "public.orders_id_seq", {"last_value": 2_000_000_000, "max_value": 2_147_483_647, "ratio": 0.93}),
        (FindingType.DEADLOCK, "db:bluebox", {"database": "bluebox", "deadlocks_delta": 2, "deadlocks_total": 5}),
        (FindingType.INDEX_WASTE, "public.orders", {"duplicate_groups": [["a", "b"]], "unused_indexes": []}),
        (FindingType.LOCK_WAIT, "pid:100", {"blocker_pid": 100, "direct_waiters": 1, "transitive_waiters": 2}),
        (FindingType.REPLICATION_LAG, "replica:standby", {"lag_bytes": 50_000_000}),
    ],
)
def test_high_risk_findings_escalate_without_autonomous_action(ftype, target, evidence, monkeypatch):
    from pgagent import healer
    from pgagent.audit import store
    from pgagent.schemas import Finding, RiskTier, Verdict

    f = Finding(type=ftype, severity="warning", target=target, evidence=evidence)
    assert healer.propose(f) is None

    recorded = []
    monkeypatch.setattr(store, "record", lambda rec, store=None: recorded.append(rec))

    healer.handle(f, ro=None, store_c=None)
    assert len(recorded) == 1
    rec = recorded[0]
    assert rec.finding.type == ftype
    assert rec.action is None
    assert rec.result is None
    assert rec.decision.verdict == Verdict.ESCALATE
    assert rec.decision.tier == RiskTier.HIGH


@pytest.mark.pure
def test_run_all_checks_includes_all_five_high_risk_detectors(monkeypatch):
    from pgagent.checks.health import reset_deadlock_baseline, run_all_checks

    monkeypatch.setattr(settings, "slot_retained_wal_bytes", 1000)
    monkeypatch.setattr(settings, "prepared_xact_seconds", 60)
    monkeypatch.setattr(settings, "seq_exhaustion_ratio", 0.75)
    monkeypatch.setattr(settings, "deadlock_delta_threshold", 1)
    monkeypatch.setattr(settings, "unused_index_min_bytes", 1000)
    monkeypatch.setattr(settings, "index_bloat_min_bytes", 10_000_000)
    reset_deadlock_baseline()

    deadlock_counts = iter([0, 3])

    def handler(sql, params):
        if "pg_replication_slots" in sql:
            return [{
                "slot_name": "stale_slot",
                "slot_type": "physical",
                "active": False,
                "wal_status": "reserved",
                "retained_wal_bytes": 5000,
                "xmin": None,
                "catalog_xmin": None,
            }]
        if "pg_prepared_xacts" in sql:
            return [{
                "gid": "orphan_1",
                "xid": "100",
                "owner": "bluebox_owner",
                "database": "bluebox",
                "age_s": 120.0,
            }]
        if "pg_sequences" in sql:
            return [{
                "schemaname": "public",
                "sequencename": "s1",
                "data_type": "smallint",
                "last_value": 30_000,
                "max_value": 32_767,
                "increment_by": 1,
                "cycle": False,
            }]
        if "pg_stat_database" in sql:
            return [{"datname": "bluebox", "deadlocks": next(deadlock_counts), "stats_reset": None}]
        if "pg_index" in sql:
            return [_index_row("t1", "idx_unused", index_oid=1, index_bytes=5000)]
        if "max_connections" in sql:
            return [{"active_conns": 5, "max_conns": 100}]
        return []

    conn = _FakeConn(handler)
    # Cycle 1 sets deadlock baseline
    run_all_checks(conn)
    # Cycle 2 emits all five high-risk findings
    types = {f.type for f in run_all_checks(conn)}
    assert {
        FindingType.INACTIVE_REPLICATION_SLOT,
        FindingType.PREPARED_XACT,
        FindingType.SEQUENCE_EXHAUSTION,
        FindingType.DEADLOCK,
        FindingType.INDEX_WASTE,
    }.issubset(types)


# --- Live-lab integration tests ---


def _latest_audit(sconn, finding_type: str, target: str):
    return sconn.execute(
        "SELECT finding_type, target, action_id, verdict, tier, status, record "
        "FROM agent.audit WHERE finding_type = %s AND target = %s "
        "ORDER BY ts DESC LIMIT 1",
        (finding_type, target),
    ).fetchone()


@pytest.mark.lab
def test_lab_multihop_lock_chain_emits_single_root_blocker_and_escalates(monkeypatch):
    import contextlib
    import threading

    import psycopg

    from conftest import LAB_OWNER_DSN, LAB_PRIMARY_DSN, wait_for
    from pgagent import healer
    from pgagent.tools.db import ro_conn, store_conn

    monkeypatch.setattr(settings, "lock_wait_seconds", 0)
    table = "public.lock_chain_issue6_test"

    with psycopg.connect(LAB_PRIMARY_DSN, autocommit=True) as admin:
        admin.execute(f"DROP TABLE IF EXISTS {table}")
        admin.execute(f"CREATE TABLE {table} (id int PRIMARY KEY, v int)")
        admin.execute(f"GRANT ALL ON {table} TO bluebox_owner")
        admin.execute(f"INSERT INTO {table} VALUES (1, 0), (2, 0)")

    holder = psycopg.connect(LAB_OWNER_DSN, autocommit=False, application_name="lc6_holder")
    c1 = psycopg.connect(LAB_OWNER_DSN, autocommit=False, application_name="lc6_w1")
    c2 = psycopg.connect(LAB_OWNER_DSN, autocommit=False, application_name="lc6_w2")
    h_pid = holder.info.backend_pid
    w1_pid = c1.info.backend_pid
    w2_pid = c2.info.backend_pid
    w1_ready = threading.Event()

    def run_w1():
        with contextlib.suppress(Exception):
            c1.execute(f"UPDATE {table} SET v = v + 1 WHERE id = 2")
            w1_ready.set()
            c1.execute(f"UPDATE {table} SET v = v + 1 WHERE id = 1")
            c1.commit()

    def run_w2():
        with contextlib.suppress(Exception):
            c2.execute(f"UPDATE {table} SET v = v + 1 WHERE id = 2")
            c2.commit()

    t1 = threading.Thread(target=run_w1, daemon=True)
    t2 = threading.Thread(target=run_w2, daemon=True)
    try:
        holder.execute(f"UPDATE {table} SET v = v + 1 WHERE id = 1")
        with ro_conn() as ro, store_conn() as sconn:
            t1.start()
            w1_ready.wait(timeout=5)
            wait_for(
                lambda: ro.execute(
                    "SELECT count(*) AS n FROM pg_stat_activity "
                    "WHERE pid = %s AND wait_event_type = 'Lock'",
                    (w1_pid,),
                ).fetchone()["n"] == 1,
                "w1 blocked on holder",
            )
            t2.start()
            wait_for(
                lambda: ro.execute(
                    "SELECT count(*) AS n FROM pg_stat_activity "
                    "WHERE pid = %s AND wait_event_type = 'Lock'",
                    (w2_pid,),
                ).fetchone()["n"] == 1,
                "w2 blocked on w1",
            )

            lock_findings = [
                f for f in check_sessions(ro)
                if f.type == FindingType.LOCK_WAIT
                and f.target in {f"pid:{h_pid}", f"pid:{w1_pid}", f"pid:{w2_pid}"}
            ]
            assert len(lock_findings) == 1
            f = lock_findings[0]
            assert f.target == f"pid:{h_pid}"
            assert f.evidence["direct_waiters"] == 1
            assert f.evidence["transitive_waiters"] == 2
            assert set(f.evidence["waiter_pids"]) == {w1_pid, w2_pid}

            healer.handle(f, ro, sconn)
            row = _latest_audit(sconn, "lock_wait", f"pid:{h_pid}")
            assert row is not None
            assert row["verdict"] == "escalate"
            assert row["tier"] == "high"
            assert row["action_id"] is None
    finally:
        with psycopg.connect(LAB_PRIMARY_DSN, autocommit=True) as admin:
            admin.execute(
                "SELECT pg_terminate_backend(pid) FROM pg_stat_activity "
                "WHERE application_name LIKE 'lc6_%' AND pid <> pg_backend_pid()"
            )
        t1.join(timeout=5)
        t2.join(timeout=5)
        for c in (holder, c1, c2):
            with contextlib.suppress(Exception):
                c.close()
        with psycopg.connect(LAB_PRIMARY_DSN, autocommit=True) as admin:
            admin.execute(f"DROP TABLE IF EXISTS {table}")


@pytest.mark.lab
def test_lab_all_five_high_risk_detectors_escalate_and_audit(monkeypatch):
    import contextlib
    import threading

    import psycopg

    from conftest import LAB_OWNER_DSN, LAB_PRIMARY_DSN, wait_for
    from pgagent import healer
    from pgagent.checks.health import (
        check_deadlocks,
        check_indexes,
        check_prepared_xacts,
        check_replication,
        check_sequences,
        reset_deadlock_baseline,
    )
    from pgagent.tools.db import ro_conn, store_conn

    # 1. inactive_replication_slot
    monkeypatch.setattr(settings, "slot_retained_wal_bytes", 0)
    slot_name = "test_hr_inactive_slot"
    with psycopg.connect(LAB_PRIMARY_DSN, autocommit=True) as admin:
        admin.execute(
            "SELECT pg_drop_replication_slot(slot_name) FROM pg_replication_slots WHERE slot_name = %s",
            (slot_name,),
        )
        admin.execute("SELECT pg_create_physical_replication_slot(%s, true)", (slot_name,))
    try:
        with ro_conn() as ro, store_conn() as sconn:
            slot_findings = [
                f for f in check_replication(ro)
                if f.type == FindingType.INACTIVE_REPLICATION_SLOT and f.target == f"slot:{slot_name}"
            ]
            assert len(slot_findings) == 1
            healer.handle(slot_findings[0], ro, sconn)
            row = _latest_audit(sconn, "inactive_replication_slot", f"slot:{slot_name}")
            assert row is not None and row["verdict"] == "escalate" and row["tier"] == "high"
            assert row["action_id"] is None
    finally:
        with psycopg.connect(LAB_PRIMARY_DSN, autocommit=True) as admin:
            admin.execute(
                "SELECT pg_drop_replication_slot(slot_name) FROM pg_replication_slots WHERE slot_name = %s",
                (slot_name,),
            )

    # 2. prepared_xact
    monkeypatch.setattr(settings, "prepared_xact_seconds", 0)
    gid = "test_hr_prep_gid"
    with ro_conn() as ro, store_conn() as sconn:
        max_prep = int(ro.execute("SHOW max_prepared_transactions").fetchone()["max_prepared_transactions"])
        if max_prep > 0:
            with psycopg.connect(LAB_PRIMARY_DSN, autocommit=False) as c:
                c.execute("SELECT 1")
                c.execute(f"PREPARE TRANSACTION '{gid}'")
            try:
                prep_findings = [
                    f for f in check_prepared_xacts(ro)
                    if f.type == FindingType.PREPARED_XACT and f.target == f"prepared_xact:{gid}"
                ]
            finally:
                with psycopg.connect(LAB_PRIMARY_DSN, autocommit=True) as admin:
                    admin.execute(f"ROLLBACK PREPARED '{gid}'")
        else:
            # Verify live pg_prepared_xacts query succeeds as agent_ro, then inject synthetic row
            assert ro.execute("SELECT gid FROM pg_prepared_xacts").fetchall() == []

            class _PrepProxy:
                def execute(self, sql, params=None):
                    cur = ro.execute(sql, params) if params is not None else ro.execute(sql)
                    if "pg_prepared_xacts" in sql:
                        return _FakeCursor([{
                            "gid": gid,
                            "xid": "999",
                            "owner": "bluebox_owner",
                            "database": "bluebox",
                            "age_s": 400.0,
                        }])
                    return cur

            prep_findings = check_prepared_xacts(_PrepProxy())
        assert len(prep_findings) == 1
        healer.handle(prep_findings[0], ro, sconn)
        row = _latest_audit(sconn, "prepared_xact", f"prepared_xact:{gid}")
        assert row is not None and row["verdict"] == "escalate" and row["tier"] == "high"
        assert row["action_id"] is None

    # 3. sequence_exhaustion
    monkeypatch.setattr(settings, "seq_exhaustion_ratio", 0.75)
    seq_name = "public.test_hr_seq"
    with psycopg.connect(LAB_PRIMARY_DSN, autocommit=True) as admin:
        admin.execute(f"DROP SEQUENCE IF EXISTS {seq_name}")
        admin.execute(f"CREATE SEQUENCE {seq_name} AS smallint")
        admin.execute(f"GRANT SELECT ON SEQUENCE {seq_name} TO agent_ro")
        admin.execute(f"SELECT setval('{seq_name}', 30000)")
    try:
        with ro_conn() as ro, store_conn() as sconn:
            seq_findings = [
                f for f in check_sequences(ro)
                if f.type == FindingType.SEQUENCE_EXHAUSTION and f.target == seq_name
            ]
            assert len(seq_findings) == 1
            assert seq_findings[0].severity == "critical"
            healer.handle(seq_findings[0], ro, sconn)
            row = _latest_audit(sconn, "sequence_exhaustion", seq_name)
            assert row is not None and row["verdict"] == "escalate" and row["tier"] == "high"
            assert row["action_id"] is None
    finally:
        with psycopg.connect(LAB_PRIMARY_DSN, autocommit=True) as admin:
            admin.execute(f"DROP SEQUENCE IF EXISTS {seq_name}")

    # 4. deadlock (real 2-session deadlock in bluebox)
    monkeypatch.setattr(settings, "deadlock_delta_threshold", 1)
    reset_deadlock_baseline()
    dl_table = "public.test_hr_deadlock"
    with psycopg.connect(LAB_PRIMARY_DSN, autocommit=True) as admin:
        admin.execute(f"DROP TABLE IF EXISTS {dl_table}")
        admin.execute(f"CREATE TABLE {dl_table} (id int PRIMARY KEY, v int)")
        admin.execute(f"GRANT ALL ON {dl_table} TO bluebox_owner")
        admin.execute(f"INSERT INTO {dl_table} VALUES (1, 0), (2, 0)")

    try:
        with ro_conn() as ro, store_conn() as sconn:
            assert check_deadlocks(ro) == []  # baseline

            d1 = psycopg.connect(LAB_OWNER_DSN, autocommit=False, application_name="hr_dl_1")
            d2 = psycopg.connect(LAB_OWNER_DSN, autocommit=False, application_name="hr_dl_2")
            barrier = threading.Barrier(2)
            dl_errors: list[Exception] = []

            def worker(conn, first_id, second_id):
                try:
                    conn.execute(f"UPDATE {dl_table} SET v = v + 1 WHERE id = %s", (first_id,))
                    barrier.wait(timeout=5)
                    conn.execute(f"UPDATE {dl_table} SET v = v + 1 WHERE id = %s", (second_id,))
                    conn.commit()
                except Exception as exc:  # noqa: BLE001
                    dl_errors.append(exc)
                    with contextlib.suppress(Exception):
                        conn.rollback()
                finally:
                    with contextlib.suppress(Exception):
                        conn.close()

            t_a = threading.Thread(target=worker, args=(d1, 1, 2), daemon=True)
            t_b = threading.Thread(target=worker, args=(d2, 2, 1), daemon=True)
            t_a.start()
            t_b.start()
            t_a.join(timeout=10)
            t_b.join(timeout=10)
            assert any(isinstance(e, psycopg.errors.DeadlockDetected) for e in dl_errors)

            dl_findings: list = []

            def _got_deadlock():
                res = check_deadlocks(ro)
                if res:
                    dl_findings.extend(res)
                    return True
                return False

            wait_for(_got_deadlock, "pg_stat_database.deadlocks delta to appear", timeout=10)
            assert dl_findings[0].type == FindingType.DEADLOCK
            assert dl_findings[0].target == "db:bluebox"
            healer.handle(dl_findings[0], ro, sconn)
            row = _latest_audit(sconn, "deadlock", "db:bluebox")
            assert row is not None and row["verdict"] == "escalate" and row["tier"] == "high"
            assert row["action_id"] is None
    finally:
        with psycopg.connect(LAB_PRIMARY_DSN, autocommit=True) as admin:
            admin.execute(f"DROP TABLE IF EXISTS {dl_table}")

    # 5. index_waste (duplicate + unused non-unique indexes)
    monkeypatch.setattr(settings, "unused_index_min_bytes", 1)
    monkeypatch.setattr(settings, "index_bloat_min_bytes", 100_000_000)
    iw_table = "public.test_hr_idx_waste"
    with psycopg.connect(LAB_PRIMARY_DSN, autocommit=True) as admin:
        admin.execute(f"DROP TABLE IF EXISTS {iw_table}")
        admin.execute(f"CREATE TABLE {iw_table} (id int PRIMARY KEY, code text)")
        admin.execute(f"INSERT INTO {iw_table} SELECT g, md5(g::text) FROM generate_series(1, 500) g")
        admin.execute(f"CREATE INDEX idx_hr_waste_a ON {iw_table} (code)")
        admin.execute(f"CREATE INDEX idx_hr_waste_b ON {iw_table} (code)")
    try:
        with ro_conn() as ro, store_conn() as sconn:
            waste_findings = [
                f for f in check_indexes(ro)
                if f.type == FindingType.INDEX_WASTE and f.target == iw_table
            ]
            assert len(waste_findings) == 1
            ev = waste_findings[0].evidence
            assert ["idx_hr_waste_a", "idx_hr_waste_b"] in ev["duplicate_groups"]
            unused_names = {u["index_name"] for u in ev["unused_indexes"]}
            assert {"idx_hr_waste_a", "idx_hr_waste_b"}.issubset(unused_names)
            assert "test_hr_idx_waste_pkey" not in unused_names

            healer.handle(waste_findings[0], ro, sconn)
            row = _latest_audit(sconn, "index_waste", iw_table)
            assert row is not None and row["verdict"] == "escalate" and row["tier"] == "high"
            assert row["action_id"] is None
    finally:
        with psycopg.connect(LAB_PRIMARY_DSN, autocommit=True) as admin:
            admin.execute(f"DROP TABLE IF EXISTS {iw_table}")


@pytest.mark.pure
def test_scenarios_catalog_covers_all_runnable_scenarios_and_finding_types():
    from pgagent.policy.catalog import CATALOG as ACTION_CATALOG
    from pgagent.schemas import RiskTier, Verdict
    from scenarios import run as scenario_run
    from scenarios.catalog import SCENARIO_CATALOG, ScenarioSpec

    # Every runnable scenario in scenarios/run.py must be in the ground-truth catalog
    for name in scenario_run.NAMES:
        assert name in SCENARIO_CATALOG, f"missing runnable scenario {name!r} in SCENARIO_CATALOG"
        assert SCENARIO_CATALOG[name].injectable is True

    # Every FindingType in schemas.py must be covered by at least one catalog entry
    covered_types = {spec.finding_type for spec in SCENARIO_CATALOG.values()}
    assert covered_types == set(FindingType), (
        f"FindingTypes missing from SCENARIO_CATALOG: {set(FindingType) - covered_types}"
    )

    for key, spec in SCENARIO_CATALOG.items():
        assert isinstance(spec, ScenarioSpec)
        assert spec.name == key
        assert spec.target.strip()
        assert spec.root_cause.strip()
        if spec.expected_verdict == Verdict.ALLOW:
            assert spec.expected_action is not None
            action_spec = ACTION_CATALOG[spec.expected_action]
            assert action_spec.finding_type == spec.finding_type
            assert action_spec.tier == spec.risk_tier
        elif spec.expected_verdict == Verdict.ESCALATE:
            assert spec.expected_action is None
            assert spec.risk_tier == RiskTier.HIGH








