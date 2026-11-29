import contextlib

import pytest

from pgagent.checks.health import check_sessions
from pgagent.config import settings
from pgagent.policy.catalog import CATALOG, PidParams
from pgagent.schemas import ActionId, FindingType, RiskTier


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


@pytest.mark.pure
def test_schema_catalog_and_config_for_session_policies():
    assert FindingType.CONN_EXHAUSTION == "conn_exhaustion"
    assert FindingType.RUNAWAY_QUERY == "runaway_query"
    assert ActionId.TERMINATE_IDLE_CONN == "terminate_idle_conn"
    assert ActionId.CANCEL_BACKEND == "cancel_backend"

    term_spec = CATALOG[ActionId.TERMINATE_IDLE_CONN]
    assert term_spec.tier == RiskTier.MEDIUM
    assert term_spec.params is PidParams
    assert term_spec.finding_type == FindingType.CONN_EXHAUSTION

    cancel_spec = CATALOG[ActionId.CANCEL_BACKEND]
    assert cancel_spec.tier == RiskTier.MEDIUM
    assert cancel_spec.params is PidParams
    assert cancel_spec.finding_type == FindingType.RUNAWAY_QUERY

    assert 0 < settings.conn_usage_ratio <= 1.0
    assert settings.idle_conn_seconds > 0
    assert isinstance(settings.killable_idle_apps, list)
    assert settings.runaway_query_seconds > 0
    assert "terminate_idle_conn" in settings.per_action_max_per_hour
    assert "cancel_backend" in settings.per_action_max_per_hour


@pytest.mark.pure
def test_conn_exhaustion_detector_selects_only_eligible_allowlisted_idle_sessions(monkeypatch):
    monkeypatch.setattr(settings, "conn_usage_ratio", 0.8)
    monkeypatch.setattr(settings, "idle_conn_seconds", 60)
    monkeypatch.setattr(settings, "killable_idle_apps", ["allowed_app"])

    activity_rows = [
        # Eligible: plain idle, allowlisted app, idle >= 60s, not superuser
        {
            "pid": 101,
            "usename": "bluebox_owner",
            "application_name": "allowed_app",
            "state": "idle",
            "wait_event_type": None,
            "wait_event": None,
            "xact_age_s": None,
            "state_age_s": 120.0,
            "query_age_s": 120.0,
            "blocked_by": [],
            "query": "SELECT 1",
            "is_superuser": False,
        },
        # Ineligible: non-allowlisted app
        {
            "pid": 102,
            "usename": "bluebox_owner",
            "application_name": "critical_billing_app",
            "state": "idle",
            "wait_event_type": None,
            "wait_event": None,
            "xact_age_s": None,
            "state_age_s": 300.0,
            "query_age_s": 300.0,
            "blocked_by": [],
            "query": "SELECT 1",
            "is_superuser": False,
        },
        # Ineligible: superuser even with allowlisted app
        {
            "pid": 103,
            "usename": "postgres",
            "application_name": "allowed_app",
            "state": "idle",
            "wait_event_type": None,
            "wait_event": None,
            "xact_age_s": None,
            "state_age_s": 300.0,
            "query_age_s": 300.0,
            "blocked_by": [],
            "query": "SELECT 1",
            "is_superuser": True,
        },
        # Ineligible: not idle long enough
        {
            "pid": 104,
            "usename": "bluebox_owner",
            "application_name": "allowed_app",
            "state": "idle",
            "wait_event_type": None,
            "wait_event": None,
            "xact_age_s": None,
            "state_age_s": 10.0,
            "query_age_s": 10.0,
            "blocked_by": [],
            "query": "SELECT 1",
            "is_superuser": False,
        },
        # Ineligible: pgagent session
        {
            "pid": 105,
            "usename": "agent_ro",
            "application_name": "pgagent_ro",
            "state": "idle",
            "wait_event_type": None,
            "wait_event": None,
            "xact_age_s": None,
            "state_age_s": 300.0,
            "query_age_s": 300.0,
            "blocked_by": [],
            "query": "SELECT 1",
            "is_superuser": False,
        },
    ]

    def handler(sql, params):
        if "max_connections" in sql:
            return [{"active_conns": 85, "max_conns": 100}]
        if "pg_stat_activity" in sql:
            return activity_rows
        return []

    findings = check_sessions(_FakeConn(handler))
    conn_findings = [f for f in findings if f.type == FindingType.CONN_EXHAUSTION]
    assert len(conn_findings) == 1
    assert conn_findings[0].target == "pid:101"
    assert conn_findings[0].evidence["pid"] == 101
    assert conn_findings[0].evidence["active_conns"] == 85
    assert conn_findings[0].evidence["max_conns"] == 100


@pytest.mark.pure
def test_conn_exhaustion_detector_emits_cluster_finding_when_no_eligible_idle_session(monkeypatch):
    monkeypatch.setattr(settings, "conn_usage_ratio", 0.8)
    monkeypatch.setattr(settings, "idle_conn_seconds", 60)
    monkeypatch.setattr(settings, "killable_idle_apps", ["allowed_app"])

    def handler(sql, params):
        if "max_connections" in sql:
            return [{"active_conns": 92, "max_conns": 100}]
        if "pg_stat_activity" in sql:
            return [
                {
                    "pid": 201,
                    "usename": "bluebox_owner",
                    "application_name": "unlisted_app",
                    "state": "idle",
                    "wait_event_type": None,
                    "wait_event": None,
                    "xact_age_s": None,
                    "state_age_s": 500.0,
                    "query_age_s": 500.0,
                    "blocked_by": [],
                    "query": "SELECT 1",
                    "is_superuser": False,
                }
            ]
        return []

    findings = check_sessions(_FakeConn(handler))
    conn_findings = [f for f in findings if f.type == FindingType.CONN_EXHAUSTION]
    assert len(conn_findings) == 1
    assert conn_findings[0].target == "cluster:connections"
    assert conn_findings[0].severity == "critical"
    assert conn_findings[0].evidence.get("pid") is None
    assert conn_findings[0].evidence["eligible_idle_count"] == 0


@pytest.mark.pure
def test_runaway_query_detector_flags_long_active_queries_and_spares_protected_sessions(monkeypatch):
    monkeypatch.setattr(settings, "runaway_query_seconds", 60)

    activity_rows = [
        # Eligible runaway query
        {
            "pid": 301,
            "usename": "bluebox_owner",
            "application_name": "reporting_app",
            "state": "active",
            "wait_event_type": None,
            "wait_event": None,
            "xact_age_s": 95.0,
            "state_age_s": 95.0,
            "query_age_s": 95.0,
            "blocked_by": [],
            "query": "SELECT pg_sleep(300)",
            "is_superuser": False,
        },
        # Protected: VACUUM maintenance query
        {
            "pid": 302,
            "usename": "bluebox_owner",
            "application_name": "maint_job",
            "state": "active",
            "wait_event_type": None,
            "wait_event": None,
            "xact_age_s": 120.0,
            "state_age_s": 120.0,
            "query_age_s": 120.0,
            "blocked_by": [],
            "query": "/* nightly */ VACUUM ANALYZE public.orders",
            "is_superuser": False,
        },
        # Protected: REINDEX maintenance query
        {
            "pid": 303,
            "usename": "bluebox_owner",
            "application_name": "maint_job",
            "state": "active",
            "wait_event_type": None,
            "wait_event": None,
            "xact_age_s": 120.0,
            "state_age_s": 120.0,
            "query_age_s": 120.0,
            "blocked_by": [],
            "query": "  REINDEX TABLE CONCURRENTLY public.orders",
            "is_superuser": False,
        },
        # Protected: COPY command
        {
            "pid": 304,
            "usename": "bluebox_owner",
            "application_name": "etl_loader",
            "state": "active",
            "wait_event_type": None,
            "wait_event": None,
            "xact_age_s": 120.0,
            "state_age_s": 120.0,
            "query_age_s": 120.0,
            "blocked_by": [],
            "query": "-- bulk load\nCOPY public.orders FROM STDIN",
            "is_superuser": False,
        },
        # Protected: superuser
        {
            "pid": 305,
            "usename": "postgres",
            "application_name": "psql",
            "state": "active",
            "wait_event_type": None,
            "wait_event": None,
            "xact_age_s": 120.0,
            "state_age_s": 120.0,
            "query_age_s": 120.0,
            "blocked_by": [],
            "query": "SELECT count(*) FROM huge_table",
            "is_superuser": True,
        },
        # Protected: pgagent session
        {
            "pid": 306,
            "usename": "agent_ro",
            "application_name": "pgagent_ro",
            "state": "active",
            "wait_event_type": None,
            "wait_event": None,
            "xact_age_s": 120.0,
            "state_age_s": 120.0,
            "query_age_s": 120.0,
            "blocked_by": [],
            "query": "SELECT * FROM pg_stat_activity",
            "is_superuser": False,
        },
        # Below threshold
        {
            "pid": 307,
            "usename": "bluebox_owner",
            "application_name": "reporting_app",
            "state": "active",
            "wait_event_type": None,
            "wait_event": None,
            "xact_age_s": 15.0,
            "state_age_s": 15.0,
            "query_age_s": 15.0,
            "blocked_by": [],
            "query": "SELECT 1",
            "is_superuser": False,
        },
    ]

    def handler(sql, params):
        if "max_connections" in sql:
            return [{"active_conns": 10, "max_conns": 100}]
        if "pg_stat_activity" in sql:
            return activity_rows
        return []

    findings = check_sessions(_FakeConn(handler))
    runaway = [f for f in findings if f.type == FindingType.RUNAWAY_QUERY]
    assert len(runaway) == 1
    assert runaway[0].target == "pid:301"
    assert runaway[0].evidence["pid"] == 301
    assert runaway[0].evidence["query_age_s"] == 95.0


def _zero_store():
    return _FakeConn(lambda sql, params: [{"n": 0}])


@pytest.mark.pure
def test_policy_terminate_idle_conn_allows_eligible_and_denies_unsafe(monkeypatch):
    from pgagent.policy import evaluate
    from pgagent.schemas import Finding, ProposedAction, Verdict

    monkeypatch.setattr(settings, "conn_usage_ratio", 0.8)
    monkeypatch.setattr(settings, "idle_conn_seconds", 60)
    monkeypatch.setattr(settings, "killable_idle_apps", ["allowed_app"])

    def eval_case(row, active_conns=85, max_conns=100):
        f = Finding(type=FindingType.CONN_EXHAUSTION, severity="warning", target="pid:401", evidence={"pid": 401})
        a = ProposedAction(
            finding_id=f.id,
            action_id=ActionId.TERMINATE_IDLE_CONN,
            proposed_by="rules",
            params={"pid": 401},
        )

        def ro_handler(sql, params):
            if "max_connections" in sql:
                return [{"active_conns": active_conns, "max_conns": max_conns}]
            if "pg_stat_activity" in sql:
                return [row] if row is not None else []
            return []

        return evaluate(a, f, _FakeConn(ro_handler), store=_zero_store())

    base = {
        "backend_type": "client backend",
        "state": "idle",
        "application_name": "allowed_app",
        "is_superuser": False,
        "idle_s": 120.0,
        "query_age_s": 120.0,
        "query": "SELECT 1",
    }

    assert eval_case(base).verdict == Verdict.ALLOW
    assert eval_case({**base, "application_name": "billing_app"}).verdict == Verdict.DENY
    assert eval_case({**base, "state": "idle in transaction"}).verdict == Verdict.DENY
    assert eval_case({**base, "state": "active"}).verdict == Verdict.DENY
    assert eval_case({**base, "is_superuser": True}).verdict == Verdict.DENY
    assert eval_case({**base, "backend_type": "walsender"}).verdict == Verdict.DENY
    assert eval_case({**base, "application_name": "pgagent_ro"}).verdict == Verdict.DENY
    assert eval_case({**base, "idle_s": 5.0}).verdict == Verdict.DENY
    assert eval_case(base, active_conns=20, max_conns=100).verdict == Verdict.DENY


@pytest.mark.pure
def test_policy_cancel_backend_allows_runaway_and_denies_protected(monkeypatch):
    from pgagent.policy import evaluate
    from pgagent.schemas import Finding, ProposedAction, Verdict

    monkeypatch.setattr(settings, "runaway_query_seconds", 60)

    def eval_case(row):
        f = Finding(type=FindingType.RUNAWAY_QUERY, severity="warning", target="pid:501", evidence={"pid": 501})
        a = ProposedAction(
            finding_id=f.id,
            action_id=ActionId.CANCEL_BACKEND,
            proposed_by="rules",
            params={"pid": 501},
        )

        def ro_handler(sql, params):
            if "pg_stat_activity" in sql:
                return [row] if row is not None else []
            return []

        return evaluate(a, f, _FakeConn(ro_handler), store=_zero_store())

    base = {
        "backend_type": "client backend",
        "state": "active",
        "application_name": "reporting_app",
        "is_superuser": False,
        "idle_s": 90.0,
        "query_age_s": 90.0,
        "query": "SELECT pg_sleep(300)",
    }

    assert eval_case(base).verdict == Verdict.ALLOW
    assert eval_case({**base, "query": "VACUUM public.orders"}).verdict == Verdict.DENY
    assert eval_case({**base, "query": "ANALYZE public.orders"}).verdict == Verdict.DENY
    assert eval_case({**base, "query": "REINDEX TABLE CONCURRENTLY public.orders"}).verdict == Verdict.DENY
    assert eval_case({**base, "query": "COPY public.orders TO STDOUT"}).verdict == Verdict.DENY
    assert eval_case({**base, "is_superuser": True}).verdict == Verdict.DENY
    assert eval_case({**base, "backend_type": "autovacuum worker"}).verdict == Verdict.DENY
    assert eval_case({**base, "application_name": "pgagent_exec"}).verdict == Verdict.DENY
    assert eval_case({**base, "state": "idle"}).verdict == Verdict.DENY
    assert eval_case({**base, "query_age_s": 10.0}).verdict == Verdict.DENY


@pytest.mark.pure
def test_build_sql_and_ast_for_terminate_idle_conn_and_cancel_backend(monkeypatch):
    from pgagent.executor.actions import build_sql, validate_ast
    from pgagent.schemas import Finding, ProposedAction

    monkeypatch.setattr(settings, "idle_conn_seconds", 120)
    monkeypatch.setattr(settings, "conn_usage_ratio", 0.85)
    monkeypatch.setattr(settings, "killable_idle_apps", ["allowed_app", "worker_pool"])
    monkeypatch.setattr(settings, "runaway_query_seconds", 45)

    f_conn = Finding(type=FindingType.CONN_EXHAUSTION, severity="warning", target="pid:701", evidence={"pid": 701})
    a_term = ProposedAction(
        finding_id=f_conn.id,
        action_id=ActionId.TERMINATE_IDLE_CONN,
        proposed_by="rules",
        params={"pid": 701},
    )
    sql_term = build_sql(a_term, None)
    validate_ast(sql_term, ActionId.TERMINATE_IDLE_CONN)
    assert "pg_terminate_backend" in sql_term
    assert "state = 'idle'" in sql_term
    assert "120" in sql_term
    assert "'allowed_app'" in sql_term
    assert "'worker_pool'" in sql_term
    assert "max_connections" in sql_term
    assert "rolsuper" in sql_term
    assert "pgagent%" in sql_term

    # Empty allowlist must still produce valid SQL that matches nothing
    monkeypatch.setattr(settings, "killable_idle_apps", [])
    sql_term_empty = build_sql(a_term, None)
    validate_ast(sql_term_empty, ActionId.TERMINATE_IDLE_CONN)
    assert "FALSE" in sql_term_empty

    f_run = Finding(type=FindingType.RUNAWAY_QUERY, severity="warning", target="pid:702", evidence={"pid": 702})
    a_cancel = ProposedAction(
        finding_id=f_run.id,
        action_id=ActionId.CANCEL_BACKEND,
        proposed_by="rules",
        params={"pid": 702},
    )
    sql_cancel = build_sql(a_cancel, None)
    validate_ast(sql_cancel, ActionId.CANCEL_BACKEND)
    assert "pg_cancel_backend" in sql_cancel
    assert "state = 'active'" in sql_cancel
    assert "45" in sql_cancel
    assert "rolsuper" in sql_cancel
    assert "pgagent%" in sql_cancel
    assert "VACUUM" in sql_cancel
    assert "REINDEX" in sql_cancel


@pytest.mark.pure
def test_postcondition_and_propose_for_session_policies():
    from pgagent.executor.actions import verify_postcondition
    from pgagent.healer import propose
    from pgagent.schemas import ExecutionResult, Finding

    f_conn = Finding(type=FindingType.CONN_EXHAUSTION, severity="warning", target="pid:801", evidence={"pid": 801})
    a_term = propose(f_conn)
    assert a_term is not None
    assert a_term.action_id == ActionId.TERMINATE_IDLE_CONN
    assert a_term.params == {"pid": 801}

    # No eligible idle victim -> propose returns None so healer escalates
    f_no_victim = Finding(
        type=FindingType.CONN_EXHAUSTION,
        severity="critical",
        target="cluster:connections",
        evidence={"active_conns": 95, "max_conns": 100, "eligible_idle_count": 0},
    )
    assert propose(f_no_victim) is None

    f_run = Finding(type=FindingType.RUNAWAY_QUERY, severity="warning", target="pid:802", evidence={"pid": 802})
    a_cancel = propose(f_run)
    assert a_cancel is not None
    assert a_cancel.action_id == ActionId.CANCEL_BACKEND
    assert a_cancel.params == {"pid": 802}

    ok = ExecutionResult(status="success")
    # TERMINATE_IDLE_CONN: gone -> success; still idle -> failed
    assert verify_postcondition(a_term, {"exists": True, "state": "idle"}, {"exists": False}, ok).status == "success"
    assert (
        verify_postcondition(
            a_term, {"exists": True, "state": "idle"}, {"exists": True, "state": "idle"}, ok
        ).status
        == "failed"
    )

    # CANCEL_BACKEND: connection alive & now idle -> success; still active on same query -> failed
    before_q = {"exists": True, "state": "active", "last_query": "SELECT pg_sleep(300)"}
    assert verify_postcondition(a_cancel, before_q, {"exists": True, "state": "idle", "last_query": "SELECT pg_sleep(300)"}, ok).status == "success"
    assert verify_postcondition(a_cancel, before_q, {"exists": True, "state": "active", "last_query": "SELECT pg_sleep(300)"}, ok).status == "failed"
    assert verify_postcondition(a_cancel, before_q, {"exists": True, "state": "active", "last_query": "SELECT 1"}, ok).status == "success"


# --- Live-lab integration & adversarial tests ---


@pytest.mark.lab
def test_lab_conn_exhaustion_reclaims_allowlisted_idle_and_records_victim(monkeypatch):
    import psycopg

    from conftest import LAB_OWNER_DSN, wait_for
    from pgagent import healer
    from pgagent.audit import store
    from pgagent.schemas import Verdict
    from pgagent.tools.db import ro_conn

    monkeypatch.setattr(settings, "conn_usage_ratio", 0.01)
    monkeypatch.setattr(settings, "idle_conn_seconds", 0)
    monkeypatch.setattr(settings, "killable_idle_apps", ["test_allowlisted_idle"])

    records = []
    monkeypatch.setattr(store, "record", lambda rec, store=None: records.append(rec))

    victim = psycopg.connect(LAB_OWNER_DSN, autocommit=True, application_name="test_allowlisted_idle")
    pid = victim.info.backend_pid
    try:
        victim.execute("SELECT 1")
        with ro_conn() as ro:
            wait_for(
                lambda: (
                    r := ro.execute("SELECT state FROM pg_stat_activity WHERE pid=%s", (pid,)).fetchone()
                ) is not None and r["state"] == "idle",
                "victim idle",
            )
            findings = [f for f in check_sessions(ro) if f.type == FindingType.CONN_EXHAUSTION and f.target == f"pid:{pid}"]
            assert len(findings) == 1
            healer.handle(findings[0], ro)

            assert len(records) == 1
            rec = records[0]
            assert rec.decision.verdict == Verdict.ALLOW
            assert rec.result is not None and rec.result.status == "success"
            # Victim Record captured before termination
            assert rec.before_metrics["exists"] is True
            assert rec.before_metrics["usename"] == "bluebox_owner"
            assert rec.before_metrics["application_name"] == "test_allowlisted_idle"
            assert rec.before_metrics["state"] == "idle"
            assert "locks_held" in rec.before_metrics
            assert "waiter_pids" in rec.before_metrics
            # Session actually terminated
            assert rec.after_metrics["exists"] is False
    finally:
        with contextlib.suppress(Exception):
            victim.close()


@pytest.mark.lab
def test_lab_conn_exhaustion_protects_non_allowlisted_and_escalates(monkeypatch):
    import psycopg

    from conftest import LAB_OWNER_DSN, wait_for
    from pgagent import healer
    from pgagent.audit import store
    from pgagent.executor.actions import execute
    from pgagent.policy import evaluate
    from pgagent.schemas import Finding, ProposedAction, Verdict
    from pgagent.tools.db import ro_conn

    monkeypatch.setattr(settings, "conn_usage_ratio", 0.01)
    monkeypatch.setattr(settings, "idle_conn_seconds", 0)
    monkeypatch.setattr(settings, "killable_idle_apps", ["only_other_app"])

    records = []
    monkeypatch.setattr(store, "record", lambda rec, store=None: records.append(rec))

    protected = psycopg.connect(LAB_OWNER_DSN, autocommit=True, application_name="test_protected_billing")
    pid = protected.info.backend_pid
    try:
        protected.execute("SELECT 1")
        with ro_conn() as ro:
            wait_for(
                lambda: (
                    r := ro.execute("SELECT state FROM pg_stat_activity WHERE pid=%s", (pid,)).fetchone()
                ) is not None and r["state"] == "idle",
                "protected idle",
            )
            conn_findings = [f for f in check_sessions(ro) if f.type == FindingType.CONN_EXHAUSTION]
            assert len(conn_findings) == 1
            assert conn_findings[0].target == "cluster:connections"

            healer.handle(conn_findings[0], ro)
            assert len(records) == 1
            assert records[0].decision.verdict == Verdict.ESCALATE

            # Adversarial direct proposal against non-allowlisted PID is denied at policy & atomic SQL
            adv_f = Finding(type=FindingType.CONN_EXHAUSTION, severity="critical", target=f"pid:{pid}", evidence={"pid": pid})
            adv_a = ProposedAction(
                finding_id=adv_f.id,
                action_id=ActionId.TERMINATE_IDLE_CONN,
                proposed_by="llm",
                params={"pid": pid},
            )
            assert evaluate(adv_a, adv_f, ro, store=_zero_store()).verdict == Verdict.DENY
            res = execute(adv_a)
            assert res.status == "failed"

            # Session is still alive
            assert protected.execute("SELECT 1").fetchone()[0] == 1
    finally:
        protected.close()


@pytest.mark.lab
def test_lab_conn_exhaustion_toctou_recovery(monkeypatch):
    import psycopg

    from conftest import LAB_OWNER_DSN, wait_for
    from pgagent.executor.actions import execute
    from pgagent.policy import evaluate
    from pgagent.schemas import Finding, ProposedAction, Verdict
    from pgagent.tools.db import ro_conn

    monkeypatch.setattr(settings, "conn_usage_ratio", 0.01)
    monkeypatch.setattr(settings, "idle_conn_seconds", 0)
    monkeypatch.setattr(settings, "killable_idle_apps", ["test_toctou_idle"])

    conn = psycopg.connect(LAB_OWNER_DSN, autocommit=False, application_name="test_toctou_idle")
    pid = conn.info.backend_pid
    try:
        conn.commit()  # plain idle
        with ro_conn() as ro:
            wait_for(
                lambda: (
                    r := ro.execute("SELECT state FROM pg_stat_activity WHERE pid=%s", (pid,)).fetchone()
                ) is not None and r["state"] == "idle",
                "session plain idle",
            )
            f = Finding(type=FindingType.CONN_EXHAUSTION, severity="warning", target=f"pid:{pid}", evidence={"pid": pid})
            a = ProposedAction(
                finding_id=f.id,
                action_id=ActionId.TERMINATE_IDLE_CONN,
                proposed_by="rules",
                params={"pid": pid},
            )
            assert evaluate(a, f, ro, store=_zero_store()).verdict == Verdict.ALLOW

            # TOCTOU: session transitions to idle in transaction before execute() runs
            conn.execute("SELECT 1")
            wait_for(
                lambda: (
                    r := ro.execute("SELECT state FROM pg_stat_activity WHERE pid=%s", (pid,)).fetchone()
                ) is not None and r["state"] == "idle in transaction",
                "session idle in transaction",
            )

            res = execute(a)
            assert res.status == "failed"
            # Connection survived
            assert conn.execute("SELECT 1").fetchone()[0] == 1
    finally:
        conn.close()


@pytest.mark.lab
def test_lab_runaway_query_cancels_query_and_leaves_connection_alive(monkeypatch):
    import threading

    import psycopg

    from conftest import LAB_OWNER_DSN, wait_for
    from pgagent import healer
    from pgagent.audit import store
    from pgagent.schemas import Verdict
    from pgagent.tools.db import ro_conn

    monkeypatch.setattr(settings, "runaway_query_seconds", 0)
    records = []
    monkeypatch.setattr(store, "record", lambda rec, store=None: records.append(rec))

    conn = psycopg.connect(LAB_OWNER_DSN, autocommit=True, application_name="test_runaway_q")
    pid = conn.info.backend_pid
    errors: list[Exception] = []

    def runner():
        try:
            conn.execute("SELECT pg_sleep(30)")
        except Exception as e:  # noqa: BLE001
            errors.append(e)

    t = threading.Thread(target=runner, daemon=True)
    t.start()
    try:
        with ro_conn() as ro:
            wait_for(
                lambda: (
                    r := ro.execute("SELECT state, query FROM pg_stat_activity WHERE pid=%s", (pid,)).fetchone()
                ) is not None and r["state"] == "active" and "pg_sleep" in (r["query"] or ""),
                "runaway query active",
            )
            findings = [f for f in check_sessions(ro) if f.type == FindingType.RUNAWAY_QUERY and f.target == f"pid:{pid}"]
            assert len(findings) == 1
            healer.handle(findings[0], ro)

            t.join(timeout=5)
            assert not t.is_alive()
            assert len(errors) == 1
            assert isinstance(errors[0], psycopg.errors.QueryCanceled)

            assert len(records) == 1
            rec = records[0]
            assert rec.decision.verdict == Verdict.ALLOW
            assert rec.result is not None and rec.result.status == "success"
            assert rec.before_metrics["exists"] is True
            assert rec.before_metrics["state"] == "active"
            assert "pg_sleep" in (rec.before_metrics.get("last_query") or "")
            assert rec.after_metrics["exists"] is True
            assert rec.after_metrics["state"] == "idle"

            # Connection itself is still alive and usable
            assert conn.execute("SELECT 42").fetchone()[0] == 42
    finally:
        conn.close()


@pytest.mark.lab
def test_lab_runaway_query_protects_superuser_and_maintenance_regex(monkeypatch):
    import threading

    import psycopg

    from conftest import LAB_PRIMARY_DSN, wait_for
    from pgagent.executor.actions import execute
    from pgagent.policy import evaluate
    from pgagent.schemas import Finding, ProposedAction, Verdict
    from pgagent.tools.db import ro_conn

    monkeypatch.setattr(settings, "runaway_query_seconds", 0)

    su_conn = psycopg.connect(LAB_PRIMARY_DSN, autocommit=True, application_name="test_superuser_q")
    pid = su_conn.info.backend_pid
    su_errors: list[Exception] = []

    def runner():
        try:
            su_conn.execute("SELECT pg_sleep(5)")
        except Exception as e:  # noqa: BLE001
            su_errors.append(e)

    t = threading.Thread(target=runner, daemon=True)
    t.start()
    try:
        with ro_conn() as ro:
            wait_for(
                lambda: (
                    r := ro.execute("SELECT state, query FROM pg_stat_activity WHERE pid=%s", (pid,)).fetchone()
                ) is not None and r["state"] == "active" and "pg_sleep" in (r["query"] or ""),
                "superuser query active",
            )
            # Detector spares superuser
            assert not [f for f in check_sessions(ro) if f.type == FindingType.RUNAWAY_QUERY and f.target == f"pid:{pid}"]

            # Policy engine denies superuser
            f = Finding(type=FindingType.RUNAWAY_QUERY, severity="critical", target=f"pid:{pid}", evidence={"pid": pid})
            a = ProposedAction(
                finding_id=f.id,
                action_id=ActionId.CANCEL_BACKEND,
                proposed_by="llm",
                params={"pid": pid},
            )
            assert evaluate(a, f, ro, store=_zero_store()).verdict == Verdict.DENY

            # Atomic SQL also spares superuser
            res = execute(a)
            assert res.status == "failed"

            # Verify PostgreSQL ARE maintenance regex from catalog matches maintenance commands and not SELECT
            from pgagent.policy.catalog import PG_MAINTENANCE_QUERY_PATTERN

            for q in [
                "VACUUM public.x",
                "/* job */ ANALYZE public.x",
                "-- note\nREINDEX TABLE CONCURRENTLY public.x",
                "COPY public.x TO STDOUT",
            ]:
                assert ro.execute("SELECT %s ~* %s AS m", (q, PG_MAINTENANCE_QUERY_PATTERN)).fetchone()["m"] is True
            assert (
                ro.execute("SELECT %s ~* %s AS m", ("SELECT pg_sleep(30)", PG_MAINTENANCE_QUERY_PATTERN)).fetchone()["m"]
                is False
            )

        t.join(timeout=10)
        assert su_errors == []

        # Superuser is also immune to terminate_idle_conn even if app is in allowlist
        monkeypatch.setattr(settings, "conn_usage_ratio", 0.01)
        monkeypatch.setattr(settings, "idle_conn_seconds", 0)
        monkeypatch.setattr(settings, "killable_idle_apps", ["test_superuser_q"])
        with ro_conn() as ro:
            wait_for(
                lambda: (
                    r := ro.execute("SELECT state FROM pg_stat_activity WHERE pid=%s", (pid,)).fetchone()
                ) is not None and r["state"] == "idle",
                "superuser idle",
            )
            f_su = Finding(type=FindingType.CONN_EXHAUSTION, severity="critical", target=f"pid:{pid}", evidence={"pid": pid})
            a_su = ProposedAction(
                finding_id=f_su.id,
                action_id=ActionId.TERMINATE_IDLE_CONN,
                proposed_by="llm",
                params={"pid": pid},
            )
            assert evaluate(a_su, f_su, ro, store=_zero_store()).verdict == Verdict.DENY
            assert execute(a_su).status == "failed"
            assert su_conn.execute("SELECT 1").fetchone()[0] == 1
    finally:
        su_conn.close()


@pytest.mark.lab
def test_lab_runaway_query_toctou_recovery(monkeypatch):
    import threading

    import psycopg

    from conftest import LAB_OWNER_DSN, wait_for
    from pgagent.executor.actions import execute
    from pgagent.policy import evaluate
    from pgagent.schemas import Finding, ProposedAction, Verdict
    from pgagent.tools.db import ro_conn

    monkeypatch.setattr(settings, "runaway_query_seconds", 0)

    conn = psycopg.connect(LAB_OWNER_DSN, autocommit=True, application_name="test_runaway_toctou")
    pid = conn.info.backend_pid

    def runner():
        conn.execute("SELECT pg_sleep(1.5)")

    t = threading.Thread(target=runner, daemon=True)
    t.start()
    try:
        with ro_conn() as ro:
            wait_for(
                lambda: (
                    r := ro.execute("SELECT state FROM pg_stat_activity WHERE pid=%s", (pid,)).fetchone()
                ) is not None and r["state"] == "active",
                "short query active",
            )
            f = Finding(type=FindingType.RUNAWAY_QUERY, severity="warning", target=f"pid:{pid}", evidence={"pid": pid})
            a = ProposedAction(
                finding_id=f.id,
                action_id=ActionId.CANCEL_BACKEND,
                proposed_by="rules",
                params={"pid": pid},
            )
            assert evaluate(a, f, ro, store=_zero_store()).verdict == Verdict.ALLOW

            # TOCTOU: query finishes and session becomes idle before execute() runs
            t.join(timeout=5)
            wait_for(
                lambda: (
                    r := ro.execute("SELECT state FROM pg_stat_activity WHERE pid=%s", (pid,)).fetchone()
                ) is not None and r["state"] == "idle",
                "session returned to idle",
            )

            res = execute(a)
            assert res.status == "failed"
            assert conn.execute("SELECT 1").fetchone()[0] == 1
    finally:
        conn.close()
