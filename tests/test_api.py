from contextlib import nullcontext
from datetime import UTC, datetime
from uuid import uuid4

import psycopg
import pytest
from fastapi.testclient import TestClient

from pgagent.api import create_app
from pgagent.api.deps import (
    get_healer_runner,
    get_llm_client,
    get_ro_opener,
    get_settings,
    get_store_opener,
)
from pgagent.api.healer_runner import HealerRunner
from pgagent.api.schemas import HealerOnceResponse, HealerStatus
from pgagent.audit import store as audit_store
from pgagent.config import Settings
from pgagent.copilot.client import LLMUnavailableError
from pgagent.healer import CycleResult
from pgagent.rag import retrieve
from pgagent.schemas import (
    ActionId,
    AuditRecord,
    DiagnosisReport,
    ExecutionResult,
    Finding,
    FindingType,
    PolicyDecision,
    ProposedAction,
    RiskTier,
    Verdict,
)

pytestmark = pytest.mark.pure


class _OfflineLLM:
    def complete_json(self, messages, *, temperature=0.3):
        raise LLMUnavailableError("offline")


def _make_client(
    *,
    ro=None,
    store=None,
    llm_client=None,
    cfg: Settings | None = None,
    healer_runner: HealerRunner | None = None,
) -> TestClient:
    app = create_app()
    if ro is not None:
        ro_opener = ro if callable(ro) else (lambda: nullcontext(ro))
        app.dependency_overrides[get_ro_opener] = lambda: ro_opener
    if store is not None:
        store_opener = store if callable(store) else (lambda: nullcontext(store))
        app.dependency_overrides[get_store_opener] = lambda: store_opener
    if llm_client is not None:
        app.dependency_overrides[get_llm_client] = lambda: llm_client
    if cfg is not None:
        app.dependency_overrides[get_settings] = lambda: cfg
    if healer_runner is not None:
        app.dependency_overrides[get_healer_runner] = lambda: healer_runner
    return TestClient(app)


class _FakeCursor:
    def __init__(self, rows):
        self._rows = rows

    def fetchall(self):
        return list(self._rows)

    def fetchone(self):
        return self._rows[0] if self._rows else None


class _FakeStoreConn:
    def __init__(self, handler):
        self._handler = handler
        self.calls: list[tuple[str, tuple]] = []

    def execute(self, sql, params=()):
        self.calls.append((sql, params))
        return _FakeCursor(self._handler(sql, params))


def test_list_recent_records_deserializes_full_audit_records_newest_first():
    f1 = Finding(
        type=FindingType.TABLE_BLOAT,
        severity="warning",
        target="public.orders",
        evidence={"dead_tup": 25_000},
    )
    r1 = AuditRecord(
        ts=datetime(2026, 12, 1, 12, 0, tzinfo=UTC),
        finding=f1,
        action=ProposedAction(
            finding_id=f1.id,
            action_id=ActionId.VACUUM_TABLE,
            params={"schema": "public", "table": "orders"},
            rationale="reclaim dead tuples",
            proposed_by="rules",
        ),
        decision=PolicyDecision(verdict=Verdict.ALLOW, tier=RiskTier.LOW, reasons=["safe"]),
        result=ExecutionResult(status="success", sql_executed="VACUUM public.orders", duration_ms=42),
    )
    f2 = Finding(
        type=FindingType.LOCK_WAIT,
        severity="critical",
        target="pid:4242",
        evidence={"blocker_pid": 4242, "transitive_waiters": 3},
    )
    r2 = AuditRecord(
        ts=datetime(2026, 12, 1, 13, 0, tzinfo=UTC),
        finding=f2,
        action=None,
        decision=PolicyDecision(verdict=Verdict.ESCALATE, tier=RiskTier.HIGH, reasons=["high risk"]),
    )

    captured_limit: list[int] = []

    def handler(sql, params):
        assert "FROM agent.audit" in sql
        assert "ORDER BY ts DESC" in sql
        captured_limit.append(params[0])
        return [
            {"record": r2.model_dump(mode="json")},
            {"record": r1.model_dump_json()},
        ]

    conn = _FakeStoreConn(handler)
    records = audit_store.list_recent_records(store=conn, n=5)

    assert captured_limit == [5]
    assert [r.id for r in records] == [r2.id, r1.id]
    assert all(isinstance(r, AuditRecord) for r in records)
    assert records[0].decision.verdict == Verdict.ESCALATE
    assert records[1].result is not None and records[1].result.status == "success"


def test_health_reports_connectivity_config_summary_and_never_leaks_secrets():
    fake_ro = _FakeStoreConn(lambda sql, params: [{"database": "bluebox", "role": "agent_ro"}])
    fake_store = _FakeStoreConn(lambda sql, params: [{"database": "appdb", "role": "agent_store"}])
    test_settings = Settings(
        _env_file=None,
        ro_dsn="dbname=bluebox user=agent_ro password=super_secret_ro_pw host=localhost",
        store_dsn="postgresql://agent_store:super_secret_store_pw@localhost:5432/appdb",
        openrouter_api_key="sk-or-secret-token-12345",
        llm_model="openrouter/free",
        dry_run=True,
        cooldown_s=90,
        max_actions_per_hour=15,
        copilot_samples=3,
        copilot_confidence_threshold=0.65,
        copilot_rag_top_k=4,
    )

    client = _make_client(ro=fake_ro, store=fake_store, cfg=test_settings)
    resp = client.get("/health")
    assert resp.status_code == 200

    body = resp.json()
    assert body["status"] == "ok"
    assert body["bluebox"] == {"connected": True, "database": "bluebox", "role": "agent_ro", "error": None}
    assert body["appdb"] == {"connected": True, "database": "appdb", "role": "agent_store", "error": None}
    assert body["config"] == {
        "dry_run": True,
        "cooldown_s": 90,
        "max_actions_per_hour": 15,
        "llm_model": "openrouter/free",
        "llm_configured": True,
        "copilot_samples": 3,
        "copilot_confidence_threshold": 0.65,
        "copilot_rag_top_k": 4,
    }

    raw_text = resp.text
    for secret in ("super_secret_ro_pw", "super_secret_store_pw", "sk-or-secret-token-12345"):
        assert secret not in raw_text


def test_health_reports_degraded_when_target_or_store_unreachable():
    def _failing_ro():
        raise psycopg.OperationalError("connection refused to bluebox")

    fake_store = _FakeStoreConn(lambda sql, params: [{"database": "appdb", "role": "agent_store"}])
    kw_settings = Settings(
        _env_file=None,
        ro_dsn="dbname=bluebox user=agent_ro password=hidden_kw_pw host=localhost",
    )

    client = _make_client(ro=_failing_ro, store=fake_store, cfg=kw_settings)
    resp = client.get("/health")
    assert resp.status_code == 200

    body = resp.json()
    assert body["status"] == "degraded"
    assert body["bluebox"]["connected"] is False
    assert body["bluebox"]["database"] == "bluebox"
    assert body["bluebox"]["role"] == "agent_ro"
    assert "connection refused" in (body["bluebox"]["error"] or "")
    assert "hidden_kw_pw" not in resp.text
    assert body["appdb"]["connected"] is True
    assert body["appdb"]["error"] is None


def test_audit_returns_validated_audit_records_and_enforces_limit():
    finding = Finding(
        type=FindingType.STALE_STATS,
        severity="info",
        target="public.rentals",
        evidence={"mod_since_analyze": 5000},
    )
    rec = AuditRecord(
        finding=finding,
        action=ProposedAction(
            finding_id=finding.id,
            action_id=ActionId.ANALYZE_TABLE,
            params={"schema": "public", "table": "rentals"},
            rationale="refresh planner stats",
            proposed_by="rules",
        ),
        decision=PolicyDecision(verdict=Verdict.ALLOW, tier=RiskTier.LOW, reasons=["low risk"]),
        result=ExecutionResult(status="success", sql_executed="ANALYZE public.rentals", duration_ms=11),
    )

    seen_limits: list[int] = []

    def handler(sql, params):
        assert "FROM agent.audit" in sql
        seen_limits.append(params[0])
        return [{"record": rec.model_dump(mode="json")}]

    fake_store = _FakeStoreConn(handler)
    client = _make_client(store=fake_store)

    # Default limit=20
    resp = client.get("/audit")
    assert resp.status_code == 200
    items = resp.json()
    assert len(items) == 1
    parsed = AuditRecord.model_validate(items[0])
    assert parsed.id == rec.id
    assert parsed.finding.target == "public.rentals"
    assert seen_limits == [20]

    # Custom limit
    resp_custom = client.get("/audit?limit=7")
    assert resp_custom.status_code == 200
    assert seen_limits == [20, 7]

    # Out-of-bounds limit rejected
    assert client.get("/audit?limit=0").status_code == 422
    assert client.get("/audit?limit=500").status_code == 422

    # Store failure returns 503
    def _failing_store():
        raise psycopg.OperationalError("appdb unavailable")

    err_client = _make_client(store=_failing_store)
    err_resp = err_client.get("/audit")
    assert err_resp.status_code == 503
    assert "appdb unavailable" in err_resp.json()["detail"]


class _FakeBlueboxRO:
    """In-memory read-only bluebox stub that asserts no write SQL is executed."""

    def __init__(
        self,
        *,
        sequences=None,
        prepared_xacts=None,
        replication_slots=None,
        lock_rows=None,
        activity_rows=None,
        table_rows=None,
    ):
        self.sequences = sequences if sequences is not None else []
        self.prepared_xacts = prepared_xacts if prepared_xacts is not None else []
        self.replication_slots = replication_slots if replication_slots is not None else []
        self.lock_rows = lock_rows if lock_rows is not None else []
        self.activity_rows = activity_rows if activity_rows is not None else []
        self.table_rows = table_rows if table_rows is not None else []
        self.executed_sql: list[str] = []

    def execute(self, sql, params=()):
        upper = sql.strip().upper()
        for forbidden in ("INSERT ", "UPDATE ", "DELETE ", "DROP ", "ALTER ", "TRUNCATE ", "VACUUM "):
            assert not upper.startswith(forbidden), f"Read-only bluebox received write SQL: {sql}"
        self.executed_sql.append(sql)
        if "FROM pg_locks" in sql or "LEFT JOIN pg_locks" in sql:
            return _FakeCursor(self.lock_rows)
        if "FROM pg_stat_user_tables" in sql:
            return _FakeCursor(self.table_rows)
        if "FROM pg_index" in sql:
            return _FakeCursor([])
        if "max_connections" in sql:
            return _FakeCursor([{"active_conns": 10, "max_conns": 100}])
        if "FROM pg_stat_activity" in sql:
            return _FakeCursor(self.activity_rows)
        if "FROM pg_stat_replication" in sql:
            return _FakeCursor([])
        if "FROM pg_replication_slots" in sql:
            return _FakeCursor(self.replication_slots)
        if "FROM pg_prepared_xacts" in sql:
            return _FakeCursor(self.prepared_xacts)
        if "FROM pg_sequences" in sql:
            return _FakeCursor(self.sequences)
        if "FROM pg_stat_database" in sql:
            return _FakeCursor([{"datname": "bluebox", "deadlocks": 0, "stats_reset": None}])
        if "FROM pg_stat_statements" in sql:
            return _FakeCursor([])
        return _FakeCursor([{"ok": 1}])


def test_escalations_enriches_records_with_single_live_bluebox_check():
    esc_active_id = uuid4()
    esc_shifted_id = uuid4()
    esc_resolved_id = uuid4()
    now = datetime(2026, 12, 1, 15, 0, tzinfo=UTC)

    escalation_rows = [
        {
            "audit_id": uuid4(),
            "finding_id": str(esc_active_id),
            "ts": now,
            "finding_type": "sequence_exhaustion",
            "severity": "critical",
            "target": "public.orders_id_seq",
            "action_id": None,
            "tier": "high",
            "reasons": ["high-risk finding requires DBA"],
            "evidence": {"last_value": 1_800_000_000, "max_value": 2_147_483_647},
        },
        {
            "audit_id": uuid4(),
            "finding_id": str(esc_shifted_id),
            "ts": now,
            "finding_type": "prepared_xact",
            "severity": "warning",
            "target": "prepared_xact:old_gid",
            "action_id": None,
            "tier": "high",
            "reasons": ["orphaned 2PC transaction"],
            "evidence": {"gid": "old_gid", "age_s": 400.0},
        },
        {
            "audit_id": uuid4(),
            "finding_id": str(esc_resolved_id),
            "ts": now,
            "finding_type": "inactive_replication_slot",
            "severity": "critical",
            "target": "slot:stale_sub",
            "action_id": None,
            "tier": "high",
            "reasons": ["inactive slot retaining WAL"],
            "evidence": {"slot_name": "stale_sub", "retained_wal_bytes": 500_000_000},
        },
    ]

    store_queries: list[tuple[str, tuple]] = []

    def store_handler(sql, params):
        store_queries.append((sql, params))
        if "WHERE a.verdict = 'escalate'" in sql:
            return escalation_rows
        return []

    fake_store = _FakeStoreConn(store_handler)
    fake_ro = _FakeBlueboxRO(
        sequences=[
            {
                "schemaname": "public",
                "sequencename": "orders_id_seq",
                "data_type": "integer",
                "start_value": 1,
                "min_value": 1,
                "max_value": 2_147_483_647,
                "increment_by": 1,
                "cycle": False,
                "last_value": 1_950_000_000,
            }
        ],
        prepared_xacts=[
            {
                "gid": "new_gid",
                "owner": "bluebox_app",
                "database": "bluebox",
                "age_s": 510.0,
            }
        ],
    )

    client = _make_client(ro=fake_ro, store=fake_store)

    resp = client.get("/escalations?limit=10")
    assert resp.status_code == 200
    items = resp.json()
    assert len(items) == 3

    by_finding = {item["finding_id"]: item for item in items}

    active_item = by_finding[str(esc_active_id)]
    assert active_item["still_active"] is True
    assert active_item["live_status"] == "still_active"
    assert active_item["live_evidence"]["last_value"] == 1_950_000_000
    assert active_item["active_targets"] == ["public.orders_id_seq"]

    shifted_item = by_finding[str(esc_shifted_id)]
    assert shifted_item["still_active"] is False
    assert shifted_item["live_status"] == "shifted_target"
    assert shifted_item["live_evidence"] is None
    assert shifted_item["active_targets"] == ["prepared_xact:new_gid"]

    resolved_item = by_finding[str(esc_resolved_id)]
    assert resolved_item["still_active"] is False
    assert resolved_item["live_status"] == "shifted_or_resolved"
    assert resolved_item["live_evidence"] is None
    assert resolved_item["active_targets"] == []

    # Live bluebox checks must execute once per request (no N+1 per escalation row)
    seq_queries = [s for s in fake_ro.executed_sql if "FROM pg_sequences" in s]
    assert len(seq_queries) == 1

    # open_only=false omits the NOT EXISTS resolved-incident filter
    resp_all = client.get("/escalations?limit=5&open_only=false")
    assert resp_all.status_code == 200
    assert "NOT EXISTS" in store_queries[0][0]
    assert "NOT EXISTS" not in store_queries[1][0]
    assert store_queries[1][1] == (5,)

    assert client.get("/escalations?limit=0").status_code == 422


def test_diagnose_by_finding_id_and_question_and_error_handling():
    finding = Finding(
        type=FindingType.LOCK_WAIT,
        severity="critical",
        target="pid:100",
        evidence={"blocker_pid": 100, "direct_waiters": 1, "transitive_waiters": 1, "max_wait_s": 18.0},
    )
    audit_rec = AuditRecord(
        finding=finding,
        action=None,
        decision=PolicyDecision(verdict=Verdict.ESCALATE, tier=RiskTier.HIGH, reasons=["high risk lock chain"]),
    )

    persisted_diagnoses: list[tuple] = []
    kb_id = uuid4()

    def store_handler(sql, params):
        if "FROM agent.audit" in sql:
            if str(params[0]) == str(finding.id):
                return [{"record": audit_rec.model_dump(mode="json")}]
            return []
        if "FROM agent.kb_chunks" in sql:
            return [
                {
                    "id": kb_id,
                    "source_type": "runbook",
                    "title": "Lock Wait Queue Triage",
                    "content": "Inspect root blocker PID in pg_locks and pg_stat_activity before terminating.",
                    "topic_tags": ["lock_wait"],
                    "pg_version": "17",
                    "metadata": {},
                    "score": 0.91,
                }
            ]
        if "FROM agent.incidents" in sql:
            return []
        if "INSERT INTO agent.diagnoses" in sql:
            persisted_diagnoses.append(params)
            return []
        return []

    fake_store = _FakeStoreConn(store_handler)
    fake_ro = _FakeBlueboxRO(
        lock_rows=[
            {
                "pid": 100,
                "usename": "app_user",
                "application_name": "billing_worker",
                "state": "idle in transaction",
                "wait_event_type": None,
                "wait_event": None,
                "xact_age_s": 40.0,
                "query_age_s": 40.0,
                "query": "UPDATE public.orders SET status = 'paid' WHERE id = 1",
                "blocked_by": [],
                "locktype": "relation",
                "mode": "RowExclusiveLock",
                "granted": True,
                "relation": "public.orders",
            },
            {
                "pid": 101,
                "usename": "app_user",
                "application_name": "migrations",
                "state": "active",
                "wait_event_type": "Lock",
                "wait_event": "relation",
                "xact_age_s": 18.0,
                "query_age_s": 18.0,
                "query": "ALTER TABLE public.orders ADD COLUMN notes text",
                "blocked_by": [100],
                "locktype": "relation",
                "mode": "AccessExclusiveLock",
                "granted": False,
                "relation": "public.orders",
            },
        ],
        activity_rows=[
            {
                "pid": 100,
                "usename": "app_user",
                "application_name": "billing_worker",
                "state": "idle in transaction",
                "wait_event_type": None,
                "wait_event": None,
                "is_superuser": False,
                "xact_age_s": 40.0,
                "state_age_s": 40.0,
                "query_age_s": 40.0,
                "blocked_by": [],
                "query": "UPDATE public.orders SET status = 'paid' WHERE id = 1",
            },
            {
                "pid": 101,
                "usename": "app_user",
                "application_name": "migrations",
                "state": "active",
                "wait_event_type": "Lock",
                "wait_event": "relation",
                "is_superuser": False,
                "xact_age_s": 18.0,
                "state_age_s": 18.0,
                "query_age_s": 18.0,
                "blocked_by": [100],
                "query": "ALTER TABLE public.orders ADD COLUMN notes text",
            },
        ],
    )

    class _AgreeingLLM:
        def complete_json(self, messages, *, temperature=0.3):
            if "Critic" in messages[0]["content"]:
                return {"passed": True, "reasons": []}
            return {
                "root_cause_category": "lock_wait",
                "root_cause": "PID 100 (billing_worker) holds RowExclusiveLock on public.orders, blocking PID 101.",
                "evidence": [
                    "pid:100 holds RowExclusiveLock on public.orders",
                    "pid:101 waits on AccessExclusiveLock behind pid:100",
                ],
                "recommended_steps": [
                    "Confirm with billing team before running `SELECT pg_terminate_backend(100);`"
                ],
                "confidence": 0.9,
            }

    client = _make_client(ro=fake_ro, store=fake_store, llm_client=_AgreeingLLM())

    # 1. Diagnose by finding_id
    resp = client.post("/diagnose", json={"finding_id": str(finding.id)})
    assert resp.status_code == 200
    report = DiagnosisReport.model_validate(resp.json())
    assert report.fallback_used is False
    assert report.critic_passed is True
    assert report.samples_agreeing == 3
    assert report.root_cause is not None and "100" in report.root_cause
    assert len(persisted_diagnoses) == 1

    # 2. Unknown finding_id -> 404
    missing_resp = client.post("/diagnose", json={"finding_id": str(uuid4())})
    assert missing_resp.status_code == 404

    # 3. Diagnose by question with offline LLM -> graceful deterministic fallback DiagnosisReport
    offline_client = _make_client(ro=fake_ro, store=fake_store, llm_client=_OfflineLLM())
    q_resp = offline_client.post(
        "/diagnose",
        json={"question": "Why are queries blocked on public.orders?", "samples": 2},
    )
    assert q_resp.status_code == 200
    fb_report = DiagnosisReport.model_validate(q_resp.json())
    assert fb_report.fallback_used is True
    assert fb_report.root_cause is None
    assert fb_report.samples_total == 2
    assert any("Lock Wait Queue Triage" in s for s in fb_report.recommended_steps)

    # 4. Strict validation errors -> 422
    assert client.post("/diagnose", json={}).status_code == 422
    assert client.post("/diagnose", json={"question": "   "}).status_code == 422
    assert client.post("/diagnose", json={"question": "ok", "unknown_field": True}).status_code == 422


def test_confirm_incident_persists_resolved_and_false_positive_and_roundtrips_to_retrieve_and_diagnose():
    import json

    escalated_finding = Finding(
        type=FindingType.PREPARED_XACT,
        severity="critical",
        target="prepared_xact:xa_orphan_77",
        evidence={"gid": "xa_orphan_77", "age_s": 900.0},
    )
    audit_rec = AuditRecord(
        finding=escalated_finding,
        action=None,
        decision=PolicyDecision(
            verdict=Verdict.ESCALATE,
            tier=RiskTier.HIGH,
            reasons=["orphaned prepared transaction pinning OldestXmin"],
        ),
    )

    stored_incidents: list[dict] = []

    def store_handler(sql, params):
        if "INSERT INTO agent.incidents" in sql:
            stored_incidents.append(
                {
                    "id": params[0],
                    "finding_id": params[1],
                    "finding_type": params[2],
                    "target": params[3],
                    "title": params[4],
                    "diagnosis_summary": params[5],
                    "remediation": params[6],
                    "outcome": params[7],
                    "confirmed": params[8],
                    "confirmed_by": params[9],
                    "confirmed_at": params[10],
                    "topic_tags": params[11],
                    "pg_version": params[12],
                    "metadata": json.loads(params[13]),
                    "embedding": params[14],
                    "score": 0.96,
                }
            )
            return []
        if "FROM agent.audit" in sql:
            if str(params[0]) == str(escalated_finding.id):
                return [{"record": audit_rec.model_dump(mode="json")}]
            return []
        if "FROM agent.kb_chunks" in sql:
            return []
        if "FROM agent.incidents" in sql:
            return [r for r in stored_incidents if r["confirmed"] is True and r["outcome"] and r["confirmed_by"]]
        if "INSERT INTO agent.diagnoses" in sql:
            return []
        return []

    fake_store = _FakeStoreConn(store_handler)
    fake_ro = _FakeBlueboxRO()
    client = _make_client(ro=fake_ro, store=fake_store, llm_client=_OfflineLLM())

    # 1. Confirm resolved incident (auto-resolving finding_type & target from finding_id)
    resp_resolved = client.post(
        "/incidents/confirm",
        json={
            "finding_id": str(escalated_finding.id),
            "title": "Orphaned XA transaction xa_orphan_77 rolled back",
            "diagnosis_summary": "XA transaction xa_orphan_77 stayed prepared for 15 minutes pinning OldestXmin.",
            "remediation": "Confirmed abort with payments coordinator and ran ROLLBACK PREPARED 'xa_orphan_77'.",
            "outcome": "resolved",
            "confirmed_by": "dba_oncall",
        },
    )
    assert resp_resolved.status_code == 201
    body = resp_resolved.json()
    assert body["confirmed"] is True
    assert body["outcome"] == "resolved"
    assert body["confirmed_by"] == "dba_oncall"
    assert body["finding_id"] == str(escalated_finding.id)
    assert body["finding_type"] == "prepared_xact"
    assert body["target"] == "prepared_xact:xa_orphan_77"
    assert len(stored_incidents) == 1
    assert stored_incidents[0]["embedding"].startswith("[")

    # Subsequent retrieve() returns the confirmed incident as untrusted Incident Memory
    chunks = retrieve("orphaned prepared transaction xa_orphan_77", k=5, store=fake_store)
    assert len(chunks) == 1
    assert chunks[0].id == body["id"]
    assert chunks[0].source_type == "incident_memory"
    assert chunks[0].metadata["outcome"] == "resolved"
    assert chunks[0].untrusted is True

    # Subsequent POST /diagnose cites the confirmed Incident Memory
    diag_resp = client.post("/diagnose", json={"question": "How did we fix xa_orphan_77?"})
    assert diag_resp.status_code == 200
    diag = DiagnosisReport.model_validate(diag_resp.json())
    assert any("Orphaned XA transaction xa_orphan_77 rolled back" in s for s in diag.recommended_steps)

    # 2. Confirm a false_positive incident with explicit finding_type & target
    resp_fp = client.post(
        "/incidents/confirm",
        json={
            "finding_type": "index_waste",
            "target": "public.idx_quarterly_audit",
            "title": "Quarterly reporting index is intentionally low-scan",
            "diagnosis_summary": "Index only used during quarter-end batch jobs.",
            "remediation": "Keep index; do not drop.",
            "outcome": "false_positive",
            "confirmed_by": "dba_lead",
        },
    )
    assert resp_fp.status_code == 201
    fp_body = resp_fp.json()
    assert fp_body["outcome"] == "false_positive"
    assert fp_body["confirmed"] is True
    assert stored_incidents[1]["outcome"] == "false_positive"

    # 3. Unknown finding_id -> 404 (both when finding_type/target omitted and when explicitly supplied)
    missing_resp = client.post(
        "/incidents/confirm",
        json={
            "finding_id": str(uuid4()),
            "title": "Missing finding",
            "diagnosis_summary": "Summary",
            "remediation": "Action",
            "outcome": "resolved",
            "confirmed_by": "dba_oncall",
        },
    )
    assert missing_resp.status_code == 404

    missing_with_explicit = client.post(
        "/incidents/confirm",
        json={
            "finding_id": str(uuid4()),
            "finding_type": "prepared_xact",
            "target": "prepared_xact:ghost",
            "title": "Orphaned finding_id must fail",
            "diagnosis_summary": "Summary",
            "remediation": "Action",
            "outcome": "resolved",
            "confirmed_by": "dba_oncall",
        },
    )
    assert missing_with_explicit.status_code == 404
    assert len(stored_incidents) == 2

    # 4. Strict validation errors -> 422
    base_payload = {
        "finding_type": "lock_wait",
        "target": "pid:100",
        "title": "Lock cleared",
        "diagnosis_summary": "Idle txn",
        "remediation": "Terminated pid",
        "outcome": "resolved",
        "confirmed_by": "dba_oncall",
    }
    assert client.post("/incidents/confirm", json={**base_payload, "outcome": "invalid_outcome"}).status_code == 422
    assert client.post("/incidents/confirm", json={k: v for k, v in base_payload.items() if k != "outcome"}).status_code == 422
    assert client.post("/incidents/confirm", json={**base_payload, "confirmed_by": "   "}).status_code == 422
    assert client.post("/incidents/confirm", json={**base_payload, "extra_field": 123}).status_code == 422
    assert client.post(
        "/incidents/confirm",
        json={k: v for k, v in base_payload.items() if k not in ("finding_type", "target")},
    ).status_code == 422


def test_checks_returns_validated_findings_readonly_and_handles_db_errors():
    fake_ro = _FakeBlueboxRO(
        sequences=[
            {
                "schemaname": "public",
                "sequencename": "orders_id_seq",
                "data_type": "integer",
                "start_value": 1,
                "min_value": 1,
                "max_value": 2_147_483_647,
                "increment_by": 1,
                "cycle": False,
                "last_value": 1_900_000_000,
            }
        ],
        prepared_xacts=[
            {
                "gid": "orphan_xa_1",
                "owner": "bluebox_app",
                "database": "bluebox",
                "age_s": 420.0,
            }
        ],
    )
    client = _make_client(ro=fake_ro)

    resp = client.get("/checks")
    assert resp.status_code == 200
    findings = [Finding.model_validate(item) for item in resp.json()]
    # Findings are sorted by severity: critical before warning before info
    severities = [f.severity for f in findings]
    order = {"critical": 0, "warning": 1, "info": 2}
    assert severities == sorted(severities, key=lambda s: order[s])
    by_type = {f.type: f for f in findings}
    assert FindingType.SEQUENCE_EXHAUSTION in by_type
    assert by_type[FindingType.SEQUENCE_EXHAUSTION].target == "public.orders_id_seq"
    assert FindingType.PREPARED_XACT in by_type
    assert by_type[FindingType.PREPARED_XACT].target == "prepared_xact:orphan_xa_1"

    def _failing_ro():
        raise psycopg.OperationalError("bluebox unreachable")

    err_client = _make_client(ro=_failing_ro)
    err_resp = err_client.get("/checks")
    assert err_resp.status_code == 503
    assert "bluebox unreachable" in err_resp.json()["detail"]


def test_healer_once_runs_serialized_cycle_validates_strictly_and_handles_db_errors():
    cfg = Settings(_env_file=None, dry_run=False)
    finding = Finding(
        type=FindingType.STALE_STATS,
        severity="info",
        target="public.rentals",
        evidence={"mod_since_analyze": 4000},
    )
    rec = AuditRecord(
        finding=finding,
        action=ProposedAction(
            finding_id=finding.id,
            action_id=ActionId.ANALYZE_TABLE,
            params={"schema_name": "public", "table": "rentals"},
            rationale="stale stats",
            proposed_by="rules",
        ),
        decision=PolicyDecision(verdict=Verdict.ALLOW, tier=RiskTier.LOW, reasons=["safe"]),
        result=ExecutionResult(status="skipped", sql_executed="ANALYZE public.rentals"),
    )
    observed_dry_runs: list[bool] = []

    def cycle_fn() -> CycleResult:
        observed_dry_runs.append(cfg.dry_run)
        print("[cycle] 1 finding(s)")
        print("[allow] analyze_table public.rentals -> skipped")
        return CycleResult(findings_count=1, records=[rec])

    runner = HealerRunner(cycle_fn=cycle_fn, settings_obj=cfg)
    client = _make_client(healer_runner=runner)

    # 1. Explicit dry_run=true
    resp = client.post("/healer/once", json={"dry_run": True})
    assert resp.status_code == 200
    parsed = HealerOnceResponse.model_validate(resp.json())
    assert parsed.findings_count == 1
    assert [r.id for r in parsed.records] == [rec.id]
    assert [entry.line for entry in parsed.logs] == [
        "[cycle] 1 finding(s)",
        "[allow] analyze_table public.rentals -> skipped",
    ]
    assert observed_dry_runs == [True]
    assert cfg.dry_run is False

    # 2. Empty body defaults to dry_run=False
    resp_default = client.post("/healer/once")
    assert resp_default.status_code == 200
    assert observed_dry_runs == [True, False]

    # 3. Extra unknown fields rejected with 422
    assert client.post("/healer/once", json={"dry_run": True, "bogus": 1}).status_code == 422

    # 4. psycopg.Error during cycle returns 503
    def failing_cycle() -> CycleResult:
        raise psycopg.OperationalError("bluebox connection refused")

    err_runner = HealerRunner(cycle_fn=failing_cycle, settings_obj=cfg)
    err_client = _make_client(healer_runner=err_runner)
    err_resp = err_client.post("/healer/once", json={"dry_run": True})
    assert err_resp.status_code == 503
    assert "bluebox connection refused" in err_resp.json()["detail"]


def test_healer_start_stop_status_and_lifespan_shutdown():
    cfg = Settings(_env_file=None, dry_run=False)
    runner = HealerRunner(
        cycle_fn=lambda: (print("[cycle] 0 finding(s)"), CycleResult(findings_count=0, records=[]))[1],
        settings_obj=cfg,
    )
    app = create_app()
    app.state.healer_runner = runner

    with TestClient(app) as client:
        # 1. Idle status before start
        idle_resp = client.get("/healer/status")
        assert idle_resp.status_code == 200
        idle = HealerStatus.model_validate(idle_resp.json())
        assert idle.running is False
        assert idle.every_s is None
        assert idle.dry_run is False
        assert idle.last_run_at is None
        assert idle.next_run_at is None
        assert idle.last_error is None
        assert idle.recent_logs == []

        # 2. Validation: every_s < 5 and unknown fields rejected with 422
        assert client.post("/healer/start", json={"every_s": 4}).status_code == 422
        assert client.post("/healer/start", json={"every_s": 30, "extra": True}).status_code == 422

        # 3. Start with custom interval and dry_run=True
        start_resp = client.post("/healer/start", json={"every_s": 25, "dry_run": True})
        assert start_resp.status_code == 200
        started = HealerStatus.model_validate(start_resp.json())
        assert started.running is True
        assert started.every_s == 25
        assert started.dry_run is True
        assert started.next_run_at is not None

        # 4. Run once and confirm recent_logs and last_run_at show up in GET /healer/status
        assert client.post("/healer/once", json={"dry_run": True}).status_code == 200
        status_resp = client.get("/healer/status")
        assert status_resp.status_code == 200
        status = HealerStatus.model_validate(status_resp.json())
        assert status.running is True
        assert status.last_run_at is not None
        assert [e.line for e in status.recent_logs] == ["[cycle] 0 finding(s)"]

        # 5. Update schedule with default body (every_s=30, dry_run=False)
        upd_resp = client.post("/healer/start")
        assert upd_resp.status_code == 200
        updated = HealerStatus.model_validate(upd_resp.json())
        assert updated.running is True
        assert updated.every_s == 30
        assert updated.dry_run is False

        # 6. Stop cleanly
        stop_resp = client.post("/healer/stop")
        assert stop_resp.status_code == 200
        stopped = HealerStatus.model_validate(stop_resp.json())
        assert stopped.running is False
        assert stopped.next_run_at is None

        # 7. Start again, then exit TestClient context to verify FastAPI lifespan shuts down scheduler
        assert client.post("/healer/start", json={"every_s": 15, "dry_run": True}).status_code == 200
        assert runner.status().running is True

    # Lifespan exit must have cleanly stopped the BackgroundScheduler
    after_exit = runner.status()
    assert after_exit.running is False
    assert after_exit.next_run_at is None


def test_list_recent_records_applies_optional_sql_filters_and_orders_newest_first():
    finding = Finding(
        type=FindingType.TABLE_BLOAT,
        severity="warning",
        target="public.orders",
        evidence={"dead_tup": 15_000},
    )
    rec = AuditRecord(
        finding=finding,
        action=ProposedAction(
            finding_id=finding.id,
            action_id=ActionId.VACUUM_TABLE,
            params={"schema_name": "public", "table": "orders"},
            rationale="reclaim dead tuples",
            proposed_by="rules",
        ),
        decision=PolicyDecision(verdict=Verdict.ALLOW, tier=RiskTier.LOW, reasons=["safe"]),
        result=ExecutionResult(status="success", sql_executed="VACUUM public.orders", duration_ms=19),
    )

    captured: list[tuple[str, tuple]] = []

    def handler(sql, params):
        captured.append((sql, params))
        return [{"record": rec.model_dump(mode="json")}]

    conn = _FakeStoreConn(handler)

    # Single filter
    res_single = audit_store.list_recent_records(store=conn, n=10, verdict=Verdict.ALLOW)
    assert [r.id for r in res_single] == [rec.id]
    sql_single, params_single = captured[-1]
    assert "WHERE verdict = %s" in sql_single
    assert "ORDER BY ts DESC LIMIT %s" in sql_single
    assert params_single == ("allow", 10)

    # Combined filters
    res_combo = audit_store.list_recent_records(
        store=conn,
        n=5,
        verdict="allow",
        tier=RiskTier.LOW,
        finding_type=FindingType.TABLE_BLOAT,
        status="success",
    )
    assert [r.id for r in res_combo] == [rec.id]
    sql_combo, params_combo = captured[-1]
    assert "verdict = %s" in sql_combo
    assert "tier = %s" in sql_combo
    assert "finding_type = %s" in sql_combo
    assert "status = %s" in sql_combo
    assert "ORDER BY ts DESC LIMIT %s" in sql_combo
    assert params_combo == ("allow", "low", "table_bloat", "success", 5)

    # Invalid status rejected symmetrically with enum filters
    with pytest.raises(ValueError):
        audit_store.list_recent_records(store=conn, n=5, status="invalid_status")


def test_audit_endpoint_forwards_filters_and_rejects_invalid_values():
    finding = Finding(
        type=FindingType.LOCK_WAIT,
        severity="critical",
        target="pid:999",
        evidence={"blocker_pid": 999},
    )
    rec = AuditRecord(
        finding=finding,
        action=None,
        decision=PolicyDecision(verdict=Verdict.ESCALATE, tier=RiskTier.HIGH, reasons=["high risk"]),
    )

    captured: list[tuple[str, tuple]] = []

    def handler(sql, params):
        captured.append((sql, params))
        return [{"record": rec.model_dump(mode="json")}]

    client = _make_client(store=_FakeStoreConn(handler))

    resp = client.get(
        "/audit?limit=15&verdict=escalate&tier=high&finding_type=lock_wait&status=skipped"
    )
    assert resp.status_code == 200
    items = [AuditRecord.model_validate(x) for x in resp.json()]
    assert [x.id for x in items] == [rec.id]
    sql, params = captured[-1]
    assert "WHERE" in sql
    assert params == ("escalate", "high", "lock_wait", "skipped", 15)

    # Partial filter combination
    resp_partial = client.get("/audit?verdict=deny&status=failed")
    assert resp_partial.status_code == 200
    assert captured[-1][1] == ("deny", "failed", 20)

    # Invalid filter values rejected with 422
    assert client.get("/audit?verdict=unknown").status_code == 422
    assert client.get("/audit?tier=critical").status_code == 422
    assert client.get("/audit?finding_type=not_a_finding").status_code == 422
    assert client.get("/audit?status=pending").status_code == 422


def test_seed_kb_endpoint_seeds_curated_runbooks_and_handles_store_error():
    from pgagent.rag import load_curated_runbooks

    upserted_keys: list[str] = []

    def handler(sql, params):
        assert "INSERT INTO agent.kb_chunks" in sql
        assert "ON CONFLICT (source_key) DO UPDATE" in sql
        upserted_keys.append(params[1])
        return []

    fake_store = _FakeStoreConn(handler)
    client = _make_client(store=fake_store)

    resp = client.post("/seed-kb")
    assert resp.status_code == 200
    expected_count = len(load_curated_runbooks())
    assert resp.json() == {"seeded_chunks": expected_count}
    assert len(upserted_keys) == expected_count

    # Second call is idempotent and returns the same seeded count
    resp2 = client.post("/seed-kb")
    assert resp2.status_code == 200
    assert resp2.json() == {"seeded_chunks": expected_count}

    # Store failure returns 503
    def _failing_store():
        raise psycopg.OperationalError("appdb unavailable during seed-kb")

    err_client = _make_client(store=_failing_store)
    err_resp = err_client.post("/seed-kb")
    assert err_resp.status_code == 503
    assert "appdb unavailable" in err_resp.json()["detail"]


def test_reset_autovacuum_validates_target_scopes_dry_run_and_returns_audit_record(monkeypatch):
    from pgagent import healer
    from pgagent.config import settings as global_settings

    monkeypatch.setattr(global_settings, "dry_run", False)
    monkeypatch.setattr(healer.time, "sleep", lambda _s: None)

    observed_calls: list[tuple[bool | None, bool]] = []
    recorded_audits: list[tuple[str, tuple]] = []

    def fake_execute(action, *, dry_run=None):
        effective = global_settings.dry_run or bool(dry_run)
        observed_calls.append((dry_run, global_settings.dry_run))
        if effective:
            return ExecutionResult(
                status="skipped",
                sql_executed="SELECT public.agent_reset_autovacuum('bluebox', 'rental')",
            )
        return ExecutionResult(
            status="success",
            sql_executed="SELECT public.agent_reset_autovacuum('bluebox', 'rental')",
            duration_ms=7,
        )

    monkeypatch.setattr(healer, "execute", fake_execute)

    def ro_handler(sql, params):
        if "pg_class" in sql and "pg_namespace" in sql:
            return [{"relkind": "r", "bytes": 100_000, "xid_age": 1000}]
        if "FROM pg_stat_user_tables" in sql:
            return [{"live": 1000, "dead": 10, "mod_since_analyze": 0, "reloptions": None}]
        return []

    def store_handler(sql, params):
        if "INSERT INTO agent.audit" in sql:
            recorded_audits.append((sql, params))
            return []
        if "count(*)" in sql:
            return [{"n": 0}]
        return []

    client = _make_client(ro=_FakeStoreConn(ro_handler), store=_FakeStoreConn(store_handler))

    # 1. Request-scoped dry_run=True runs skipped without mutating global settings.dry_run
    resp_dry = client.post(
        "/reset-autovacuum",
        json={"target": "bluebox.rental", "dry_run": True},
    )
    assert resp_dry.status_code == 200
    rec_dry = AuditRecord.model_validate(resp_dry.json())
    assert rec_dry.action is not None
    assert rec_dry.action.action_id == ActionId.RESET_AUTOVACUUM
    assert rec_dry.decision.verdict == Verdict.ALLOW
    assert rec_dry.result is not None and rec_dry.result.status == "skipped"
    assert observed_calls == [(True, False)]
    assert global_settings.dry_run is False

    # 2. Request with dry_run=False executes live when global settings.dry_run=False
    resp_live = client.post(
        "/reset-autovacuum",
        json={"target": "bluebox.rental", "dry_run": False},
    )
    assert resp_live.status_code == 200
    rec_live = AuditRecord.model_validate(resp_live.json())
    assert rec_live.result is not None and rec_live.result.status == "success"
    assert observed_calls == [(True, False), (False, False)]

    # 3. Additive safety: global DRY_RUN=true cannot be disabled by dry_run=false over HTTP
    monkeypatch.setattr(global_settings, "dry_run", True)
    resp_global_dry = client.post(
        "/reset-autovacuum",
        json={"target": "bluebox.rental", "dry_run": False},
    )
    assert resp_global_dry.status_code == 200
    rec_global_dry = AuditRecord.model_validate(resp_global_dry.json())
    assert rec_global_dry.result is not None and rec_global_dry.result.status == "skipped"
    assert observed_calls == [(True, False), (False, False), (False, True)]
    assert global_settings.dry_run is True

    # 4. DB failure mid-execution returns 503 and never perturbs global settings.dry_run
    monkeypatch.setattr(global_settings, "dry_run", False)

    def _exploding_ro_handler(sql, params):
        assert global_settings.dry_run is False
        raise psycopg.OperationalError("bluebox connection lost mid-reset")

    err_client = _make_client(ro=_FakeStoreConn(_exploding_ro_handler), store=_FakeStoreConn(store_handler))
    err_resp = err_client.post(
        "/reset-autovacuum",
        json={"target": "bluebox.rental", "dry_run": True},
    )
    assert err_resp.status_code == 503
    assert global_settings.dry_run is False

    # 5. Protected schema passes regex validation and is denied by Policy Engine
    resp_denied = client.post(
        "/reset-autovacuum",
        json={"target": "pg_catalog.pg_class", "dry_run": True},
    )
    assert resp_denied.status_code == 200
    rec_denied = AuditRecord.model_validate(resp_denied.json())
    assert rec_denied.decision.verdict == Verdict.DENY
    assert rec_denied.result is None
    assert global_settings.dry_run is False
    assert len(recorded_audits) == 4

    # 6. Invalid schema.table targets & unknown fields rejected with 422
    for bad_target in (
        "",
        "rental",
        "bluebox.",
        ".rental",
        "bluebox.rental; DROP TABLE x",
        "1bluebox.rental",
        "bluebox.1rental",
        "bluebox.rental ",
        "bluebox.rental\n",
        "a.b.c",
    ):
        assert client.post("/reset-autovacuum", json={"target": bad_target}).status_code == 422
    assert client.post(
        "/reset-autovacuum",
        json={"target": "bluebox.rental", "unexpected": 1},
    ).status_code == 422


def test_diagnoses_endpoint_returns_validated_records_newest_first_and_enforces_limit():
    newer_id = uuid4()
    older_id = uuid4()
    finding_id = uuid4()
    newer_report = DiagnosisReport(
        question="Why is pid:100 blocking orders?",
        root_cause="PID 100 holds RowExclusiveLock while idle in transaction.",
        evidence=["pid:100 holds RowExclusiveLock on public.orders"],
        recommended_steps=["Verify with service owner before terminating pid:100"],
        confidence=0.92,
        samples_agreeing=3,
        samples_total=3,
        critic_passed=True,
        fallback_used=False,
    )
    older_report = DiagnosisReport(
        question="Why is replication lagging?",
        root_cause=None,
        evidence=["standby1 replay lag 42MB"],
        recommended_steps=["[Runbook: Streaming Replication Lag Diagnosis] Check standby I/O"],
        confidence=0.0,
        samples_agreeing=0,
        samples_total=2,
        critic_passed=None,
        fallback_used=True,
    )

    captured: list[tuple[str, tuple]] = []

    def handler(sql, params):
        captured.append((sql, params))
        assert "FROM agent.diagnoses" in sql
        assert "ORDER BY ts DESC" in sql
        return [
            {
                "id": newer_id,
                "ts": datetime(2026, 12, 2, 15, 0, tzinfo=UTC),
                "finding_id": finding_id,
                "question": newer_report.question,
                "root_cause": newer_report.root_cause,
                "confidence": newer_report.confidence,
                "samples_agreeing": newer_report.samples_agreeing,
                "samples_total": newer_report.samples_total,
                "critic_passed": newer_report.critic_passed,
                "fallback_used": newer_report.fallback_used,
                "report": newer_report.model_dump(mode="json"),
                "live_snapshot": {"lock_graph": {"root_blockers": [100]}},
                "trace": [{"step": "critic", "passed": True}],
            },
            {
                "id": older_id,
                "ts": datetime(2026, 12, 2, 14, 0, tzinfo=UTC),
                "finding_id": None,
                "question": older_report.question,
                "root_cause": None,
                "confidence": 0.0,
                "samples_agreeing": 0,
                "samples_total": 2,
                "critic_passed": None,
                "fallback_used": True,
                "report": older_report.model_dump_json(),
                "live_snapshot": "{}",
                "trace": "[]",
            },
        ]

    client = _make_client(store=_FakeStoreConn(handler))

    resp = client.get("/diagnoses")
    assert resp.status_code == 200
    items = resp.json()
    assert [item["id"] for item in items] == [str(newer_id), str(older_id)]
    assert items[0]["finding_id"] == str(finding_id)
    assert items[0]["critic_passed"] is True
    assert items[0]["report"]["root_cause"] == newer_report.root_cause
    assert items[0]["live_snapshot"] == {"lock_graph": {"root_blockers": [100]}}
    assert items[0]["trace"] == [{"step": "critic", "passed": True}]
    assert items[1]["fallback_used"] is True
    assert items[1]["report"]["fallback_used"] is True
    assert captured[0][1] == (20,)

    # Custom limit
    assert client.get("/diagnoses?limit=5").status_code == 200
    assert captured[1][1] == (5,)

    # Out-of-bounds limit rejected
    assert client.get("/diagnoses?limit=0").status_code == 422
    assert client.get("/diagnoses?limit=201").status_code == 422

    # Store error returns 503
    def _failing_store():
        raise psycopg.OperationalError("appdb diagnoses unavailable")

    assert _make_client(store=_failing_store).get("/diagnoses").status_code == 503


def test_incidents_endpoint_returns_validated_records_newest_first_and_enforces_limit():
    newer_id = uuid4()
    older_id = uuid4()
    finding_id = uuid4()

    captured: list[tuple[str, tuple]] = []

    def handler(sql, params):
        captured.append((sql, params))
        assert "FROM agent.incidents" in sql
        assert "ORDER BY created_at DESC" in sql
        assert "embedding" not in sql
        return [
            {
                "id": newer_id,
                "finding_id": finding_id,
                "finding_type": "prepared_xact",
                "target": "prepared_xact:xa_99",
                "title": "Rolled back orphaned XA transaction",
                "diagnosis_summary": "Prepared txn pinned OldestXmin for 20m.",
                "remediation": "Ran ROLLBACK PREPARED 'xa_99' after coordinator check.",
                "outcome": "resolved",
                "confirmed": True,
                "confirmed_by": "dba_oncall",
                "confirmed_at": datetime(2026, 12, 2, 16, 5, tzinfo=UTC),
                "topic_tags": ["prepared_xact", "2pc"],
                "pg_version": "17",
                "metadata": {"ticket": "INC-101"},
                "created_at": datetime(2026, 12, 2, 16, 0, tzinfo=UTC),
            },
            {
                "id": older_id,
                "finding_id": None,
                "finding_type": "index_waste",
                "target": "public.idx_annual_report",
                "title": "Annual report index is intentional",
                "diagnosis_summary": "Only scanned during year-end batch.",
                "remediation": "Keep index; do not drop.",
                "outcome": "false_positive",
                "confirmed": True,
                "confirmed_by": "dba_lead",
                "confirmed_at": datetime(2026, 12, 1, 10, 5, tzinfo=UTC),
                "topic_tags": ["index_waste"],
                "pg_version": "17",
                "metadata": '{"note": "batch"}',
                "created_at": datetime(2026, 12, 1, 10, 0, tzinfo=UTC),
            },
        ]

    fake_store = _FakeStoreConn(handler)

    # Store seam directly
    rows = audit_store.list_incidents(store=fake_store, n=4)
    assert [r["id"] for r in rows] == [newer_id, older_id]
    assert captured[-1][1] == (4,)

    # HTTP seam
    client = _make_client(store=fake_store)
    resp = client.get("/incidents")
    assert resp.status_code == 200
    items = resp.json()
    assert [item["id"] for item in items] == [str(newer_id), str(older_id)]
    assert items[0]["finding_id"] == str(finding_id)
    assert items[0]["finding_type"] == "prepared_xact"
    assert items[0]["outcome"] == "resolved"
    assert items[0]["confirmed"] is True
    assert items[0]["confirmed_by"] == "dba_oncall"
    assert items[0]["metadata"] == {"ticket": "INC-101"}
    assert items[1]["outcome"] == "false_positive"
    assert items[1]["metadata"] == {"note": "batch"}
    assert captured[-1][1] == (20,)

    # Custom limit
    assert client.get("/incidents?limit=8").status_code == 200
    assert captured[-1][1] == (8,)

    # Out-of-bounds limit rejected
    assert client.get("/incidents?limit=0").status_code == 422
    assert client.get("/incidents?limit=500").status_code == 422

    # Store error returns 503
    def _failing_store():
        raise psycopg.OperationalError("appdb incidents unavailable")

    assert _make_client(store=_failing_store).get("/incidents").status_code == 503





