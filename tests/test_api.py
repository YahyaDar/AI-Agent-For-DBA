from contextlib import nullcontext
from datetime import UTC, datetime
from uuid import uuid4

import psycopg
import pytest
from fastapi.testclient import TestClient

from pgagent.api import SummaryResponse, create_app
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


def test_list_escalations_joins_latest_confirmed_incident_outcome():
    finding_id = str(uuid4())
    now = datetime(2026, 12, 1, 15, 0, tzinfo=UTC)
    conn = _FakeStoreConn(
        lambda sql, params: [
            {
                "audit_id": uuid4(),
                "finding_id": finding_id,
                "ts": now,
                "finding_type": "index_waste",
                "severity": "warning",
                "target": "public.idx_unused",
                "action_id": None,
                "tier": "high",
                "reasons": ["unused index"],
                "evidence": {},
                "incident_outcome": "false_positive",
            }
        ]
    )

    rows_open = audit_store.list_escalations(store=conn, n=10, open_only=True)
    assert len(rows_open) == 1
    assert rows_open[0]["incident_outcome"] == "false_positive"

    sql_open, params_open = conn.calls[0]
    sql_open_lower = sql_open.lower()
    assert params_open == (10,)
    assert "incident_outcome" in sql_open_lower
    assert "left join lateral" in sql_open_lower
    assert "confirmed_at desc" in sql_open_lower
    assert "not exists" in sql_open_lower
    assert "outcome = 'resolved'" in sql_open_lower

    audit_store.list_escalations(store=conn, n=5, open_only=False)
    sql_all, params_all = conn.calls[1]
    sql_all_lower = sql_all.lower()
    assert params_all == (5,)
    assert "incident_outcome" in sql_all_lower
    assert "left join lateral" in sql_all_lower
    assert "not exists" not in sql_all_lower


def test_escalations_exposes_incident_outcome_states_without_breaking_fields():
    unconfirmed_id = uuid4()
    fp_id = uuid4()
    resolved_id = uuid4()
    now = datetime(2026, 12, 1, 16, 0, tzinfo=UTC)

    rows = [
        {
            "audit_id": uuid4(),
            "finding_id": str(unconfirmed_id),
            "ts": now,
            "finding_type": "sequence_exhaustion",
            "severity": "critical",
            "target": "public.orders_id_seq",
            "action_id": None,
            "tier": "high",
            "reasons": ["sequence nearing max"],
            "evidence": {"ratio": 0.9},
            "incident_outcome": None,
        },
        {
            "audit_id": uuid4(),
            "finding_id": str(fp_id),
            "ts": now,
            "finding_type": "index_waste",
            "severity": "warning",
            "target": "public.idx_quarterly",
            "action_id": None,
            "tier": "high",
            "reasons": ["unused index"],
            "evidence": {"unused_indexes": [{"index_name": "idx_quarterly"}]},
            "incident_outcome": "false_positive",
        },
        {
            "audit_id": uuid4(),
            "finding_id": str(resolved_id),
            "ts": now,
            "finding_type": "prepared_xact",
            "severity": "warning",
            "target": "prepared_xact:xa_done",
            "action_id": None,
            "tier": "high",
            "reasons": ["orphaned 2PC"],
            "evidence": {"gid": "xa_done"},
            "incident_outcome": "resolved",
        },
    ]

    def store_handler(sql, params):
        if "NOT EXISTS" in sql:
            return [r for r in rows if r["incident_outcome"] != "resolved"]
        return rows

    client = _make_client(ro=_FakeBlueboxRO(), store=_FakeStoreConn(store_handler))

    resp_open = client.get("/escalations?open_only=true")
    assert resp_open.status_code == 200
    open_by_id = {item["finding_id"]: item for item in resp_open.json()}
    assert set(open_by_id) == {str(unconfirmed_id), str(fp_id)}
    assert open_by_id[str(unconfirmed_id)]["incident_outcome"] is None
    assert open_by_id[str(fp_id)]["incident_outcome"] == "false_positive"

    resp_all = client.get("/escalations?open_only=false")
    assert resp_all.status_code == 200
    all_by_id = {item["finding_id"]: item for item in resp_all.json()}
    assert set(all_by_id) == {str(unconfirmed_id), str(fp_id), str(resolved_id)}
    assert all_by_id[str(resolved_id)]["incident_outcome"] == "resolved"


def test_audit_store_count_open_escalations_excludes_resolved_without_limit():
    conn = _FakeStoreConn(lambda sql, params: [{"n": 4}])
    count = audit_store.count_open_escalations(store=conn)

    assert count == 4
    assert len(conn.calls) == 1
    sql, params = conn.calls[0]
    sql_lower = sql.lower()
    assert params == ()
    assert "count(*)" in sql_lower
    assert "verdict = 'escalate'" in sql_lower
    assert "not exists" in sql_lower
    assert "outcome = 'resolved'" in sql_lower
    assert "limit" not in sql_lower


def test_audit_store_count_recent_verdicts_defaults_missing_keys_and_uses_hours_window():
    conn = _FakeStoreConn(
        lambda sql, params: [
            {"verdict": "allow", "n": 7},
            {"verdict": "escalate", "n": 2},
        ]
    )
    counts = audit_store.count_recent_verdicts(store=conn, hours=24)

    assert counts == {"allow": 7, "deny": 0, "escalate": 2}
    assert len(conn.calls) == 1
    sql, params = conn.calls[0]
    assert params == (24,)
    assert "from agent.audit" in sql.lower()
    assert "make_interval(hours => %s)" in sql.lower()
    assert "group by verdict" in sql.lower()


def _make_summary_store_handler(
    *,
    open_escalations: int = 0,
    actions_last_hour: int = 0,
    verdicts: list[dict] | None = None,
    seen_hours: list[int] | None = None,
    fail_on_verdicts: bool = False,
):
    verdict_rows = verdicts if verdicts is not None else []

    def handler(sql, params):
        sql_lower = sql.lower()
        if "current_database()" in sql_lower:
            return [{"database": "appdb", "role": "agent_store"}]
        if "verdict = 'escalate'" in sql_lower and "count(*)" in sql_lower:
            return [{"n": open_escalations}]
        if "status='success'" in sql_lower and "interval '1 hour'" in sql_lower:
            return [{"n": actions_last_hour}]
        if "group by verdict" in sql_lower:
            if fail_on_verdicts:
                raise psycopg.OperationalError("verdict query timed out")
            if seen_hours is not None:
                seen_hours.append(params[0])
            return verdict_rows
        return []

    return handler


def test_summary_returns_cluster_metrics_grouped_findings_and_never_leaks_secrets():
    fake_store = _FakeStoreConn(
        _make_summary_store_handler(
            open_escalations=3,
            actions_last_hour=5,
            verdicts=[
                {"verdict": "allow", "n": 11},
                {"verdict": "deny", "n": 2},
                {"verdict": "escalate", "n": 4},
            ],
        )
    )
    fake_ro = _FakeBlueboxRO(
        table_rows=[
            {
                "schema": "public",
                "table": "orders",
                "live": 10_000,
                "dead": 20_000,
                "mod_since_analyze": 0,
                "xid_age": 1000,
                "reloptions": None,
                "default_av_scale_factor": 0.2,
                "default_av_threshold": 50,
            }
        ],
        activity_rows=[
            {
                "pid": 501,
                "usename": "app_user",
                "application_name": "worker",
                "state": "idle in transaction",
                "wait_event_type": None,
                "wait_event": None,
                "is_superuser": False,
                "xact_age_s": 90.0,
                "state_age_s": 90.0,
                "query_age_s": 90.0,
                "blocked_by": [],
                "query": "UPDATE public.orders SET status='x'",
            }
        ],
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
                "last_value": 1_800_000_000,
            }
        ],
    )
    test_settings = Settings(
        _env_file=None,
        ro_dsn="postgresql://agent_ro:secret_ro_pw@localhost:5432/bluebox",
        store_dsn="postgresql://agent_store:secret_store_pw@localhost:5432/appdb",
        openrouter_api_key="sk-or-secret-summary-key",
        llm_model="openrouter/free",
        dry_run=True,
        max_actions_per_hour=20,
    )
    runner = HealerRunner(
        cycle_fn=lambda: CycleResult(findings_count=0, records=[]),
        settings_obj=test_settings,
    )

    client = _make_client(ro=fake_ro, store=fake_store, cfg=test_settings, healer_runner=runner)
    resp = client.get("/summary")
    assert resp.status_code == 200

    body = resp.json()
    assert body["status"] == "ok"
    assert body["bluebox"] == {
        "connected": True,
        "database": "bluebox",
        "role": "agent_ro",
        "error": None,
    }
    assert body["appdb"] == {
        "connected": True,
        "database": "appdb",
        "role": "agent_store",
        "error": None,
    }
    assert body["llm_configured"] is True
    assert body["llm_model"] == "openrouter/free"
    assert body["healer"] == {
        "running": False,
        "every_s": None,
        "dry_run": True,
        "last_run_at": None,
        "next_run_at": None,
        "last_error": None,
    }
    assert body["open_escalations"] == 3
    # Active findings:
    # - public.orders: TABLE_BLOAT (critical, low) + AUTOVACUUM_LAG (warning, medium)
    # - pid:501: IDLE_IN_TXN (warning, medium)
    # - public.orders_id_seq: SEQUENCE_EXHAUSTION (warning, high)
    assert body["active_findings"] == {
        "total": 4,
        "by_severity": {"critical": 1, "warning": 3, "info": 0},
        "by_tier": {"low": 1, "medium": 2, "high": 1},
    }
    assert body["rate_limit"] == {"actions_last_hour": 5, "max_actions_per_hour": 20}
    assert body["recent_verdicts"] == {"allow": 11, "deny": 2, "escalate": 4}

    for secret in ("secret_ro_pw", "secret_store_pw", "sk-or-secret-summary-key"):
        assert secret not in resp.text


def test_summary_reflects_live_healer_runner_state_and_verdict_window_hours():
    seen_hours: list[int] = []
    store_handler = _make_summary_store_handler(
        open_escalations=1,
        actions_last_hour=2,
        verdicts=[{"verdict": "allow", "n": 3}],
        seen_hours=seen_hours,
    )

    runner = HealerRunner(
        cycle_fn=lambda: CycleResult(findings_count=0, records=[]),
        settings_obj=Settings(_env_file=None, dry_run=False),
    )
    try:
        runner.run_once(dry_run=True)
        runner.start(every_s=30, dry_run=False)
        client = _make_client(
            ro=_FakeBlueboxRO(),
            store=_FakeStoreConn(store_handler),
            healer_runner=runner,
        )

        resp = client.get("/summary?verdict_window_hours=6")
        assert resp.status_code == 200
        parsed = SummaryResponse.model_validate(resp.json())
        assert parsed.healer.running is True
        assert parsed.healer.every_s == 30
        assert parsed.healer.dry_run is False
        assert parsed.healer.last_run_at is not None
        assert parsed.healer.next_run_at is not None
        assert parsed.healer.last_error is None
        assert parsed.recent_verdicts.allow == 3
        assert parsed.recent_verdicts.deny == 0
        assert parsed.recent_verdicts.escalate == 0
        assert seen_hours == [6]

        assert client.get("/summary?verdict_window_hours=0").status_code == 422
        assert client.get("/summary?verdict_window_hours=721").status_code == 422
        with pytest.raises(ValueError, match="hours must be >= 1"):
            audit_store.count_recent_verdicts(store=_FakeStoreConn(store_handler), hours=0)
    finally:
        runner.shutdown()


def test_summary_degrades_gracefully_when_bluebox_or_appdb_unreachable():
    def _failing_ro():
        raise psycopg.OperationalError("bluebox refused")

    def _failing_store():
        raise psycopg.OperationalError("appdb refused")

    store_handler = _make_summary_store_handler(
        open_escalations=2,
        actions_last_hour=4,
        verdicts=[{"verdict": "deny", "n": 1}],
    )

    cfg = Settings(
        _env_file=None,
        ro_dsn="dbname=bluebox user=agent_ro password=hidden_ro_pw host=localhost",
        store_dsn="dbname=appdb user=agent_store password=hidden_store_pw host=localhost",
        max_actions_per_hour=15,
    )

    # Case 1: bluebox down, appdb up
    client_no_ro = _make_client(ro=_failing_ro, store=_FakeStoreConn(store_handler), cfg=cfg)
    resp1 = client_no_ro.get("/summary")
    assert resp1.status_code == 200
    body1 = resp1.json()
    assert body1["status"] == "degraded"
    assert body1["bluebox"]["connected"] is False
    assert "bluebox refused" in (body1["bluebox"]["error"] or "")
    assert body1["appdb"]["connected"] is True
    assert body1["active_findings"] == {
        "total": 0,
        "by_severity": {"critical": 0, "warning": 0, "info": 0},
        "by_tier": {"low": 0, "medium": 0, "high": 0},
    }
    assert body1["open_escalations"] == 2
    assert body1["rate_limit"] == {"actions_last_hour": 4, "max_actions_per_hour": 15}
    assert body1["recent_verdicts"] == {"allow": 0, "deny": 1, "escalate": 0}
    assert "hidden_ro_pw" not in resp1.text

    # Case 2: appdb down, bluebox up
    fake_ro = _FakeBlueboxRO(
        prepared_xacts=[
            {"gid": "xa_1", "owner": "bluebox_app", "database": "bluebox", "age_s": 400.0}
        ]
    )
    client_no_store = _make_client(ro=fake_ro, store=_failing_store, cfg=cfg)
    resp2 = client_no_store.get("/summary")
    assert resp2.status_code == 200
    body2 = resp2.json()
    assert body2["status"] == "degraded"
    assert body2["bluebox"]["connected"] is True
    assert body2["appdb"]["connected"] is False
    assert "appdb refused" in (body2["appdb"]["error"] or "")
    assert body2["active_findings"] == {
        "total": 1,
        "by_severity": {"critical": 0, "warning": 1, "info": 0},
        "by_tier": {"low": 0, "medium": 0, "high": 1},
    }
    assert body2["open_escalations"] == 0
    assert body2["rate_limit"] == {"actions_last_hour": 0, "max_actions_per_hour": 15}
    assert body2["recent_verdicts"] == {"allow": 0, "deny": 0, "escalate": 0}
    assert "hidden_store_pw" not in resp2.text

    # Case 3: mid-query store failure resets store metrics atomically (no partial counts)
    partial_fail_store = _FakeStoreConn(
        _make_summary_store_handler(
            open_escalations=9,
            actions_last_hour=7,
            fail_on_verdicts=True,
        )
    )
    client_partial = _make_client(ro=fake_ro, store=partial_fail_store, cfg=cfg)
    resp3 = client_partial.get("/summary")
    assert resp3.status_code == 200
    body3 = resp3.json()
    assert body3["status"] == "degraded"
    assert body3["appdb"]["connected"] is False
    assert "verdict query timed out" in (body3["appdb"]["error"] or "")
    assert body3["open_escalations"] == 0
    assert body3["rate_limit"] == {"actions_last_hour": 0, "max_actions_per_hour": 15}
    assert body3["recent_verdicts"] == {"allow": 0, "deny": 0, "escalate": 0}


def test_root_serves_web_ui_html_without_shadowing_swagger_docs():
    client = _make_client()

    resp = client.get("/")
    assert resp.status_code == 200
    assert "text/html" in resp.headers["content-type"]
    assert "<!doctype html>" in resp.text.lower()

    docs_resp = client.get("/docs")
    assert docs_resp.status_code == 200
    assert "text/html" in docs_resp.headers["content-type"]
    assert "swagger" in docs_resp.text.lower()


def test_static_mount_serves_css_js_index_and_rejects_missing_or_traversal():
    import re

    client = _make_client()
    html = client.get("/").text

    referenced_assets = re.findall(r'''(?:href|src)=["'](/static/[^"']+)["']''', html)
    assert "/static/styles.css" in referenced_assets
    assert "/static/favicon.svg" in referenced_assets
    assert "/static/js/main.js" in referenced_assets

    for asset_path in referenced_assets:
        resp = client.get(asset_path)
        assert resp.status_code == 200, f"Referenced asset failed: {asset_path}"
        ctype = resp.headers["content-type"].lower()
        if asset_path.endswith(".css"):
            assert "text/css" in ctype
        elif asset_path.endswith(".js"):
            assert "javascript" in ctype
        elif asset_path.endswith(".svg"):
            assert "image/svg+xml" in ctype

    # Verify every transitively imported ES module under /static/js/ is served with JS MIME type
    visited_modules: set[str] = set()
    pending_modules = [p for p in referenced_assets if p.endswith(".js")]
    while pending_modules:
        mod_path = pending_modules.pop()
        if mod_path in visited_modules:
            continue
        visited_modules.add(mod_path)
        mod_resp = client.get(mod_path)
        assert mod_resp.status_code == 200, f"Imported JS module failed: {mod_path}"
        assert "javascript" in mod_resp.headers["content-type"].lower()
        base_dir = mod_path.rsplit("/", 1)[0]
        for rel_import in re.findall(r'''from\s+["'](\./[^"']+)["']''', mod_resp.text):
            pending_modules.append(f"{base_dir}/{rel_import.removeprefix('./')}")

    assert "/static/js/api.js" in visited_modules
    assert "/static/js/formatters.js" in visited_modules
    assert "/static/js/summary_bar.js" in visited_modules
    assert "/static/js/dashboard.js" in visited_modules
    assert "/static/js/router.js" in visited_modules

    static_index = client.get("/static/index.html")
    assert static_index.status_code == 200
    assert "text/html" in static_index.headers["content-type"]

    assert client.get("/static/nonexistent-asset.js").status_code == 404
    traversal = client.get("/static/%2e%2e/app.py")
    assert traversal.status_code == 404
    assert "create_app" not in traversal.text


def test_web_ui_shell_exposes_five_navigation_tabs_summary_bar_and_live_checks_controls():
    client = _make_client()
    resp = client.get("/")
    assert resp.status_code == 200
    html = resp.text

    for tab_label in (
        "Dashboard",
        "Healer &amp; Admin",
        "Advisory Copilot",
        "Audit &amp; Logs",
        "Incident Memory &amp; Diagnoses",
    ):
        assert tab_label in html, f"Missing navigation tab: {tab_label}"

    assert 'id="summary-bar"' in html
    assert 'id="panel-dashboard"' in html
    assert 'id="live-checks-panel"' in html
    assert "Refresh Checks" in html
    assert 'id="checks-autorefresh"' in html



