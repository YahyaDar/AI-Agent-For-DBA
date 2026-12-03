import psycopg
import pytest
from fastapi.testclient import TestClient

from conftest import LAB_APPDB_ADMIN_DSN, LAB_OWNER_DSN, wait_for
from pgagent import healer
from pgagent.api import HealerOnceResponse, HealerStatus, create_app
from pgagent.api.deps import get_llm_client
from pgagent.api.schemas import DiagnosisRecordItem, IncidentMemoryItem
from pgagent.config import settings
from pgagent.copilot.client import LLMUnavailableError
from pgagent.rag import load_curated_runbooks, retrieve, seed_knowledge_base
from pgagent.schemas import (
    ActionId,
    AuditRecord,
    DiagnosisReport,
    Finding,
    FindingType,
    Verdict,
)
from scenarios import stale_stats

pytestmark = pytest.mark.lab


@pytest.fixture(autouse=True)
def clean_api_lab_tables():
    """Clean agent.incidents and agent.diagnoses before/after each lab API test."""
    def _clean():
        with psycopg.connect(LAB_APPDB_ADMIN_DSN, autocommit=True) as conn:
            if conn.execute("SELECT to_regclass('agent.incidents') IS NOT NULL").fetchone()[0]:
                conn.execute("TRUNCATE TABLE agent.incidents;")
            if conn.execute("SELECT to_regclass('agent.diagnoses') IS NOT NULL").fetchone()[0]:
                conn.execute(
                    "ALTER TABLE agent.diagnoses DISABLE TRIGGER diagnoses_no_mod; "
                    "DELETE FROM agent.diagnoses; "
                    "ALTER TABLE agent.diagnoses ENABLE TRIGGER diagnoses_no_mod;"
                )

    _clean()
    yield
    _clean()


class _OfflineLLM:
    def complete_json(self, messages, *, temperature=0.3):
        raise LLMUnavailableError("offline lab test")


def test_live_api_health_audit_escalations_diagnose_and_incident_confirm_roundtrip():
    seed_knowledge_base()
    app = create_app()
    app.dependency_overrides[get_llm_client] = lambda: _OfflineLLM()
    client = TestClient(app)

    # 1. GET /health checks live bluebox (agent_ro) and appdb (agent_store)
    health_resp = client.get("/health")
    assert health_resp.status_code == 200
    health = health_resp.json()
    assert health["status"] == "ok"
    assert health["bluebox"]["connected"] is True
    assert health["bluebox"]["role"] == "agent_ro"
    assert health["appdb"]["connected"] is True
    assert health["appdb"]["role"] == "agent_store"

    # 2. Record an escalated finding via healer, verify GET /audit and GET /escalations
    finding = Finding(
        type=FindingType.SEQUENCE_EXHAUSTION,
        severity="critical",
        target="public.orders_id_seq",
        evidence={"last_value": 1_900_000_000, "max_value": 2_147_483_647, "ratio": 0.8848},
    )
    rec = healer.handle(finding, ro=None)

    audit_resp = client.get("/audit?limit=10")
    assert audit_resp.status_code == 200
    audit_items = [AuditRecord.model_validate(item) for item in audit_resp.json()]
    assert any(item.id == rec.id for item in audit_items)

    esc_resp = client.get("/escalations?limit=10")
    assert esc_resp.status_code == 200
    esc_items = esc_resp.json()
    assert len(esc_items) == 1
    assert esc_items[0]["finding_id"] == str(finding.id)
    assert isinstance(esc_items[0]["still_active"], bool)
    assert esc_items[0]["live_status"] in {"still_active", "shifted_target", "shifted_or_resolved"}

    # 3. POST /diagnose by finding_id against live bluebox + appdb
    diag_resp = client.post("/diagnose", json={"finding_id": str(finding.id)})
    assert diag_resp.status_code == 200
    diag_report = DiagnosisReport.model_validate(diag_resp.json())
    assert diag_report.fallback_used is True
    assert len(diag_report.evidence) >= 1

    # 4. POST /incidents/confirm persists confirmed Incident Memory with explicit outcome
    unique_token = "api_lab_seq_upgrade_8812"
    confirm_resp = client.post(
        "/incidents/confirm",
        json={
            "finding_id": str(finding.id),
            "title": f"Sequence bigint upgrade {unique_token}",
            "diagnosis_summary": f"int4 sequence exceeded 88% utilization ({unique_token}).",
            "remediation": "Ran ALTER SEQUENCE public.orders_id_seq AS bigint during maintenance window.",
            "outcome": "resolved",
            "confirmed_by": "dba_oncall",
        },
    )
    assert confirm_resp.status_code == 201
    confirmed = confirm_resp.json()
    assert confirmed["confirmed"] is True
    assert confirmed["outcome"] == "resolved"
    assert confirmed["finding_type"] == "sequence_exhaustion"

    # 5. Subsequent retrieve() and POST /diagnose can cite the newly confirmed Incident Memory
    chunks = retrieve(f"sequence exhaustion bigint upgrade {unique_token}", k=5)
    assert any(c.id == confirmed["id"] and c.source_type == "incident_memory" for c in chunks)

    diag_after = client.post("/diagnose", json={"question": f"How did we resolve {unique_token}?"})
    assert diag_after.status_code == 200
    report_after = DiagnosisReport.model_validate(diag_after.json())
    assert any(unique_token in step for step in report_after.recommended_steps)

    # 6. Confirmed resolved escalation is hidden from open_only=true and visible in open_only=false
    assert client.get("/escalations?limit=10&open_only=true").json() == []
    assert len(client.get("/escalations?limit=10&open_only=false").json()) == 1


def test_live_checks_healer_once_dry_run_vs_live_and_scheduler_lifecycle(monkeypatch):
    monkeypatch.setattr(settings, "cooldown_s", 0)
    monkeypatch.setattr(settings, "dry_run", False)

    stale_stats.inject(new_rows=5_000)
    app = create_app()
    try:
        with TestClient(app) as client:
            # 1. GET /checks detects live stale_stats on bluebox
            def _stale_check_present() -> bool:
                r = client.get("/checks")
                assert r.status_code == 200
                items = [Finding.model_validate(item) for item in r.json()]
                return any(
                    f.type == FindingType.STALE_STATS and f.target == stale_stats.TABLE
                    for f in items
                )

            wait_for(_stale_check_present, "GET /checks to detect stale_stats on public.stale_test")

            # 2. POST /healer/once with dry_run=true does NOT mutate bluebox and restores settings.dry_run
            dry_resp = client.post("/healer/once", json={"dry_run": True})
            assert dry_resp.status_code == 200
            dry_summary = HealerOnceResponse.model_validate(dry_resp.json())
            assert settings.dry_run is False
            assert dry_summary.findings_count >= 1
            stale_dry = [
                r for r in dry_summary.records
                if r.finding.type == FindingType.STALE_STATS and r.finding.target == stale_stats.TABLE
            ]
            assert len(stale_dry) == 1
            assert stale_dry[0].decision.verdict == Verdict.ALLOW
            assert stale_dry[0].result is not None and stale_dry[0].result.status == "skipped"
            assert any(e.line.startswith("[cycle]") for e in dry_summary.logs)
            assert any("analyze_table" in e.line and "skipped" in e.line for e in dry_summary.logs)
            assert _stale_check_present() is True

            # 3. POST /healer/once with dry_run=false executes ANALYZE, clears finding, and persists audit
            live_resp = client.post("/healer/once", json={"dry_run": False})
            assert live_resp.status_code == 200
            live_summary = HealerOnceResponse.model_validate(live_resp.json())
            assert settings.dry_run is False
            stale_live = [
                r for r in live_summary.records
                if r.finding.type == FindingType.STALE_STATS and r.finding.target == stale_stats.TABLE
            ]
            assert len(stale_live) == 1
            assert stale_live[0].decision.verdict == Verdict.ALLOW
            assert stale_live[0].result is not None and stale_live[0].result.status == "success"

            audit_resp = client.get("/audit?limit=10")
            assert audit_resp.status_code == 200
            audit_ids = {AuditRecord.model_validate(item).id for item in audit_resp.json()}
            assert stale_live[0].id in audit_ids

            wait_for(
                lambda: not _stale_check_present(),
                "live ANALYZE via POST /healer/once to clear stale_stats finding",
            )

            # 4. POST /healer/start -> GET /healer/status -> lifespan teardown on TestClient exit
            start_resp = client.post("/healer/start", json={"every_s": 30, "dry_run": True})
            assert start_resp.status_code == 200
            started = HealerStatus.model_validate(start_resp.json())
            assert started.running is True
            assert started.every_s == 30
            assert started.dry_run is True
            assert started.next_run_at is not None

            status_resp = client.get("/healer/status")
            assert status_resp.status_code == 200
            status = HealerStatus.model_validate(status_resp.json())
            assert status.running is True
            assert status.last_run_at is not None
            assert status.last_error is None
            assert len(status.recent_logs) >= 2

        # Exiting TestClient context triggers FastAPI lifespan shutdown
        assert app.state.healer_runner.status().running is False
    finally:
        stale_stats.cleanup()


def test_live_api_admin_endpoints_audit_filters_and_diagnoses_incidents_history():
    app = create_app()
    app.dependency_overrides[get_llm_client] = lambda: _OfflineLLM()
    client = TestClient(app)

    # 1. POST /seed-kb idempotently upserts curated runbooks into appdb.agent.kb_chunks
    expected_chunks = len(load_curated_runbooks())
    seed_resp_1 = client.post("/seed-kb")
    assert seed_resp_1.status_code == 200
    assert seed_resp_1.json() == {"seeded_chunks": expected_chunks}

    seed_resp_2 = client.post("/seed-kb")
    assert seed_resp_2.status_code == 200
    assert seed_resp_2.json() == {"seeded_chunks": expected_chunks}

    # 2. POST /reset-autovacuum with dry_run=true against a real ordinary table in bluebox
    with psycopg.connect(LAB_OWNER_DSN, autocommit=True) as owner:
        owner.execute("DROP TABLE IF EXISTS public.api_lab_av_reset_test")
        owner.execute("CREATE TABLE public.api_lab_av_reset_test (id int PRIMARY KEY)")
    prev_dry_run = settings.dry_run
    try:
        reset_resp = client.post(
            "/reset-autovacuum",
            json={"target": "public.api_lab_av_reset_test", "dry_run": True},
        )
        assert reset_resp.status_code == 200
        reset_rec = AuditRecord.model_validate(reset_resp.json())
        assert reset_rec.action is not None
        assert reset_rec.action.action_id == ActionId.RESET_AUTOVACUUM
        assert reset_rec.decision.verdict == Verdict.ALLOW
        assert reset_rec.result is not None and reset_rec.result.status == "skipped"
        assert settings.dry_run == prev_dry_run
    finally:
        with psycopg.connect(LAB_OWNER_DSN, autocommit=True) as owner:
            owner.execute("DROP TABLE IF EXISTS public.api_lab_av_reset_test")

    # 3. Filtered GET /audit matches the recorded dry-run reset_autovacuum audit row
    filtered_resp = client.get(
        "/audit?limit=10&verdict=allow&tier=medium&finding_type=autovacuum_lag&status=skipped"
    )
    assert filtered_resp.status_code == 200
    filtered_items = [AuditRecord.model_validate(item) for item in filtered_resp.json()]
    assert any(item.id == reset_rec.id for item in filtered_items)
    assert all(
        item.decision.verdict == Verdict.ALLOW
        and item.decision.tier.value == "medium"
        and item.finding.type == FindingType.AUTOVACUUM_LAG
        and item.result is not None
        and item.result.status == "skipped"
        for item in filtered_items
    )

    # 4. GET /diagnoses returns persisted diagnoses ordered newest-first
    d1 = client.post("/diagnose", json={"question": "Lab history query 1: check locks"})
    assert d1.status_code == 200
    d2 = client.post("/diagnose", json={"question": "Lab history query 2: check bloat"})
    assert d2.status_code == 200

    diag_list_resp = client.get("/diagnoses?limit=10")
    assert diag_list_resp.status_code == 200
    diag_items = [DiagnosisRecordItem.model_validate(item) for item in diag_list_resp.json()]
    assert len(diag_items) >= 2
    assert diag_items[0].question == "Lab history query 2: check bloat"
    assert diag_items[1].question == "Lab history query 1: check locks"
    assert diag_items[0].report is not None

    # 5. GET /incidents returns persisted Incident Memory entries ordered newest-first
    i1 = client.post(
        "/incidents/confirm",
        json={
            "finding_type": "deadlock",
            "target": "bluebox",
            "title": "Lab incident 1",
            "diagnosis_summary": "Cyclic lock order on batch update.",
            "remediation": "Sorted batch IDs before UPDATE.",
            "outcome": "resolved",
            "confirmed_by": "dba_lab",
        },
    )
    assert i1.status_code == 201
    i2 = client.post(
        "/incidents/confirm",
        json={
            "finding_type": "index_waste",
            "target": "public.idx_lab_keep",
            "title": "Lab incident 2",
            "diagnosis_summary": "Quarterly analytics index.",
            "remediation": "Keep index.",
            "outcome": "false_positive",
            "confirmed_by": "dba_lab",
        },
    )
    assert i2.status_code == 201

    inc_list_resp = client.get("/incidents?limit=10")
    assert inc_list_resp.status_code == 200
    inc_items = [IncidentMemoryItem.model_validate(item) for item in inc_list_resp.json()]
    assert len(inc_items) >= 2
    assert str(inc_items[0].id) == i2.json()["id"]
    assert str(inc_items[1].id) == i1.json()["id"]
    assert inc_items[0].outcome is not None and inc_items[0].outcome.value == "false_positive"
    assert inc_items[1].outcome is not None and inc_items[1].outcome.value == "resolved"
