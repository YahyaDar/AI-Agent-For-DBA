import psycopg
import pytest

from conftest import LAB_APPDB_ADMIN_DSN
from pgagent import healer
from pgagent.audit import store as audit_store
from pgagent.copilot import LLMUnavailableError, diagnose
from pgagent.rag import seed_knowledge_base
from pgagent.schemas import Finding, FindingType
from pgagent.tools.db import ro_conn, store_conn
from pgagent.tools.pg import (
    explain_query,
    get_index_stats,
    get_lock_graph,
    get_sequences_and_slots,
    get_top_queries,
)

pytestmark = pytest.mark.lab


@pytest.fixture(autouse=True)
def clean_diagnoses_table():
    """Clean agent.diagnoses before/after each lab test."""
    with psycopg.connect(LAB_APPDB_ADMIN_DSN, autocommit=True) as conn:
        if conn.execute("SELECT to_regclass('agent.diagnoses') IS NOT NULL").fetchone()[0]:
            conn.execute(
                "ALTER TABLE agent.diagnoses DISABLE TRIGGER diagnoses_no_mod; "
                "DELETE FROM agent.diagnoses; "
                "ALTER TABLE agent.diagnoses ENABLE TRIGGER diagnoses_no_mod;"
            )
    yield
    with psycopg.connect(LAB_APPDB_ADMIN_DSN, autocommit=True) as conn:
        if conn.execute("SELECT to_regclass('agent.diagnoses') IS NOT NULL").fetchone()[0]:
            conn.execute(
                "ALTER TABLE agent.diagnoses DISABLE TRIGGER diagnoses_no_mod; "
                "DELETE FROM agent.diagnoses; "
                "ALTER TABLE agent.diagnoses ENABLE TRIGGER diagnoses_no_mod;"
            )


def test_live_readonly_copilot_tools_against_bluebox():
    with ro_conn() as ro:
        graph = get_lock_graph(ro)
        assert {"nodes", "edges", "root_blockers", "chains"} == set(graph.keys())

        indexes = get_index_stats(ro)
        if indexes:
            assert "indexdef" in indexes[0]

        seq_slots = get_sequences_and_slots(ro)
        assert {"sequences", "replication_slots", "prepared_xacts"} == set(seq_slots.keys())

        top_queries = get_top_queries(ro, limit=5)
        assert isinstance(top_queries, list)

        plan = explain_query(ro, "SELECT 1 AS ok")
        assert plan and any("Result" in line for line in plan)


def test_live_copilot_diagnose_finding_id_and_append_only_diagnoses_table():
    seed_knowledge_base()
    finding = Finding(
        type=FindingType.SEQUENCE_EXHAUSTION,
        severity="critical",
        target="public.orders_id_seq",
        evidence={"last_value": 1_900_000_000, "max_value": 2_147_483_647, "ratio": 0.8848},
    )
    healer.handle(finding, ro=None)

    class _OfflineLLM:
        def complete_json(self, messages, *, temperature=0.3):
            raise LLMUnavailableError("offline lab test")

    report = diagnose(finding_id=finding.id, llm_client=_OfflineLLM(), persist=True)
    assert report.fallback_used is True
    assert report.root_cause is None
    assert len(report.evidence) >= 1
    assert len(report.recommended_steps) >= 1

    with store_conn() as sconn:
        recent = audit_store.list_diagnoses(store=sconn, n=5)
        assert len(recent) == 1
        assert str(recent[0]["finding_id"]) == str(finding.id)

        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            sconn.execute("DELETE FROM agent.diagnoses")
