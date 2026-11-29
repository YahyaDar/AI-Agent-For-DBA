import psycopg
import pytest

from conftest import LAB_OWNER_DSN
from pgagent.config import settings
from pgagent.tools.db import ro_conn

pytestmark = pytest.mark.lab


@pytest.fixture
def av_test_objects():
    with psycopg.connect(LAB_OWNER_DSN, autocommit=True) as owner:
        owner.execute("DROP VIEW IF EXISTS public.av_tune_view")
        owner.execute("DROP TABLE IF EXISTS public.av_tune_test")
        owner.execute("CREATE TABLE public.av_tune_test (id int PRIMARY KEY, pad text)")
        owner.execute("CREATE VIEW public.av_tune_view AS SELECT 1 AS x")
    yield
    with psycopg.connect(LAB_OWNER_DSN, autocommit=True) as owner:
        owner.execute("DROP VIEW IF EXISTS public.av_tune_view")
        owner.execute("DROP TABLE IF EXISTS public.av_tune_test")


def _reloptions(ro, schema: str, table: str) -> list[str] | None:
    row = ro.execute(
        "SELECT c.reloptions FROM pg_class c "
        "JOIN pg_namespace n ON n.oid = c.relnamespace "
        "WHERE n.nspname = %s AND c.relname = %s",
        (schema, table),
    ).fetchone()
    return row["reloptions"] if row else None


def test_agent_exec_can_tune_and_reset_autovacuum_via_wrappers_and_least_privilege_holds(av_test_objects):
    with psycopg.connect(settings.exec_dsn, autocommit=True) as exec_conn, ro_conn() as ro:
        assert _reloptions(ro, "public", "av_tune_test") is None

        exec_conn.execute("SELECT public.agent_set_autovacuum('public', 'av_tune_test', 0.02, 50)")
        opts = _reloptions(ro, "public", "av_tune_test") or []
        assert "autovacuum_vacuum_scale_factor=0.02" in opts
        assert "autovacuum_vacuum_threshold=50" in opts

        exec_conn.execute("SELECT public.agent_reset_autovacuum('public', 'av_tune_test')")
        opts_after = _reloptions(ro, "public", "av_tune_test") or []
        assert not any(
            o.startswith(("autovacuum_vacuum_scale_factor=", "autovacuum_vacuum_threshold="))
            for o in opts_after
        )

        # Least-privilege proofs: agent_exec still cannot DROP, SELECT, INSERT, UPDATE, DELETE, or arbitrary ALTER TABLE
        for forbidden_sql in [
            "DROP TABLE public.av_tune_test",
            "SELECT * FROM public.av_tune_test LIMIT 1",
            "INSERT INTO public.av_tune_test (id, pad) VALUES (1, 'x')",
            "UPDATE public.av_tune_test SET pad = 'y' WHERE id = 1",
            "DELETE FROM public.av_tune_test WHERE id = 1",
            "ALTER TABLE public.av_tune_test SET (fillfactor = 80)",
            "ALTER TABLE public.av_tune_test SET (autovacuum_vacuum_scale_factor = 0.05)",
        ]:
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                exec_conn.execute(forbidden_sql)

    # agent_ro must not have EXECUTE privilege on either wrapper
    with ro_conn() as ro:
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            ro.execute("SELECT public.agent_set_autovacuum('public', 'av_tune_test', 0.02, 50)")
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            ro.execute("SELECT public.agent_reset_autovacuum('public', 'av_tune_test')")


@pytest.mark.parametrize(
    "schema,table,sf,th",
    [
        ("public; DROP TABLE av_tune_test", "av_tune_test", 0.02, 50),
        ("public", "av_tune_test--comment", 0.02, 50),
        ("public", "123invalid", 0.02, 50),
        ("", "av_tune_test", 0.02, 50),
        (None, "av_tune_test", 0.02, 50),
        ("pg_catalog", "pg_class", 0.02, 50),
        ("information_schema", "tables", 0.02, 50),
        ("pg_toast", "pg_toast_1", 0.02, 50),
        ("agent", "audit", 0.02, 50),
        ("public", "av_tune_view", 0.02, 50),
        ("public", "av_tune_test", 0.0, 50),
        ("public", "av_tune_test", -0.05, 50),
        ("public", "av_tune_test", 0.25, 50),
        ("public", "av_tune_test", None, 50),
        ("public", "av_tune_test", 0.02, -1),
        ("public", "av_tune_test", 0.02, 10001),
        ("public", "av_tune_test", 0.02, None),
    ],
)
def test_db_set_wrapper_rejects_adversarial_inputs(av_test_objects, schema, table, sf, th):
    with (
        psycopg.connect(settings.exec_dsn, autocommit=True) as exec_conn,
        pytest.raises(psycopg.errors.InvalidParameterValue),
    ):
        exec_conn.execute(
            "SELECT public.agent_set_autovacuum(%s::text, %s::text, %s::numeric, %s::integer)",
            (schema, table, sf, th),
        )


@pytest.mark.parametrize(
    "schema,table",
    [
        ("public; DROP TABLE av_tune_test", "av_tune_test"),
        ("pg_catalog", "pg_class"),
        ("information_schema", "tables"),
        ("pg_toast", "pg_toast_1"),
        ("agent", "audit"),
        ("public", "av_tune_view"),
    ],
)
def test_db_reset_wrapper_rejects_adversarial_inputs(av_test_objects, schema, table):
    with (
        psycopg.connect(settings.exec_dsn, autocommit=True) as exec_conn,
        pytest.raises(psycopg.errors.InvalidParameterValue),
    ):
        exec_conn.execute(
            "SELECT public.agent_reset_autovacuum(%s::text, %s::text)",
            (schema, table),
        )


def test_healer_end_to_end_tunes_audits_and_reverts_autovacuum(av_test_objects, monkeypatch):
    from conftest import wait_for
    from pgagent.audit import store
    from pgagent.checks.health import check_tables
    from pgagent.executor import execute, snapshot, verify_postcondition
    from pgagent.healer import handle
    from pgagent.policy import evaluate
    from pgagent.schemas import (
        ActionId,
        AuditRecord,
        FindingType,
        ProposedAction,
        RiskTier,
        Verdict,
    )
    from pgagent.tools.db import store_conn

    monkeypatch.setattr(settings, "autovacuum_lag_min_dead", 100)
    monkeypatch.setattr(settings, "cooldown_s", 0)

    # Set an unrelated reloption (fillfactor=90) and generate dead tuples on av_tune_test
    with psycopg.connect(LAB_OWNER_DSN, autocommit=True) as owner:
        owner.execute("ALTER TABLE public.av_tune_test SET (fillfactor = 90)")
        owner.execute(
            "INSERT INTO public.av_tune_test (id, pad) "
            "SELECT g, repeat('x', 20) FROM generate_series(1, 200) g"
        )
        for i in range(3):
            owner.execute("UPDATE public.av_tune_test SET pad = repeat(%s, 20)", (str(i),))

    with ro_conn() as ro, store_conn() as sconn:
        wait_for(
            lambda: any(
                f.type == FindingType.AUTOVACUUM_LAG and f.target == "public.av_tune_test"
                for f in check_tables(ro)
            ),
            "check_tables to emit AUTOVACUUM_LAG for public.av_tune_test",
        )
        lag_findings = [
            f for f in check_tables(ro)
            if f.type == FindingType.AUTOVACUUM_LAG and f.target == "public.av_tune_test"
        ]
        assert len(lag_findings) == 1
        finding = lag_findings[0]

        handle(finding, ro, sconn)

        # Verify live reloptions updated while preserving fillfactor=90
        tuned_opts = _reloptions(ro, "public", "av_tune_test") or []
        assert "fillfactor=90" in tuned_opts
        assert f"autovacuum_vacuum_scale_factor={settings.autovacuum_tune_scale_factor}" in tuned_opts
        assert f"autovacuum_vacuum_threshold={settings.autovacuum_tune_threshold}" in tuned_opts

        # Detector should no longer emit AUTOVACUUM_LAG for the now-tuned table
        assert not any(
            f.type == FindingType.AUTOVACUUM_LAG and f.target == "public.av_tune_test"
            for f in check_tables(ro)
        )

        # Verify audit record in appdb.agent.audit captured prior reloptions in before_metrics
        audit_row = sconn.execute(
            "SELECT action_id, verdict, tier, status, record FROM agent.audit "
            "WHERE finding_type = 'autovacuum_lag' AND target = 'public.av_tune_test' "
            "ORDER BY ts DESC LIMIT 1"
        ).fetchone()
        assert audit_row is not None
        assert audit_row["action_id"] == "tune_autovacuum"
        assert audit_row["verdict"] == "allow"
        assert audit_row["tier"] == "medium"
        assert audit_row["status"] == "success"
        rec = audit_row["record"]
        assert rec["before_metrics"]["reloptions"] == ["fillfactor=90"]
        assert (
            f"autovacuum_vacuum_scale_factor={settings.autovacuum_tune_scale_factor}"
            in rec["after_metrics"]["reloptions"]
        )

        # Reversible reset via reset_autovacuum
        reset_action = ProposedAction(
            finding_id=finding.id,
            action_id=ActionId.RESET_AUTOVACUUM,
            proposed_by="rules",
            params={"schema_name": "public", "table": "av_tune_test"},
            rationale="revert per-table autovacuum tuning to cluster defaults",
        )
        d_reset = evaluate(reset_action, finding, ro, store=sconn)
        assert d_reset.verdict == Verdict.ALLOW
        assert d_reset.tier == RiskTier.MEDIUM

        before_reset = snapshot(reset_action, ro)
        res_reset = execute(reset_action)
        after_reset = snapshot(reset_action, ro)
        res_reset = verify_postcondition(reset_action, before_reset, after_reset, res_reset)
        assert res_reset.status == "success"

        store.record(
            AuditRecord(
                finding=finding,
                action=reset_action,
                decision=d_reset,
                before_metrics=before_reset,
                after_metrics=after_reset,
                result=res_reset,
            ),
            store=sconn,
        )

        # Verify autovacuum_vacuum_* removed and fillfactor=90 preserved
        reverted_opts = _reloptions(ro, "public", "av_tune_test") or []
        assert "fillfactor=90" in reverted_opts
        assert not any(
            o.startswith(("autovacuum_vacuum_scale_factor=", "autovacuum_vacuum_threshold="))
            for o in reverted_opts
        )


def test_healer_reset_autovacuum_entrypoint_reverts_and_audits(av_test_objects):
    from pgagent.healer import reset_autovacuum
    from pgagent.schemas import Verdict
    from pgagent.tools.db import store_conn

    with psycopg.connect(settings.exec_dsn, autocommit=True) as exec_conn:
        exec_conn.execute("SELECT public.agent_set_autovacuum('public', 'av_tune_test', 0.02, 50)")

    rec = reset_autovacuum("public.av_tune_test")
    assert rec.decision.verdict == Verdict.ALLOW
    assert rec.result is not None
    assert rec.result.status == "success"

    with ro_conn() as ro, store_conn() as sconn:
        opts = _reloptions(ro, "public", "av_tune_test") or []
        assert not any(
            o.startswith(("autovacuum_vacuum_scale_factor=", "autovacuum_vacuum_threshold="))
            for o in opts
        )
        row = sconn.execute(
            "SELECT action_id, verdict, status FROM agent.audit "
            "WHERE action_id = 'reset_autovacuum' AND target = 'public.av_tune_test' "
            "ORDER BY ts DESC LIMIT 1"
        ).fetchone()
        assert row is not None
        assert row["verdict"] == "allow"
        assert row["status"] == "success"
