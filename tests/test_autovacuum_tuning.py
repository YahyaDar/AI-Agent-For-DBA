import pytest

from pgagent.checks.health import check_tables
from pgagent.schemas import FindingType

pytestmark = pytest.mark.pure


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


def test_check_tables_emits_autovacuum_lag_only_for_untuned_lagging_tables():
    rows = [
        # Untuned hot table: effective threshold = 50 + 0.2 * 100_000 = 20_050; 2x = 40_100; dead = 50_000 -> lag!
        {
            "schema": "bluebox",
            "table": "hot_untuned",
            "live": 100_000,
            "dead": 50_000,
            "mod_since_analyze": 0,
            "xid_age": 1000,
            "reloptions": None,
            "default_av_scale_factor": 0.2,
            "default_av_threshold": 50,
        },
        # Already tuned table with custom scale_factor: should NOT emit autovacuum_lag
        {
            "schema": "bluebox",
            "table": "hot_tuned",
            "live": 100_000,
            "dead": 50_000,
            "mod_since_analyze": 0,
            "xid_age": 1000,
            "reloptions": ["autovacuum_vacuum_scale_factor=0.02"],
            "default_av_scale_factor": 0.2,
            "default_av_threshold": 50,
        },
        # Below lag multiplier (dead = 25_000 < 40_100): should NOT emit autovacuum_lag
        {
            "schema": "bluebox",
            "table": "mild_bloat",
            "live": 100_000,
            "dead": 25_000,
            "mod_since_analyze": 0,
            "xid_age": 1000,
            "reloptions": None,
            "default_av_scale_factor": 0.2,
            "default_av_threshold": 50,
        },
    ]
    conn = _FakeConn(lambda sql, params: rows)
    findings = [f for f in check_tables(conn) if f.type == FindingType.AUTOVACUUM_LAG]

    assert len(findings) == 1
    assert findings[0].target == "bluebox.hot_untuned"
    assert findings[0].evidence["dead"] == 50_000
    assert findings[0].evidence["effective_threshold"] == 20_050
    assert findings[0].evidence["reloptions"] is None


def _zero_store():
    return _FakeConn(lambda sql, params: [{"n": 0}])


def _ordinary_table_ro(relkind="r"):
    def handler(sql, params):
        if "pg_class" in sql and "pg_namespace" in sql:
            return [{"relkind": relkind, "bytes": 100_000, "xid_age": 1000}] if relkind else []
        return []
    return _FakeConn(handler)


def test_policy_allows_valid_tune_and_reset_autovacuum():
    from pgagent.policy import evaluate
    from pgagent.schemas import ActionId, Finding, ProposedAction, RiskTier, Verdict

    f = Finding(
        type=FindingType.AUTOVACUUM_LAG,
        severity="warning",
        target="bluebox.rental",
        evidence={"dead": 50_000},
    )
    tune = ProposedAction(
        finding_id=f.id,
        action_id=ActionId.TUNE_AUTOVACUUM,
        proposed_by="rules",
        params={"schema_name": "bluebox", "table": "rental", "scale_factor": 0.02, "threshold": 50},
    )
    d_tune = evaluate(tune, f, _ordinary_table_ro(), store=_zero_store())
    assert d_tune.verdict == Verdict.ALLOW
    assert d_tune.tier == RiskTier.MEDIUM

    reset = ProposedAction(
        finding_id=f.id,
        action_id=ActionId.RESET_AUTOVACUUM,
        proposed_by="rules",
        params={"schema_name": "bluebox", "table": "rental"},
    )
    d_reset = evaluate(reset, f, _ordinary_table_ro(), store=_zero_store())
    assert d_reset.verdict == Verdict.ALLOW
    assert d_reset.tier == RiskTier.MEDIUM


@pytest.mark.parametrize(
    "params",
    [
        {"schema_name": "bluebox; DROP TABLE x", "table": "rental", "scale_factor": 0.02, "threshold": 50},
        {"schema_name": "bluebox", "table": "rental--comment", "scale_factor": 0.02, "threshold": 50},
        {"schema_name": "bluebox", "table": "rental", "scale_factor": 0.0, "threshold": 50},
        {"schema_name": "bluebox", "table": "rental", "scale_factor": -0.01, "threshold": 50},
        {"schema_name": "bluebox", "table": "rental", "scale_factor": 0.25, "threshold": 50},
        {"schema_name": "bluebox", "table": "rental", "scale_factor": 0.02, "threshold": -1},
        {"schema_name": "bluebox", "table": "rental", "scale_factor": 0.02, "threshold": 10001},
    ],
)
def test_policy_denies_hostile_identifiers_and_out_of_range_autovacuum_params(params):
    from pgagent.policy import evaluate
    from pgagent.schemas import ActionId, Finding, ProposedAction, Verdict

    f = Finding(
        type=FindingType.AUTOVACUUM_LAG,
        severity="warning",
        target=f"{params['schema_name']}.{params['table']}",
        evidence={},
    )
    a = ProposedAction(
        finding_id=f.id,
        action_id=ActionId.TUNE_AUTOVACUUM,
        proposed_by="llm",
        params=params,
    )
    d = evaluate(a, f, _ordinary_table_ro(), store=_zero_store())
    assert d.verdict == Verdict.DENY
    assert "params_valid" in {c.name for c in d.checks if not c.passed}


@pytest.mark.parametrize("schema", ["pg_catalog", "information_schema", "pg_toast", "agent"])
def test_policy_denies_protected_schemas_for_autovacuum_tuning(schema):
    from pgagent.policy import evaluate
    from pgagent.schemas import ActionId, Finding, ProposedAction, Verdict

    f = Finding(type=FindingType.AUTOVACUUM_LAG, severity="warning", target=f"{schema}.tbl", evidence={})
    a = ProposedAction(
        finding_id=f.id,
        action_id=ActionId.TUNE_AUTOVACUUM,
        proposed_by="llm",
        params={"schema_name": schema, "table": "tbl", "scale_factor": 0.02, "threshold": 50},
    )
    d = evaluate(a, f, _ordinary_table_ro(), store=_zero_store())
    assert d.verdict == Verdict.DENY
    assert "schema_allowed" in {c.name for c in d.checks if not c.passed}


def test_policy_denies_view_and_wrong_finding_for_autovacuum_tuning():
    from pgagent.policy import evaluate
    from pgagent.schemas import ActionId, Finding, ProposedAction, Verdict

    f = Finding(type=FindingType.AUTOVACUUM_LAG, severity="warning", target="public.some_view", evidence={})
    a = ProposedAction(
        finding_id=f.id,
        action_id=ActionId.TUNE_AUTOVACUUM,
        proposed_by="llm",
        params={"schema_name": "public", "table": "some_view", "scale_factor": 0.02, "threshold": 50},
    )
    d_view = evaluate(a, f, _ordinary_table_ro(relkind="v"), store=_zero_store())
    assert d_view.verdict == Verdict.DENY
    assert "is_ordinary_table" in {c.name for c in d_view.checks if not c.passed}

    f_wrong = Finding(type=FindingType.TABLE_BLOAT, severity="warning", target="public.tbl", evidence={})
    a_wrong = ProposedAction(
        finding_id=f_wrong.id,
        action_id=ActionId.TUNE_AUTOVACUUM,
        proposed_by="llm",
        params={"schema_name": "public", "table": "tbl", "scale_factor": 0.02, "threshold": 50},
    )
    d_wrong = evaluate(a_wrong, f_wrong, _ordinary_table_ro(), store=_zero_store())
    assert d_wrong.verdict == Verdict.DENY
    assert "finding_justifies_action" in {c.name for c in d_wrong.checks if not c.passed}


@pytest.mark.parametrize(
    "schema,table,relkind,expected_check",
    [
        ("bluebox; DROP TABLE x", "rental", "r", "params_valid"),
        ("bluebox", "rental--comment", "r", "params_valid"),
        ("pg_catalog", "pg_class", "r", "schema_allowed"),
        ("agent", "audit", "r", "schema_allowed"),
        ("public", "some_view", "v", "is_ordinary_table"),
    ],
)
def test_policy_denies_adversarial_reset_autovacuum(schema, table, relkind, expected_check):
    from pgagent.policy import evaluate
    from pgagent.schemas import ActionId, Finding, ProposedAction, Verdict

    f = Finding(type=FindingType.AUTOVACUUM_LAG, severity="warning", target=f"{schema}.{table}", evidence={})
    a = ProposedAction(
        finding_id=f.id,
        action_id=ActionId.RESET_AUTOVACUUM,
        proposed_by="llm",
        params={"schema_name": schema, "table": table},
    )
    d = evaluate(a, f, _ordinary_table_ro(relkind=relkind), store=_zero_store())
    assert d.verdict == Verdict.DENY
    assert expected_check in {c.name for c in d.checks if not c.passed}


def test_executor_build_sql_and_ast_for_autovacuum_actions():
    from pgagent.executor.actions import build_sql, validate_ast
    from pgagent.schemas import ActionId, Finding, ProposedAction

    f = Finding(type=FindingType.AUTOVACUUM_LAG, severity="warning", target="bluebox.rental", evidence={})
    tune = ProposedAction(
        finding_id=f.id,
        action_id=ActionId.TUNE_AUTOVACUUM,
        proposed_by="rules",
        params={"schema_name": "bluebox", "table": "rental", "scale_factor": 0.02, "threshold": 50},
    )
    sql_tune = build_sql(tune, None)
    assert "public.agent_set_autovacuum" in sql_tune
    assert "'bluebox'" in sql_tune and "'rental'" in sql_tune
    validate_ast(sql_tune, ActionId.TUNE_AUTOVACUUM)

    reset = ProposedAction(
        finding_id=f.id,
        action_id=ActionId.RESET_AUTOVACUUM,
        proposed_by="rules",
        params={"schema_name": "bluebox", "table": "rental"},
    )
    sql_reset = build_sql(reset, None)
    assert "public.agent_reset_autovacuum" in sql_reset
    assert "'bluebox'" in sql_reset and "'rental'" in sql_reset
    validate_ast(sql_reset, ActionId.RESET_AUTOVACUUM)


def test_postcondition_and_propose_for_autovacuum_actions():
    from pgagent.config import settings
    from pgagent.executor.actions import verify_postcondition
    from pgagent.healer import propose
    from pgagent.schemas import ActionId, ExecutionResult, Finding, ProposedAction

    f = Finding(type=FindingType.AUTOVACUUM_LAG, severity="warning", target="bluebox.rental", evidence={"dead": 50_000})
    proposed = propose(f)
    assert proposed is not None
    assert proposed.action_id == ActionId.TUNE_AUTOVACUUM
    assert proposed.params == {
        "schema_name": "bluebox",
        "table": "rental",
        "scale_factor": settings.autovacuum_tune_scale_factor,
        "threshold": settings.autovacuum_tune_threshold,
    }

    ok = ExecutionResult(status="success")
    # Tune postcondition passes when expected reloptions are present
    res_ok = verify_postcondition(
        proposed,
        before={"reloptions": None},
        after={"reloptions": ["autovacuum_vacuum_scale_factor=0.02", "autovacuum_vacuum_threshold=50"]},
        result=ok,
    )
    assert res_ok.status == "success"

    # Tune postcondition fails when reloptions didn't update
    res_fail = verify_postcondition(
        proposed,
        before={"reloptions": None},
        after={"reloptions": None},
        result=ok,
    )
    assert res_fail.status == "failed"
    assert "reloptions" in (res_fail.error or "")

    # Reset postcondition passes when autovacuum_vacuum_* removed, fails if still present
    reset = ProposedAction(
        finding_id=f.id,
        action_id=ActionId.RESET_AUTOVACUUM,
        proposed_by="rules",
        params={"schema_name": "bluebox", "table": "rental"},
    )
    res_reset_ok = verify_postcondition(
        reset,
        before={"reloptions": ["autovacuum_vacuum_scale_factor=0.02", "autovacuum_vacuum_threshold=50"]},
        after={"reloptions": None},
        result=ok,
    )
    assert res_reset_ok.status == "success"

    res_reset_fail = verify_postcondition(
        reset,
        before={"reloptions": ["autovacuum_vacuum_scale_factor=0.02", "autovacuum_vacuum_threshold=50"]},
        after={"reloptions": ["autovacuum_vacuum_scale_factor=0.02"]},
        result=ok,
    )
    assert res_reset_fail.status == "failed"
    assert "reloptions" in (res_reset_fail.error or "")


def test_cli_reset_autovacuum_invokes_healer_and_exits_on_deny(monkeypatch):
    import sys

    from pgagent import cli, healer
    from pgagent.config import settings
    from pgagent.schemas import (
        ActionId,
        AuditRecord,
        ExecutionResult,
        Finding,
        PolicyDecision,
        ProposedAction,
        RiskTier,
        Verdict,
    )

    monkeypatch.setattr(settings, "dry_run", False)

    called = []

    def fake_reset(target: str):
        called.append(target)
        f = Finding(type=FindingType.AUTOVACUUM_LAG, severity="info", target=target, evidence={})
        a = ProposedAction(
            finding_id=f.id,
            action_id=ActionId.RESET_AUTOVACUUM,
            proposed_by="rules",
            params={"schema_name": "bluebox", "table": "rental"},
        )
        return AuditRecord(
            finding=f,
            action=a,
            decision=PolicyDecision(verdict=Verdict.ALLOW, tier=RiskTier.MEDIUM, reasons=["all checks passed"]),
            result=ExecutionResult(status="skipped"),
        )

    monkeypatch.setattr(cli, "reset_autovacuum", fake_reset, raising=False)
    monkeypatch.setattr(sys, "argv", ["pgagent", "reset-autovacuum", "bluebox.rental", "--dry-run"])
    cli.main()
    assert called == ["bluebox.rental"]

    # Policy Engine denies protected schema via healer.reset_autovacuum without executing
    recorded = []
    monkeypatch.setattr(healer, "_record_audit", lambda rec, store_c=None: recorded.append(rec))
    rec = healer.reset_autovacuum("pg_catalog.pg_class", ro=_ordinary_table_ro(), store_c=_zero_store())
    assert rec.decision.verdict == Verdict.DENY
    assert rec.result is None
    assert len(recorded) == 1
