from contextlib import contextmanager
from datetime import UTC, datetime
from unittest.mock import patch
from uuid import uuid4

import pytest

from pgagent import cli, healer
from pgagent.audit import store as audit_store
from pgagent.schemas import (
    ActionId,
    AuditRecord,
    CheckResult,
    Finding,
    FindingType,
    PolicyDecision,
    RiskTier,
    Verdict,
)

pytestmark = pytest.mark.pure


def test_healer_high_risk_escalation_emits_structured_alert_and_cli_hint(capsys, monkeypatch):
    recorded: list[AuditRecord] = []
    monkeypatch.setattr(healer, "_record_audit", lambda rec, store_c=None: recorded.append(rec))

    finding = Finding(
        type=FindingType.LOCK_WAIT,
        severity="critical",
        target="pid:4242",
        evidence={
            "blocker_pid": 4242,
            "direct_waiters": 2,
            "transitive_waiters": 5,
            "max_wait_s": 18.5,
        },
    )

    healer.handle(finding, ro=None, store_c=None)

    assert len(recorded) == 1
    rec = recorded[0]
    assert rec.decision.verdict == Verdict.ESCALATE
    assert rec.decision.tier == RiskTier.HIGH
    assert rec.action is None

    out = capsys.readouterr().out
    assert "[ESCALATE ALERT]" in out
    assert str(rec.id) in out
    assert str(finding.id) in out
    assert finding.type.value in out
    assert finding.target in out
    assert "no autonomous action defined" in out
    assert "blocker_pid" in out
    assert "4242" in out
    assert f"pgagent diagnose --finding-id {finding.id}" in out


def test_healer_policy_escalate_verdict_emits_structured_alert_without_executing(capsys, monkeypatch):
    recorded: list[AuditRecord] = []
    monkeypatch.setattr(healer, "_record_audit", lambda rec, store_c=None: recorded.append(rec))

    escalate_decision = PolicyDecision(
        verdict=Verdict.ESCALATE,
        tier=RiskTier.MEDIUM,
        reasons=["vacuum_futility: OldestXmin pinned by prepared transaction gid='orphan_tx'"],
        checks=[
            CheckResult(
                name="vacuum_futility",
                passed=False,
                detail="OldestXmin pinned by prepared transaction gid='orphan_tx'",
            )
        ],
    )
    monkeypatch.setattr(healer, "evaluate", lambda action, f, ro, store=None: escalate_decision)

    finding = Finding(
        type=FindingType.XID_WRAPAROUND,
        severity="critical",
        target="public.orders",
        evidence={"xid_age": 180_000_000, "relfrozenxid": 12345},
    )

    with patch.object(healer, "execute") as mock_execute:
        healer.handle(finding, ro=object(), store_c=None)
        mock_execute.assert_not_called()

    assert len(recorded) == 1
    rec = recorded[0]
    assert rec.decision.verdict == Verdict.ESCALATE
    assert rec.action is not None
    assert rec.action.action_id == ActionId.VACUUM_FREEZE

    out = capsys.readouterr().out
    assert "[ESCALATE ALERT]" in out
    assert str(rec.id) in out
    assert str(finding.id) in out
    assert "xid_wraparound" in out
    assert "public.orders" in out
    assert "vacuum_futility" in out
    assert "180000000" in out
    assert f"pgagent diagnose --finding-id {finding.id}" in out


def test_healer_deny_verdict_does_not_emit_escalate_alert(capsys, monkeypatch):
    recorded: list[AuditRecord] = []
    monkeypatch.setattr(healer, "_record_audit", lambda rec, store_c=None: recorded.append(rec))

    deny_decision = PolicyDecision(
        verdict=Verdict.DENY,
        tier=RiskTier.LOW,
        reasons=["rate_limit: exceeded 20/hr"],
    )
    monkeypatch.setattr(healer, "evaluate", lambda action, f, ro, store=None: deny_decision)

    finding = Finding(
        type=FindingType.TABLE_BLOAT,
        severity="warning",
        target="public.orders",
        evidence={"dead_tup": 50_000, "dead_ratio": 0.4},
    )

    healer.handle(finding, ro=object(), store_c=None)

    assert len(recorded) == 1
    out = capsys.readouterr().out
    assert "[ESCALATE ALERT]" not in out
    assert "[deny]" in out


class _FakeCursor:
    def __init__(self, rows):
        self._rows = rows

    def fetchall(self):
        return list(self._rows)

    def fetchone(self):
        return self._rows[0] if self._rows else None


class _RecordingConn:
    def __init__(self, rows):
        self.rows = rows
        self.calls: list[tuple[str, tuple]] = []

    def execute(self, sql, params=()):
        self.calls.append((sql, params))
        return _FakeCursor(self.rows)


def test_audit_store_list_escalations_filters_verdict_and_returns_metadata():
    audit_id = uuid4()
    finding_id = str(uuid4())
    ts = datetime(2026, 11, 30, 12, 0, 0, tzinfo=UTC)
    conn = _RecordingConn(
        [
            {
                "audit_id": audit_id,
                "finding_id": finding_id,
                "ts": ts,
                "finding_type": "prepared_xact",
                "severity": "critical",
                "target": "prepared_xact:orphan_42",
                "action_id": None,
                "tier": "high",
                "reasons": ["no autonomous action defined: route to advisory copilot / human"],
                "evidence": {"gid": "orphan_42", "age_s": 612.0},
            }
        ]
    )

    rows = audit_store.list_escalations(store=conn, n=15)

    assert len(conn.calls) == 1
    sql, params = conn.calls[0]
    assert "verdict = 'escalate'" in sql.lower() or "verdict='escalate'" in sql.lower()
    assert "not exists" in sql.lower()
    assert "agent.incidents" in sql.lower()
    assert "order by a.ts desc" in sql.lower()
    assert params == (15,)
    assert len(rows) == 1
    assert rows[0]["audit_id"] == audit_id
    assert rows[0]["finding_id"] == finding_id
    assert rows[0]["finding_type"] == "prepared_xact"
    assert rows[0]["evidence"]["gid"] == "orphan_42"

    # open_only=False omits the resolved-incident filter
    audit_store.list_escalations(store=conn, n=10, open_only=False)
    sql_all, params_all = conn.calls[1]
    assert "not exists" not in sql_all.lower()
    assert params_all == (10,)


def test_cli_escalations_lists_escalated_records_and_diagnose_hint(capsys, monkeypatch):
    finding_id = str(uuid4())
    audit_id = uuid4()
    ts = datetime(2026, 11, 30, 12, 34, 56, tzinfo=UTC)

    @contextmanager
    def _fake_store_conn():
        yield object()

    captured_args = {}

    def _fake_list_escalations(store=None, n=20, *, open_only=True):
        captured_args["n"] = n
        captured_args["open_only"] = open_only
        return [
            {
                "audit_id": audit_id,
                "finding_id": finding_id,
                "ts": ts,
                "finding_type": "inactive_replication_slot",
                "severity": "critical",
                "target": "slot:stale_slot",
                "action_id": None,
                "tier": "high",
                "reasons": ["no autonomous action defined: route to advisory copilot / human"],
                "evidence": {"slot_name": "stale_slot", "retained_wal_bytes": 536870912},
            }
        ]

    monkeypatch.setattr(cli, "store_conn", _fake_store_conn)
    monkeypatch.setattr(cli, "list_escalations", _fake_list_escalations)
    monkeypatch.setattr("sys.argv", ["pgagent", "escalations", "-n", "5"])

    cli.main()

    assert captured_args == {"n": 5, "open_only": True}
    out = capsys.readouterr().out
    assert finding_id in out
    assert "inactive_replication_slot" in out
    assert "slot:stale_slot" in out
    assert f"pgagent diagnose --finding-id {finding_id}" in out


def test_cli_escalations_prints_empty_message_when_none(capsys, monkeypatch):
    @contextmanager
    def _fake_store_conn():
        yield object()

    monkeypatch.setattr(cli, "store_conn", _fake_store_conn)
    monkeypatch.setattr(cli, "list_escalations", lambda store=None, n=20, *, open_only=True: [])
    monkeypatch.setattr("sys.argv", ["pgagent", "escalations"])

    cli.main()

    out = capsys.readouterr().out
    assert "0 escalation(s)" in out

