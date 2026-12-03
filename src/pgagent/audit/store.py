import json
from datetime import UTC, datetime
from typing import Any
from uuid import UUID, uuid4

from pgagent.schemas import (
    AuditRecord,
    DiagnosisReport,
    ExecutionStatus,
    Finding,
    FindingType,
    RiskTier,
    Verdict,
)
from pgagent.tools.db import use_store

_OPEN_ESCALATION_CLAUSE = (
    "AND NOT EXISTS ("
    "SELECT 1 FROM agent.incidents i "
    "WHERE i.finding_id = (a.record->'finding'->>'id')::uuid "
    "AND i.confirmed = TRUE "
    "AND i.outcome = 'resolved'"
    ") "
)


def record(rec: AuditRecord, store=None) -> None:
    with use_store(store) as c:
        c.execute(
            "INSERT INTO agent.audit (id, ts, finding_type, target, action_id, verdict, tier, status, record) "
            "VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s::jsonb)",
            (
                rec.id,
                rec.ts,
                rec.finding.type.value,
                rec.finding.target,
                rec.action.action_id.value if rec.action else None,
                rec.decision.verdict.value,
                rec.decision.tier.value,
                rec.result.status if rec.result else None,
                rec.model_dump_json(),
            ),
        )


def seen_recently(store, f: Finding, seconds: int) -> bool:
    with use_store(store) as c:
        return (
            c.execute(
                "SELECT 1 FROM agent.audit WHERE finding_type=%s AND target=%s "
                "AND status IS DISTINCT FROM 'skipped' "
                "AND ts > now() - make_interval(secs => %s) LIMIT 1",
                (f.type.value, f.target, seconds),
            ).fetchone()
            is not None
        )


def count_executed_last_hour(store=None, action_id: str | None = None) -> int:
    with use_store(store) as c:
        if action_id is not None:
            return c.execute(
                "SELECT count(*) AS n FROM agent.audit "
                "WHERE status='success' AND action_id=%s AND ts > now() - interval '1 hour'",
                (action_id,),
            ).fetchone()["n"]
        return c.execute(
            "SELECT count(*) AS n FROM agent.audit "
            "WHERE status='success' AND ts > now() - interval '1 hour'"
        ).fetchone()["n"]


def list_recent(store=None, n: int = 20) -> list[dict]:
    with use_store(store) as c:
        return c.execute(
            "SELECT ts, finding_type, target, action_id, verdict, tier, status, "
            "record->'decision'->'reasons' AS reasons FROM agent.audit ORDER BY ts DESC LIMIT %s",
            (n,),
        ).fetchall()


def _parse_audit_record(raw: object) -> AuditRecord:
    if isinstance(raw, str):
        return AuditRecord.model_validate_json(raw)
    return AuditRecord.model_validate(raw)


def list_recent_records(
    store=None,
    n: int = 20,
    *,
    verdict: Verdict | str | None = None,
    tier: RiskTier | str | None = None,
    finding_type: FindingType | str | None = None,
    status: ExecutionStatus | str | None = None,
) -> list[AuditRecord]:
    """Return recent full AuditRecord entries from appdb.agent.audit ordered newest first."""
    clauses: list[str] = []
    params: list[Any] = []
    if verdict is not None:
        clauses.append("verdict = %s")
        params.append(Verdict(verdict).value)
    if tier is not None:
        clauses.append("tier = %s")
        params.append(RiskTier(tier).value)
    if finding_type is not None:
        clauses.append("finding_type = %s")
        params.append(FindingType(finding_type).value)
    if status is not None:
        clauses.append("status = %s")
        params.append(ExecutionStatus(status).value)

    where_sql = f"WHERE {' AND '.join(clauses)} " if clauses else ""
    params.append(n)
    with use_store(store) as c:
        rows = c.execute(
            f"SELECT record FROM agent.audit {where_sql}ORDER BY ts DESC LIMIT %s",
            tuple(params),
        ).fetchall()
    return [_parse_audit_record(row["record"]) for row in rows]


def list_escalations(store=None, n: int = 20, *, open_only: bool = True) -> list[dict]:
    open_clause = _OPEN_ESCALATION_CLAUSE if open_only else ""
    with use_store(store) as c:
        return c.execute(
            "SELECT a.id AS audit_id, "
            "a.record->'finding'->>'id' AS finding_id, "
            "a.ts, "
            "a.finding_type, "
            "a.record->'finding'->>'severity' AS severity, "
            "a.target, "
            "a.action_id, "
            "a.tier, "
            "a.record->'decision'->'reasons' AS reasons, "
            "a.record->'finding'->'evidence' AS evidence, "
            "inc.outcome AS incident_outcome "
            "FROM agent.audit a "
            "LEFT JOIN LATERAL ("
            "SELECT i.outcome "
            "FROM agent.incidents i "
            "WHERE i.finding_id = (a.record->'finding'->>'id')::uuid "
            "AND i.confirmed = TRUE "
            "AND i.outcome IS NOT NULL "
            "ORDER BY i.confirmed_at DESC NULLS LAST, i.created_at DESC "
            "LIMIT 1"
            ") inc ON TRUE "
            "WHERE a.verdict = 'escalate' "
            f"{open_clause}"
            "ORDER BY a.ts DESC "
            "LIMIT %s",
            (n,),
        ).fetchall()


def count_open_escalations(store=None) -> int:
    """Count open escalated audit records (excluding those confirmed resolved)."""
    with use_store(store) as c:
        row = c.execute(
            "SELECT count(*) AS n "
            "FROM agent.audit a "
            "WHERE a.verdict = 'escalate' "
            f"{_OPEN_ESCALATION_CLAUSE}"
        ).fetchone()
    return int(row["n"]) if row else 0


def count_recent_verdicts(store=None, *, hours: int = 24) -> dict[str, int]:
    """Count allow, deny, and escalate verdicts in appdb.agent.audit over the last `hours` hours."""
    if hours < 1:
        raise ValueError("hours must be >= 1")
    counts = {v.value: 0 for v in Verdict}
    with use_store(store) as c:
        rows = c.execute(
            "SELECT verdict, count(*) AS n "
            "FROM agent.audit "
            "WHERE ts > now() - make_interval(hours => %s) "
            "GROUP BY verdict",
            (hours,),
        ).fetchall()
    for row in rows:
        verdict = str(row["verdict"])
        if verdict in counts:
            counts[verdict] = int(row["n"])
    return counts


def get_finding_audit(finding_id: UUID | str, store=None) -> AuditRecord | None:
    """Load the most recent AuditRecord associated with a given finding UUID."""
    parsed_id = UUID(str(finding_id))
    with use_store(store) as c:
        row = c.execute(
            "SELECT record FROM agent.audit "
            "WHERE (record->'finding'->>'id')::uuid = %s "
            "ORDER BY ts DESC "
            "LIMIT 1",
            (parsed_id,),
        ).fetchone()
    if not row:
        return None
    return _parse_audit_record(row["record"])


def record_diagnosis(
    report: DiagnosisReport,
    *,
    finding_id: UUID | str | None = None,
    live_snapshot: dict[str, Any] | None = None,
    trace: list[dict[str, Any]] | None = None,
    store=None,
) -> UUID:
    """Persist an Advisory Copilot diagnosis report and execution trace in appdb.agent.diagnoses."""
    diag_id = uuid4()
    ts = datetime.now(UTC)
    parsed_finding_id = UUID(str(finding_id)) if finding_id is not None else None
    with use_store(store) as c:
        c.execute(
            "INSERT INTO agent.diagnoses "
            "(id, ts, finding_id, question, root_cause, confidence, samples_agreeing, "
            " samples_total, critic_passed, fallback_used, report, live_snapshot, trace) "
            "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s::jsonb, %s::jsonb, %s::jsonb)",
            (
                diag_id,
                ts,
                parsed_finding_id,
                report.question,
                report.root_cause,
                report.confidence,
                report.samples_agreeing,
                report.samples_total,
                report.critic_passed,
                report.fallback_used,
                report.model_dump_json(),
                json.dumps(live_snapshot or {}, default=str),
                json.dumps(trace or [], default=str),
            ),
        )
    return diag_id


def list_diagnoses(store=None, n: int = 20) -> list[dict]:
    """List recent Advisory Copilot diagnosis records ordered newest first."""
    with use_store(store) as c:
        return c.execute(
            "SELECT id, ts, finding_id, question, root_cause, confidence, "
            "samples_agreeing, samples_total, critic_passed, fallback_used, "
            "report, live_snapshot, trace "
            "FROM agent.diagnoses "
            "ORDER BY ts DESC "
            "LIMIT %s",
            (n,),
        ).fetchall()


def list_incidents(store=None, n: int = 20) -> list[dict]:
    """List recent Incident Memory entries from appdb.agent.incidents ordered newest first."""
    with use_store(store) as c:
        return c.execute(
            "SELECT id, finding_id, finding_type, target, title, diagnosis_summary, remediation, "
            "outcome, confirmed, confirmed_by, confirmed_at, topic_tags, pg_version, "
            "metadata, created_at "
            "FROM agent.incidents "
            "ORDER BY created_at DESC "
            "LIMIT %s",
            (n,),
        ).fetchall()
