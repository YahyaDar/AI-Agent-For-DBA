import json
import time
from dataclasses import dataclass, field

from pgagent.audit import store
from pgagent.checks import run_all_checks
from pgagent.config import settings
from pgagent.executor import execute, snapshot, verify_postcondition
from pgagent.policy import evaluate
from pgagent.policy.catalog import CATALOG
from pgagent.schemas import (
    ActionId,
    AuditRecord,
    Finding,
    FindingType,
    PolicyDecision,
    ProposedAction,
    RiskTier,
    Verdict,
)
from pgagent.tools.db import ro_conn, store_conn


def propose(f: Finding) -> ProposedAction | None:
    """Rules-based proposer (the LLM proposer replaces this later). None = no autonomous fix exists."""
    if f.type in (FindingType.TABLE_BLOAT, FindingType.STALE_STATS):
        schema, table = f.target.split(".", 1)
        aid = ActionId.VACUUM_TABLE if f.type == FindingType.TABLE_BLOAT else ActionId.ANALYZE_TABLE
        return ProposedAction(finding_id=f.id, action_id=aid, proposed_by="rules",
                              params={"schema_name": schema, "table": table},
                              rationale=f"{f.type.value} detected")
    if f.type == FindingType.XID_WRAPAROUND:
        schema, table = f.target.split(".", 1)
        return ProposedAction(finding_id=f.id, action_id=ActionId.VACUUM_FREEZE, proposed_by="rules",
                              params={"schema_name": schema, "table": table},
                              rationale=f"{f.type.value} detected")
    if f.type == FindingType.INDEX_BLOAT:
        schema, table = f.target.split(".", 1)
        return ProposedAction(finding_id=f.id, action_id=ActionId.REINDEX_CONCURRENTLY, proposed_by="rules",
                              params={"schema_name": schema, "table": table},
                              rationale=f"{f.type.value} detected")
    if f.type == FindingType.AUTOVACUUM_LAG:
        schema, table = f.target.split(".", 1)
        return ProposedAction(
            finding_id=f.id,
            action_id=ActionId.TUNE_AUTOVACUUM,
            proposed_by="rules",
            params={
                "schema_name": schema,
                "table": table,
                "scale_factor": settings.autovacuum_tune_scale_factor,
                "threshold": settings.autovacuum_tune_threshold,
            },
            rationale=f"{f.type.value} detected",
        )
    if f.type == FindingType.IDLE_IN_TXN:
        return ProposedAction(finding_id=f.id, action_id=ActionId.TERMINATE_BACKEND, proposed_by="rules",
                              params={"pid": f.evidence["pid"]}, rationale="long idle-in-transaction session")
    if f.type == FindingType.CONN_EXHAUSTION:
        pid = f.evidence.get("pid")
        if pid is None:
            return None
        return ProposedAction(finding_id=f.id, action_id=ActionId.TERMINATE_IDLE_CONN, proposed_by="rules",
                              params={"pid": pid}, rationale="reclaim allowlisted idle connection under pressure")
    if f.type == FindingType.RUNAWAY_QUERY:
        return ProposedAction(finding_id=f.id, action_id=ActionId.CANCEL_BACKEND, proposed_by="rules",
                              params={"pid": f.evidence["pid"]}, rationale="cancel long-running active query")
    return None


def finding_tier(f: Finding) -> RiskTier:
    """Resolve the Risk Tier associated with a Finding via the rules proposer and action catalog."""
    action = propose(f)
    if action is None:
        return RiskTier.HIGH
    spec = CATALOG.get(action.action_id)
    return spec.tier if spec is not None else RiskTier.HIGH


def _record_audit(rec: AuditRecord, store_c=None) -> None:
    if store_c is not None:
        store.record(rec, store=store_c)
    else:
        store.record(rec)


def _summarize_evidence(evidence: dict, max_len: int = 400) -> str:
    raw = json.dumps(evidence, sort_keys=True, separators=(",", ":"), default=str)
    if len(raw) <= max_len:
        return raw
    return raw[: max_len - 3] + "..."


def format_escalation_alert(rec: AuditRecord) -> str:
    """Format a structured immediate Escalation Alert for an escalated AuditRecord (ADR-0003)."""
    reasons = "; ".join(rec.decision.reasons) if rec.decision.reasons else "-"
    evidence_summary = _summarize_evidence(rec.finding.evidence)
    return (
        f"[ESCALATE ALERT] "
        f"audit_id={rec.id} "
        f"finding_id={rec.finding.id} "
        f"finding_type={rec.finding.type.value} "
        f"severity={rec.finding.severity} "
        f"target={rec.finding.target} "
        f"tier={rec.decision.tier.value} "
        f"reasons={reasons!r} "
        f"evidence={evidence_summary} "
        f"next='pgagent diagnose --finding-id {rec.finding.id}'"
    )


def emit_escalation_alert(rec: AuditRecord) -> str:
    """Immediately emit an Escalation Alert without blocking the Healer loop on LLM calls."""
    message = format_escalation_alert(rec)
    print(message)
    return message


def _run_action(
    f: Finding,
    action: ProposedAction,
    ro,
    store_c=None,
    *,
    dry_run: bool | None = None,
) -> AuditRecord:
    decision = evaluate(action, f, ro, store=store_c)
    if decision.verdict != Verdict.ALLOW:
        rec = AuditRecord(finding=f, action=action, decision=decision)
        _record_audit(rec, store_c)
        if decision.verdict == Verdict.ESCALATE:
            emit_escalation_alert(rec)
        else:
            print(f"[{decision.verdict.value}] {action.action_id.value} {f.target}: {'; '.join(decision.reasons)}")
        return rec
    before = snapshot(action, ro)
    result = execute(action, dry_run=dry_run) if dry_run is not None else execute(action)
    time.sleep(1)                       # let stats settle before the after-snapshot
    after = snapshot(action, ro)
    result = verify_postcondition(action, before, after, result)
    rec = AuditRecord(finding=f, action=action, decision=decision,
                      before_metrics=before, after_metrics=after, result=result)
    _record_audit(rec, store_c)
    print(f"[allow] {action.action_id.value} {f.target} -> {result.status}"
          f"{' (' + str(result.duration_ms) + 'ms)' if result.duration_ms is not None else ''}"
          f"{' ERROR: ' + result.error if result.error else ''}")
    return rec


def handle(f: Finding, ro, store_c=None) -> AuditRecord:
    action = propose(f)
    if action is None:
        decision = PolicyDecision(verdict=Verdict.ESCALATE, tier=RiskTier.HIGH,
                                  reasons=["no autonomous action defined: route to advisory copilot / human"])
        rec = AuditRecord(finding=f, action=None, decision=decision)
        _record_audit(rec, store_c)
        emit_escalation_alert(rec)
        return rec
    return _run_action(f, action, ro, store_c)


def reset_autovacuum(
    target: str,
    ro=None,
    store_c=None,
    *,
    dry_run: bool | None = None,
) -> AuditRecord:
    """Revert per-table autovacuum tuning back to cluster defaults through the Policy Engine."""
    schema, table = target.split(".", 1) if "." in target else ("", target)
    finding = Finding(
        type=FindingType.AUTOVACUUM_LAG,
        severity="info",
        target=target,
        evidence={"source": "manual_reset"},
    )
    action = ProposedAction(
        finding_id=finding.id,
        action_id=ActionId.RESET_AUTOVACUUM,
        proposed_by="rules",
        params={"schema_name": schema, "table": table},
        rationale="revert per-table autovacuum tuning to cluster defaults",
    )
    if ro is not None:
        return _run_action(finding, action, ro, store_c, dry_run=dry_run)
    with ro_conn() as ro_c, store_conn() as sconn:
        return _run_action(finding, action, ro_c, sconn, dry_run=dry_run)


@dataclass(frozen=True)
class CycleResult:
    findings_count: int = 0
    records: list[AuditRecord] = field(default_factory=list)


def run_cycle() -> CycleResult:
    with ro_conn() as ro, store_conn() as sconn:
        findings = run_all_checks(ro)
        print(f"[cycle] {len(findings)} finding(s)")
        records: list[AuditRecord] = []
        for f in findings:
            if store.seen_recently(sconn, f, settings.cooldown_s):
                continue
            try:
                records.append(handle(f, ro, sconn))
            except Exception as e:  # noqa: BLE001 - isolate per-finding errors within a cycle
                print(f"[error] {f.type.value} {f.target}: {e}")
        return CycleResult(findings_count=len(findings), records=records)
