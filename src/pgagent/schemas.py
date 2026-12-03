from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any, Literal
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field


def _now() -> datetime: return datetime.now(UTC)

class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")      # reject unknown fields from the LLM

class RiskTier(StrEnum):
    LOW = "low"; MEDIUM = "medium"; HIGH = "high"

class FindingType(StrEnum):
    TABLE_BLOAT = "table_bloat"
    INDEX_BLOAT = "index_bloat"
    STALE_STATS = "stale_stats"
    LOCK_WAIT = "lock_wait"
    IDLE_IN_TXN = "idle_in_txn"
    REPLICATION_LAG = "replication_lag"
    DEADLOCK = "deadlock"
    XID_WRAPAROUND = "xid_wraparound"
    CONN_EXHAUSTION = "conn_exhaustion"
    RUNAWAY_QUERY = "runaway_query"
    AUTOVACUUM_LAG = "autovacuum_lag"
    INACTIVE_REPLICATION_SLOT = "inactive_replication_slot"
    PREPARED_XACT = "prepared_xact"
    SEQUENCE_EXHAUSTION = "sequence_exhaustion"
    INDEX_WASTE = "index_waste"

class ActionId(StrEnum):                            # the whitelist; grows in step 5
    ANALYZE_TABLE = "analyze_table"
    VACUUM_TABLE = "vacuum_table"
    REINDEX_CONCURRENTLY = "reindex_concurrently"
    TERMINATE_BACKEND = "terminate_backend"
    VACUUM_FREEZE = "vacuum_freeze"
    TERMINATE_IDLE_CONN = "terminate_idle_conn"
    CANCEL_BACKEND = "cancel_backend"
    TUNE_AUTOVACUUM = "tune_autovacuum"
    RESET_AUTOVACUUM = "reset_autovacuum"

class Finding(Strict):
    id: UUID = Field(default_factory=uuid4)
    type: FindingType
    severity: Literal["info", "warning", "critical"]
    target: str                                     # e.g. "public.pgbench_accounts" or "pid:1234"
    evidence: dict[str, Any]                        # raw numbers from the tool layer
    detected_at: datetime = Field(default_factory=_now)

class ProposedAction(Strict):
    finding_id: UUID
    action_id: ActionId                             # LLM can only pick from the enum
    params: dict[str, Any] = {}
    rationale: str = ""
    proposed_by: Literal["rules", "llm"]

class CheckResult(Strict):
    name: str
    passed: bool
    detail: str = ""

class Verdict(StrEnum):
    ALLOW = "allow"          # execute autonomously
    DENY = "deny"            # blocked
    ESCALATE = "escalate"    # route to advisory copilot / human

class PolicyDecision(Strict):
    verdict: Verdict
    tier: RiskTier
    reasons: list[str]
    checks: list[CheckResult] = []

class ExecutionStatus(StrEnum):
    SUCCESS = "success"
    FAILED = "failed"
    SKIPPED = "skipped"


class ExecutionResult(Strict):
    status: ExecutionStatus
    sql_executed: str | None = None
    duration_ms: int | None = None
    error: str | None = None

class AuditRecord(Strict):
    id: UUID = Field(default_factory=uuid4)
    ts: datetime = Field(default_factory=_now)
    finding: Finding
    action: ProposedAction | None
    decision: PolicyDecision
    before_metrics: dict[str, Any] = {}
    after_metrics: dict[str, Any] = {}
    result: ExecutionResult | None = None           # None if denied/escalated
    agent_trace: list[dict[str, Any]] = []          # LLM calls/reasoning, if any

class IncidentOutcome(StrEnum):
    RESOLVED = "resolved"
    FALSE_POSITIVE = "false_positive"


class Chunk(Strict):
    id: str
    source_type: Literal["runbook", "doc", "adr", "incident_memory"]
    title: str
    content: str                                    # explicitly wrapped untrusted data context
    score: float
    topic_tags: list[str] = Field(default_factory=list)
    pg_version: str = "17"
    metadata: dict[str, Any] = Field(default_factory=dict)
    untrusted: Literal[True] = True


class DiagnosisReport(Strict):
    question: str
    root_cause: str | None                          # None when falling back to raw evidence
    evidence: list[str]
    recommended_steps: list[str]
    confidence: float = Field(ge=0, le=1)
    samples_agreeing: int = 0
    samples_total: int = 0
    critic_passed: bool | None = None
    fallback_used: bool = False                     # True = "here's the evidence, no guess"
