from __future__ import annotations

import json
from datetime import datetime
from typing import Any, Literal
from uuid import UUID

from pydantic import Field, field_validator, model_validator

from pgagent.copilot.pipeline import EscalatedStatus
from pgagent.policy.catalog import IDENT
from pgagent.schemas import (
    ActionId,
    AuditRecord,
    DiagnosisReport,
    FindingType,
    IncidentOutcome,
    RiskTier,
    Strict,
)


class DatabaseConnectivity(Strict):
    connected: bool
    database: str
    role: str
    error: str | None = None


class ConfigSummary(Strict):
    dry_run: bool
    cooldown_s: int
    max_actions_per_hour: int
    llm_model: str
    llm_configured: bool
    copilot_samples: int
    copilot_confidence_threshold: float
    copilot_rag_top_k: int


class HealthResponse(Strict):
    status: Literal["ok", "degraded"]
    bluebox: DatabaseConnectivity
    appdb: DatabaseConnectivity
    config: ConfigSummary


class HealerStateSummary(Strict):
    running: bool
    every_s: int | None = None
    dry_run: bool
    last_run_at: datetime | None = None
    next_run_at: datetime | None = None
    last_error: str | None = None


class SeverityCounts(Strict):
    critical: int = 0
    warning: int = 0
    info: int = 0


class TierCounts(Strict):
    low: int = 0
    medium: int = 0
    high: int = 0


class ActiveFindingsSummary(Strict):
    total: int = 0
    by_severity: SeverityCounts = Field(default_factory=SeverityCounts)
    by_tier: TierCounts = Field(default_factory=TierCounts)


class RateLimitSummary(Strict):
    actions_last_hour: int = 0
    max_actions_per_hour: int


class VerdictBreakdown(Strict):
    allow: int = 0
    deny: int = 0
    escalate: int = 0


class SummaryResponse(Strict):
    status: Literal["ok", "degraded"]
    bluebox: DatabaseConnectivity
    appdb: DatabaseConnectivity
    llm_configured: bool
    llm_model: str
    healer: HealerStateSummary
    open_escalations: int
    active_findings: ActiveFindingsSummary
    rate_limit: RateLimitSummary
    recent_verdicts: VerdictBreakdown


class EscalationItem(Strict):
    audit_id: UUID
    finding_id: UUID
    ts: datetime
    finding_type: FindingType
    severity: Literal["info", "warning", "critical"]
    target: str
    action_id: ActionId | None = None
    tier: RiskTier
    reasons: list[str] = Field(default_factory=list)
    evidence: dict[str, Any] = Field(default_factory=dict)
    still_active: bool
    live_status: EscalatedStatus
    live_evidence: dict[str, Any] | None = None
    active_targets: list[str] = Field(default_factory=list)
    incident_outcome: IncidentOutcome | None = None


class DiagnoseRequest(Strict):
    finding_id: UUID | None = None
    question: str | None = None
    samples: int | None = Field(default=None, ge=1, le=10)

    @model_validator(mode="after")
    def _require_finding_or_question(self) -> DiagnoseRequest:
        has_question = bool(self.question and self.question.strip())
        if self.finding_id is None and not has_question:
            raise ValueError("Provide either finding_id or a non-empty question")
        return self


class IncidentConfirmRequest(Strict):
    finding_id: UUID | None = None
    finding_type: FindingType | None = None
    target: str | None = None
    title: str = Field(min_length=1)
    diagnosis_summary: str = Field(min_length=1)
    remediation: str = Field(min_length=1)
    outcome: IncidentOutcome
    confirmed_by: str = Field(min_length=1)
    topic_tags: list[str] | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)

    @model_validator(mode="after")
    def _validate_fields(self) -> IncidentConfirmRequest:
        for field_name in ("title", "diagnosis_summary", "remediation", "confirmed_by"):
            val = getattr(self, field_name)
            stripped = val.strip()
            if not stripped:
                raise ValueError(f"{field_name} must not be blank")
            setattr(self, field_name, stripped)
        if self.target is not None:
            stripped_target = self.target.strip()
            if not stripped_target:
                raise ValueError("target must not be blank when provided")
            self.target = stripped_target
        if self.finding_id is None and (self.finding_type is None or self.target is None):
            raise ValueError("Provide finding_id, or both finding_type and target")
        return self


class IncidentConfirmResponse(Strict):
    id: UUID
    finding_id: UUID | None = None
    finding_type: FindingType
    target: str
    title: str
    outcome: IncidentOutcome
    confirmed: Literal[True] = True
    confirmed_by: str


class HealerLogEntry(Strict):
    ts: datetime
    line: str


class HealerOnceRequest(Strict):
    dry_run: bool = False


class HealerOnceResponse(Strict):
    records: list[AuditRecord] = Field(default_factory=list)
    findings_count: int = Field(ge=0)
    logs: list[HealerLogEntry] = Field(default_factory=list)


class HealerStartRequest(Strict):
    every_s: int = Field(default=30, ge=5)
    dry_run: bool = False


class HealerStatus(HealerStateSummary):
    recent_logs: list[HealerLogEntry] = Field(default_factory=list)

    def to_summary(self) -> HealerStateSummary:
        return HealerStateSummary.model_validate(self.model_dump(exclude={"recent_logs"}))


class SeedKBResponse(Strict):
    seeded_chunks: int = Field(ge=0)


_IDENT_BODY = IDENT.removeprefix("^").removesuffix("$")
TARGET_TABLE_PATTERN = rf"^{_IDENT_BODY}\.{_IDENT_BODY}$"


class ResetAutovacuumRequest(Strict):
    target: str = Field(pattern=TARGET_TABLE_PATTERN)
    dry_run: bool = False


class DiagnosisRecordItem(Strict):
    id: UUID
    ts: datetime
    finding_id: UUID | None = None
    question: str
    root_cause: str | None = None
    confidence: float = Field(ge=0, le=1)
    samples_agreeing: int = 0
    samples_total: int = 0
    critic_passed: bool | None = None
    fallback_used: bool = False
    report: DiagnosisReport | None = None
    live_snapshot: dict[str, Any] = Field(default_factory=dict)
    trace: list[dict[str, Any]] = Field(default_factory=list)

    @field_validator("report", mode="before")
    @classmethod
    def _decode_report(cls, value: object) -> object:
        if isinstance(value, str):
            return json.loads(value)
        return value

    @field_validator("live_snapshot", mode="before")
    @classmethod
    def _decode_live_snapshot(cls, value: object) -> object:
        if value is None:
            return {}
        if isinstance(value, str):
            return json.loads(value)
        return value

    @field_validator("trace", mode="before")
    @classmethod
    def _decode_trace(cls, value: object) -> object:
        if value is None:
            return []
        if isinstance(value, str):
            return json.loads(value)
        return value


class IncidentMemoryItem(Strict):
    id: UUID
    finding_id: UUID | None = None
    finding_type: FindingType
    target: str
    title: str
    diagnosis_summary: str
    remediation: str
    outcome: IncidentOutcome | None = None
    confirmed: bool
    confirmed_by: str | None = None
    confirmed_at: datetime | None = None
    topic_tags: list[str] = Field(default_factory=list)
    pg_version: str = "17"
    metadata: dict[str, Any] = Field(default_factory=dict)
    created_at: datetime

    @field_validator("metadata", mode="before")
    @classmethod
    def _decode_metadata(cls, value: object) -> object:
        if value is None:
            return {}
        if isinstance(value, str):
            return json.loads(value)
        return value

    @field_validator("topic_tags", mode="before")
    @classmethod
    def _normalize_topic_tags(cls, value: object) -> object:
        if value is None:
            return []
        return list(value) if isinstance(value, (list, tuple)) else value

    @field_validator("pg_version", mode="before")
    @classmethod
    def _default_pg_version(cls, value: object) -> object:
        return "17" if value is None else str(value)
