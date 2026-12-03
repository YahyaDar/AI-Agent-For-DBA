from __future__ import annotations

from datetime import datetime
from typing import Any, Literal
from uuid import UUID

from pydantic import Field, model_validator

from pgagent.copilot.pipeline import EscalatedStatus
from pgagent.schemas import (
    ActionId,
    AuditRecord,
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


class HealerStatus(Strict):
    running: bool
    every_s: int | None = None
    dry_run: bool
    last_run_at: datetime | None = None
    next_run_at: datetime | None = None
    last_error: str | None = None
    recent_logs: list[HealerLogEntry] = Field(default_factory=list)
