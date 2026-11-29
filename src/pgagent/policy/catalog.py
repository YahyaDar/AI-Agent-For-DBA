import re
from dataclasses import dataclass

from pydantic import Field

from pgagent.schemas import ActionId, FindingType, RiskTier, Strict

IDENT = r"^[A-Za-z_][A-Za-z0-9_]*$"
PROTECTED_SCHEMAS = {"pg_catalog", "information_schema", "pg_toast", "agent"}
MAINTENANCE_QUERY_PATTERN = r"^\s*(?:/\*.*?\*/\s*|--[^\n]*\n\s*)*(?:VACUUM|ANALYZE|REINDEX|COPY)\b"
PG_MAINTENANCE_QUERY_PATTERN = r"^\s*(/\*.*?\*/\s*|--[^\n]*\n\s*)*(VACUUM|ANALYZE|REINDEX|COPY)\y"
_MAINTENANCE_QUERY_RE = re.compile(MAINTENANCE_QUERY_PATTERN, re.IGNORECASE | re.DOTALL)


def is_maintenance_query(query: str | None) -> bool:
    return bool(query and _MAINTENANCE_QUERY_RE.match(query))

class TableParams(Strict):
    schema_name: str = Field(pattern=IDENT, max_length=63)
    table: str = Field(pattern=IDENT, max_length=63)

class AutovacuumTuneParams(TableParams):
    scale_factor: float = Field(ge=0.001, le=0.2)
    threshold: int = Field(ge=0, le=10_000)

class PidParams(Strict):
    pid: int = Field(gt=0)

@dataclass(frozen=True)
class ActionSpec:
    tier: RiskTier
    params: type[Strict]
    finding_type: FindingType      # the only finding type that may justify this action

# Whitelist. Anything not listed is denied.
CATALOG: dict[ActionId, ActionSpec] = {
    ActionId.ANALYZE_TABLE:        ActionSpec(RiskTier.LOW,    TableParams,          FindingType.STALE_STATS),
    ActionId.VACUUM_TABLE:         ActionSpec(RiskTier.LOW,    TableParams,          FindingType.TABLE_BLOAT),
    ActionId.REINDEX_CONCURRENTLY: ActionSpec(RiskTier.MEDIUM, TableParams,          FindingType.INDEX_BLOAT),
    ActionId.TERMINATE_BACKEND:    ActionSpec(RiskTier.MEDIUM, PidParams,            FindingType.IDLE_IN_TXN),
    ActionId.VACUUM_FREEZE:        ActionSpec(RiskTier.MEDIUM, TableParams,          FindingType.XID_WRAPAROUND),
    ActionId.TERMINATE_IDLE_CONN:  ActionSpec(RiskTier.MEDIUM, PidParams,            FindingType.CONN_EXHAUSTION),
    ActionId.CANCEL_BACKEND:       ActionSpec(RiskTier.MEDIUM, PidParams,            FindingType.RUNAWAY_QUERY),
    ActionId.TUNE_AUTOVACUUM:      ActionSpec(RiskTier.MEDIUM, AutovacuumTuneParams, FindingType.AUTOVACUUM_LAG),
    ActionId.RESET_AUTOVACUUM:     ActionSpec(RiskTier.MEDIUM, TableParams,          FindingType.AUTOVACUUM_LAG),
}
