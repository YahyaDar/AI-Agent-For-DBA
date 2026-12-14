from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Annotated, Any, Literal

import psycopg
from fastapi import Body, Depends, FastAPI, HTTPException, Query, Request
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from psycopg.conninfo import conninfo_to_dict

from pgagent import healer
from pgagent.api.deps import (
    ConnOpener,
    get_healer_runner,
    get_llm_client,
    get_ro_conn,
    get_ro_opener,
    get_settings,
    get_store_conn,
    get_store_opener,
)
from pgagent.api.healer_runner import HealerRunner
from pgagent.api.schemas import (
    ActiveFindingsSummary,
    ConfigSummary,
    DatabaseConnectivity,
    DiagnoseRequest,
    DiagnosisRecordItem,
    EscalationItem,
    HealerOnceRequest,
    HealerOnceResponse,
    HealerStartRequest,
    HealerStatus,
    HealthResponse,
    IncidentConfirmRequest,
    IncidentConfirmResponse,
    IncidentMemoryItem,
    RateLimitSummary,
    ResetAutovacuumRequest,
    SeedKBResponse,
    SeverityCounts,
    SummaryResponse,
    TierCounts,
    VerdictBreakdown,
)
from pgagent.audit import store as audit_store
from pgagent.checks import run_all_checks
from pgagent.config import Settings
from pgagent.copilot.client import LLMClient
from pgagent.copilot.pipeline import EscalatedStatus, classify_escalated_status
from pgagent.copilot.pipeline import diagnose as run_diagnose
from pgagent.rag import record_incident, seed_knowledge_base
from pgagent.schemas import (
    AuditRecord,
    DiagnosisReport,
    ExecutionStatus,
    Finding,
    FindingType,
    RiskTier,
    Verdict,
)

_SEVERITY_ORDER = {"critical": 0, "warning": 1, "info": 2}
STATIC_DIR = Path(__file__).resolve().parent / "static"


def _sort_findings(findings: list[Finding]) -> list[Finding]:
    return sorted(findings, key=lambda f: (_SEVERITY_ORDER.get(f.severity, 3), f.type.value, f.target))


def _dsn_identity(dsn: str, *, default_db: str, default_role: str) -> tuple[str, str]:
    try:
        parsed = conninfo_to_dict(dsn)
    except psycopg.ProgrammingError:
        return default_db, default_role
    db = str(parsed.get("dbname") or default_db)
    role = str(parsed.get("user") or default_role)
    return db, role


def _dsn_identities(cfg: Settings) -> tuple[tuple[str, str], tuple[str, str]]:
    return (
        _dsn_identity(cfg.ro_dsn, default_db="bluebox", default_role="agent_ro"),
        _dsn_identity(cfg.store_dsn, default_db="appdb", default_role="agent_store"),
    )


def _llm_configured(cfg: Settings) -> bool:
    return bool((cfg.openrouter_api_key or cfg.llm_api_key).strip())


def _overall_status(
    bluebox_status: DatabaseConnectivity,
    appdb_status: DatabaseConnectivity,
) -> Literal["ok", "degraded"]:
    return "ok" if (bluebox_status.connected and appdb_status.connected) else "degraded"


def _probe_conn_identity(
    conn: Any,
    *,
    database: str,
    role: str,
) -> DatabaseConnectivity:
    row = conn.execute(
        "SELECT current_database() AS database, current_user AS role"
    ).fetchone()
    resolved_db = (
        str(row["database"]) if isinstance(row, dict) and row.get("database") else database
    )
    resolved_role = str(row["role"]) if isinstance(row, dict) and row.get("role") else role
    return DatabaseConnectivity(
        connected=True,
        database=resolved_db,
        role=resolved_role,
        error=None,
    )


def _probe_error(
    exc: psycopg.Error,
    *,
    database: str,
    role: str,
) -> DatabaseConnectivity:
    return DatabaseConnectivity(
        connected=False,
        database=database,
        role=role,
        error=str(exc).splitlines()[0] or exc.__class__.__name__,
    )


def _probe_database(
    opener: ConnOpener,
    *,
    database: str,
    role: str,
) -> DatabaseConnectivity:
    try:
        with opener() as conn:
            return _probe_conn_identity(conn, database=database, role=role)
    except psycopg.Error as exc:
        return _probe_error(exc, database=database, role=role)


def _summarize_active_findings(findings: list[Finding]) -> ActiveFindingsSummary:
    sev = {"critical": 0, "warning": 0, "info": 0}
    tier = {RiskTier.LOW.value: 0, RiskTier.MEDIUM.value: 0, RiskTier.HIGH.value: 0}
    for finding in findings:
        if finding.severity in sev:
            sev[finding.severity] += 1
        tier[healer.finding_tier(finding).value] += 1
    return ActiveFindingsSummary(
        total=len(findings),
        by_severity=SeverityCounts(**sev),
        by_tier=TierCounts(**tier),
    )


def _enrich_escalations(rows: list[dict[str, Any]], ro: Any) -> list[EscalationItem]:
    if not rows:
        return []

    active_findings = run_all_checks(ro)
    items: list[EscalationItem] = []
    for row in rows:
        ftype = str(row["finding_type"])
        target = str(row["target"])
        live_status, live_match, same_type_targets = classify_escalated_status(
            ftype, target, active_findings
        )
        reasons = row.get("reasons")
        evidence = row.get("evidence")
        items.append(
            EscalationItem(
                audit_id=row["audit_id"],
                finding_id=row["finding_id"],
                ts=row["ts"],
                finding_type=row["finding_type"],
                severity=row["severity"],
                target=target,
                action_id=row.get("action_id"),
                tier=row["tier"],
                reasons=list(reasons) if isinstance(reasons, list) else [],
                evidence=dict(evidence) if isinstance(evidence, dict) else {},
                still_active=(live_status == EscalatedStatus.STILL_ACTIVE),
                live_status=live_status,
                live_evidence=dict(live_match.evidence) if live_match is not None else None,
                active_targets=same_type_targets,
                incident_outcome=row.get("incident_outcome"),
            )
        )
    return items


@asynccontextmanager
async def _lifespan(app: FastAPI) -> AsyncIterator[None]:
    try:
        yield
    finally:
        runner: HealerRunner | None = getattr(app.state, "healer_runner", None)
        if runner is not None:
            runner.shutdown()


def create_app() -> FastAPI:
    app = FastAPI(
        title="pgagent API",
        version="0.1.0",
        description="HTTP interface over Agent Store, Monitored Target read-only telemetry, and Advisory Copilot.",
        lifespan=_lifespan,
    )
    app.state.healer_runner = HealerRunner()
    app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")

    @app.exception_handler(psycopg.Error)
    def _handle_db_error(_request: Request, exc: psycopg.Error) -> JSONResponse:
        msg = str(exc).splitlines()[0] or "database unavailable"
        return JSONResponse(status_code=503, content={"detail": f"Database error: {msg}"})

    @app.get("/", include_in_schema=False)
    def web_ui_index() -> FileResponse:
        return FileResponse(STATIC_DIR / "index.html")

    @app.get("/health", response_model=HealthResponse)
    def health(
        open_ro: Annotated[ConnOpener, Depends(get_ro_opener)],
        open_store: Annotated[ConnOpener, Depends(get_store_opener)],
        cfg: Annotated[Settings, Depends(get_settings)],
    ) -> HealthResponse:
        (ro_db, ro_role), (store_db, store_role) = _dsn_identities(cfg)
        bluebox_status = _probe_database(open_ro, database=ro_db, role=ro_role)
        appdb_status = _probe_database(open_store, database=store_db, role=store_role)
        return HealthResponse(
            status=_overall_status(bluebox_status, appdb_status),
            bluebox=bluebox_status,
            appdb=appdb_status,
            config=ConfigSummary(
                dry_run=cfg.dry_run,
                cooldown_s=cfg.cooldown_s,
                max_actions_per_hour=cfg.max_actions_per_hour,
                llm_model=cfg.llm_model,
                llm_configured=_llm_configured(cfg),
                copilot_samples=cfg.copilot_samples,
                copilot_confidence_threshold=cfg.copilot_confidence_threshold,
                copilot_rag_top_k=cfg.copilot_rag_top_k,
            ),
        )

    @app.get("/summary", response_model=SummaryResponse)
    def summary(
        open_ro: Annotated[ConnOpener, Depends(get_ro_opener)],
        open_store: Annotated[ConnOpener, Depends(get_store_opener)],
        cfg: Annotated[Settings, Depends(get_settings)],
        runner: Annotated[HealerRunner, Depends(get_healer_runner)],
        verdict_window_hours: Annotated[int, Query(ge=1, le=720)] = 24,
    ) -> SummaryResponse:
        (ro_db, ro_role), (store_db, store_role) = _dsn_identities(cfg)

        active_findings = ActiveFindingsSummary()
        try:
            with open_ro() as ro:
                probed_bluebox = _probe_conn_identity(ro, database=ro_db, role=ro_role)
                probed_findings = _summarize_active_findings(run_all_checks(ro))
            bluebox_status = probed_bluebox
            active_findings = probed_findings
        except psycopg.Error as exc:
            bluebox_status = _probe_error(exc, database=ro_db, role=ro_role)

        open_escalations = 0
        actions_last_hour = 0
        recent_verdicts = VerdictBreakdown()
        try:
            with open_store() as store:
                probed_appdb = _probe_conn_identity(store, database=store_db, role=store_role)
                probed_open_escalations = audit_store.count_open_escalations(store=store)
                probed_actions_last_hour = audit_store.count_executed_last_hour(store=store)
                probed_verdicts = VerdictBreakdown(
                    **audit_store.count_recent_verdicts(store=store, hours=verdict_window_hours)
                )
            appdb_status = probed_appdb
            open_escalations = probed_open_escalations
            actions_last_hour = probed_actions_last_hour
            recent_verdicts = probed_verdicts
        except psycopg.Error as exc:
            appdb_status = _probe_error(exc, database=store_db, role=store_role)

        return SummaryResponse(
            status=_overall_status(bluebox_status, appdb_status),
            bluebox=bluebox_status,
            appdb=appdb_status,
            llm_configured=_llm_configured(cfg),
            llm_model=cfg.llm_model,
            healer=runner.status().to_summary(),
            open_escalations=open_escalations,
            active_findings=active_findings,
            rate_limit=RateLimitSummary(
                actions_last_hour=actions_last_hour,
                max_actions_per_hour=cfg.max_actions_per_hour,
            ),
            recent_verdicts=recent_verdicts,
        )

    @app.get("/checks", response_model=list[Finding])
    def list_checks(
        ro: Annotated[Any, Depends(get_ro_conn)],
    ) -> list[Finding]:
        return _sort_findings(run_all_checks(ro))

    @app.post("/healer/once", response_model=HealerOnceResponse)
    def post_healer_once(
        runner: Annotated[HealerRunner, Depends(get_healer_runner)],
        req: Annotated[HealerOnceRequest | None, Body()] = None,
    ) -> HealerOnceResponse:
        effective = req if req is not None else HealerOnceRequest()
        return runner.run_once(dry_run=effective.dry_run)

    @app.post("/healer/start", response_model=HealerStatus)
    def post_healer_start(
        runner: Annotated[HealerRunner, Depends(get_healer_runner)],
        req: Annotated[HealerStartRequest | None, Body()] = None,
    ) -> HealerStatus:
        effective = req if req is not None else HealerStartRequest()
        try:
            return runner.start(every_s=effective.every_s, dry_run=effective.dry_run)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

    @app.post("/healer/stop", response_model=HealerStatus)
    def post_healer_stop(
        runner: Annotated[HealerRunner, Depends(get_healer_runner)],
    ) -> HealerStatus:
        return runner.stop()

    @app.get("/healer/status", response_model=HealerStatus)
    def get_healer_status(
        runner: Annotated[HealerRunner, Depends(get_healer_runner)],
    ) -> HealerStatus:
        return runner.status()

    @app.get("/audit", response_model=list[AuditRecord])
    def list_audit(
        store: Annotated[Any, Depends(get_store_conn)],
        limit: Annotated[int, Query(ge=1, le=200)] = 20,
        verdict: Verdict | None = None,
        tier: RiskTier | None = None,
        finding_type: FindingType | None = None,
        status: ExecutionStatus | None = None,
    ) -> list[AuditRecord]:
        return audit_store.list_recent_records(
            store=store,
            n=limit,
            verdict=verdict,
            tier=tier,
            finding_type=finding_type,
            status=status,
        )

    @app.get("/escalations", response_model=list[EscalationItem])
    def list_escalations(
        store: Annotated[Any, Depends(get_store_conn)],
        ro: Annotated[Any, Depends(get_ro_conn)],
        limit: Annotated[int, Query(ge=1, le=200)] = 20,
        open_only: bool = True,
    ) -> list[EscalationItem]:
        rows = audit_store.list_escalations(store=store, n=limit, open_only=open_only)
        return _enrich_escalations(rows, ro)

    @app.post("/diagnose", response_model=DiagnosisReport)
    def post_diagnose(
        req: DiagnoseRequest,
        store: Annotated[Any, Depends(get_store_conn)],
        ro: Annotated[Any, Depends(get_ro_conn)],
        llm_client: Annotated[LLMClient, Depends(get_llm_client)],
    ) -> DiagnosisReport:
        try:
            return run_diagnose(
                question=req.question,
                finding_id=req.finding_id,
                ro=ro,
                store=store,
                llm_client=llm_client,
                samples=req.samples,
                persist=True,
            )
        except LookupError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

    @app.post("/incidents/confirm", response_model=IncidentConfirmResponse, status_code=201)
    def post_confirm_incident(
        req: IncidentConfirmRequest,
        store: Annotated[Any, Depends(get_store_conn)],
    ) -> IncidentConfirmResponse:
        finding_type = req.finding_type
        target = req.target
        if req.finding_id is not None:
            audit_rec = audit_store.get_finding_audit(req.finding_id, store=store)
            if audit_rec is None:
                raise HTTPException(
                    status_code=404,
                    detail=f"Finding {req.finding_id} not found in appdb.agent.audit",
                )
            if finding_type is None:
                finding_type = audit_rec.finding.type
            if target is None:
                target = audit_rec.finding.target

        if finding_type is None or target is None:
            raise HTTPException(
                status_code=422,
                detail="Both finding_type and target must be resolvable",
            )

        try:
            incident_id = record_incident(
                finding_id=req.finding_id,
                finding_type=finding_type.value,
                target=target,
                title=req.title,
                diagnosis_summary=req.diagnosis_summary,
                remediation=req.remediation,
                confirmed=True,
                outcome=req.outcome,
                confirmed_by=req.confirmed_by,
                topic_tags=req.topic_tags,
                metadata=req.metadata,
                store=store,
            )
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

        return IncidentConfirmResponse(
            id=incident_id,
            finding_id=req.finding_id,
            finding_type=finding_type,
            target=target,
            title=req.title,
            outcome=req.outcome,
            confirmed=True,
            confirmed_by=req.confirmed_by,
        )

    @app.post("/seed-kb", response_model=SeedKBResponse)
    def post_seed_kb(
        store: Annotated[Any, Depends(get_store_conn)],
    ) -> SeedKBResponse:
        seeded = seed_knowledge_base(store=store)
        return SeedKBResponse(seeded_chunks=seeded)

    @app.post("/reset-autovacuum", response_model=AuditRecord)
    def post_reset_autovacuum(
        req: ResetAutovacuumRequest,
        ro: Annotated[Any, Depends(get_ro_conn)],
        store: Annotated[Any, Depends(get_store_conn)],
    ) -> AuditRecord:
        return healer.reset_autovacuum(req.target, ro=ro, store_c=store, dry_run=req.dry_run)

    @app.get("/diagnoses", response_model=list[DiagnosisRecordItem])
    def list_diagnoses(
        store: Annotated[Any, Depends(get_store_conn)],
        limit: Annotated[int, Query(ge=1, le=200)] = 20,
    ) -> list[DiagnosisRecordItem]:
        rows = audit_store.list_diagnoses(store=store, n=limit)
        return [DiagnosisRecordItem.model_validate(row) for row in rows]

    @app.get("/incidents", response_model=list[IncidentMemoryItem])
    def list_incidents(
        store: Annotated[Any, Depends(get_store_conn)],
        limit: Annotated[int, Query(ge=1, le=200)] = 20,
    ) -> list[IncidentMemoryItem]:
        rows = audit_store.list_incidents(store=store, n=limit)
        return [IncidentMemoryItem.model_validate(row) for row in rows]

    return app


app = create_app()
