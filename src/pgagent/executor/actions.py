import time

import psycopg
from pglast import parse_sql
from psycopg import sql

from pgagent.config import settings
from pgagent.policy.catalog import (
    CATALOG,
    PG_MAINTENANCE_QUERY_PATTERN,
    AutovacuumTuneParams,
    PidParams,
    TableParams,
)
from pgagent.schemas import ActionId, ExecutionResult, ExecutionStatus, ProposedAction

EXPECTED_STMT = {
    ActionId.VACUUM_TABLE: "VacuumStmt",
    ActionId.ANALYZE_TABLE: "VacuumStmt",          # ANALYZE parses as VacuumStmt too
    ActionId.REINDEX_CONCURRENTLY: "ReindexStmt",
    ActionId.TERMINATE_BACKEND: "SelectStmt",
    ActionId.VACUUM_FREEZE: "VacuumStmt",
    ActionId.TERMINATE_IDLE_CONN: "SelectStmt",
    ActionId.CANCEL_BACKEND: "SelectStmt",
    ActionId.TUNE_AUTOVACUUM: "SelectStmt",
    ActionId.RESET_AUTOVACUUM: "SelectStmt",
}


def _parse_reloptions(reloptions: list[str] | None) -> dict[str, str]:
    parsed: dict[str, str] = {}
    for opt in reloptions or []:
        if "=" in opt:
            k, v = opt.split("=", 1)
            parsed[k] = v
    return parsed


def build_sql(action: ProposedAction, conn) -> str:
    """SQL comes only from fixed templates + validated params, never from the LLM."""
    p = CATALOG[action.action_id].params(**action.params)
    if action.action_id == ActionId.TUNE_AUTOVACUUM:
        assert isinstance(p, AutovacuumTuneParams)
        return sql.SQL("SELECT public.agent_set_autovacuum({}, {}, {}, {})").format(
            sql.Literal(p.schema_name),
            sql.Literal(p.table),
            sql.Literal(p.scale_factor),
            sql.Literal(p.threshold),
        ).as_string(conn)
    if action.action_id == ActionId.RESET_AUTOVACUUM:
        assert isinstance(p, TableParams)
        return sql.SQL("SELECT public.agent_reset_autovacuum({}, {})").format(
            sql.Literal(p.schema_name),
            sql.Literal(p.table),
        ).as_string(conn)
    if isinstance(p, TableParams):
        ident = sql.Identifier(p.schema_name, p.table)
        tmpl = {ActionId.VACUUM_TABLE: "VACUUM {}",
                ActionId.ANALYZE_TABLE: "ANALYZE {}",
                ActionId.REINDEX_CONCURRENTLY: "REINDEX TABLE CONCURRENTLY {}",
                ActionId.VACUUM_FREEZE: "VACUUM (FREEZE) {}"}[action.action_id]
        return sql.SQL(tmpl).format(ident).as_string(conn)
    assert isinstance(p, PidParams)
    if action.action_id == ActionId.TERMINATE_IDLE_CONN:
        if not settings.killable_idle_apps:
            app_pred = sql.SQL("FALSE")
        else:
            apps = sql.SQL(", ").join(sql.Literal(a) for a in settings.killable_idle_apps)
            app_pred = sql.SQL("a.application_name IN ({})").format(apps)
        stmt = sql.SQL(
            "SELECT pg_terminate_backend(a.pid) "
            "FROM pg_stat_activity a "
            "JOIN pg_roles r ON r.rolname = a.usename "
            "WHERE a.pid = {pid} "
            "AND a.backend_type = 'client backend' "
            "AND a.state = 'idle' "
            "AND a.state_change < now() - make_interval(secs => {idle_s}) "
            "AND a.application_name NOT LIKE 'pgagent%' "
            "AND NOT r.rolsuper "
            "AND {app_pred} "
            "AND ("
            "  SELECT count(*)::float8 / NULLIF(current_setting('max_connections')::float8, 0) "
            "  FROM pg_stat_activity WHERE backend_type = 'client backend'"
            ") >= {ratio}"
        ).format(
            pid=sql.Literal(int(p.pid)),
            idle_s=sql.Literal(int(settings.idle_conn_seconds)),
            app_pred=app_pred,
            ratio=sql.Literal(float(settings.conn_usage_ratio)),
        )
        return stmt.as_string(conn)
    if action.action_id == ActionId.CANCEL_BACKEND:
        stmt = sql.SQL(
            "SELECT pg_cancel_backend(a.pid) "
            "FROM pg_stat_activity a "
            "JOIN pg_roles r ON r.rolname = a.usename "
            "WHERE a.pid = {pid} "
            "AND a.backend_type = 'client backend' "
            "AND a.state = 'active' "
            "AND a.query_start < now() - make_interval(secs => {run_s}) "
            "AND a.application_name NOT LIKE 'pgagent%' "
            "AND NOT r.rolsuper "
            "AND COALESCE(a.query, '') !~* {maint_re}"
        ).format(
            pid=sql.Literal(int(p.pid)),
            run_s=sql.Literal(int(settings.runaway_query_seconds)),
            maint_re=sql.Literal(PG_MAINTENANCE_QUERY_PATTERN),
        )
        return stmt.as_string(conn)
    # check and kill in ONE statement: only kills if still eligible at this instant
    cond = (f"pid = {int(p.pid)} AND backend_type = 'client backend' "
            f"AND state = 'idle in transaction' "
            f"AND state_change < now() - make_interval(secs => {int(settings.idle_txn_seconds)}) "
            f"AND application_name NOT LIKE 'pgagent%'")
    if settings.kill_requires_blocking:
        cond += (" AND EXISTS (SELECT 1 FROM pg_stat_activity w "
                 "WHERE pg_stat_activity.pid = ANY(pg_blocking_pids(w.pid)))")
    return f"SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE {cond}"


def validate_ast(sql_text: str, action_id: ActionId) -> None:
    """Parse with the real Postgres parser: exactly one statement, of exactly the expected kind."""
    stmts = parse_sql(sql_text)
    if len(stmts) != 1:
        raise ValueError(f"expected 1 statement, got {len(stmts)}")
    kind = type(stmts[0].stmt).__name__
    if kind != EXPECTED_STMT[action_id]:
        raise ValueError(f"statement type {kind} not allowed for {action_id.value}")


def snapshot(action: ProposedAction, ro) -> dict:
    p = CATALOG[action.action_id].params(**action.params)
    if isinstance(p, TableParams):
        row = ro.execute(
            "SELECT s.n_live_tup::bigint AS live, s.n_dead_tup::bigint AS dead, "
            "s.n_mod_since_analyze::bigint AS mod_since_analyze, s.last_vacuum, s.last_analyze, "
            "age(c.relfrozenxid)::bigint AS xid_age, "
            "c.reloptions AS reloptions, "
            "pg_indexes_size(c.oid)::bigint AS index_bytes, "
            "(SELECT count(*)::int FROM pg_index i "
            " WHERE i.indrelid = c.oid AND NOT i.indisvalid) AS invalid_indexes "
            "FROM pg_stat_user_tables s "
            "JOIN pg_class c ON c.oid = s.relid "
            "WHERE s.schemaname=%s AND s.relname=%s",
            (p.schema_name, p.table)).fetchone()
        return dict(row) if row else {}
    row = ro.execute(
        "SELECT usename, application_name, client_addr::text AS client_addr, state, "
        "backend_xid IS NOT NULL AS has_xid, "
        "EXTRACT(EPOCH FROM now() - xact_start)::float8 AS xact_age_s, "
        "EXTRACT(EPOCH FROM now() - state_change)::float8 AS idle_s, "
        "EXTRACT(EPOCH FROM now() - query_start)::float8 AS query_age_s, "
        "left(query, 200) AS last_query FROM pg_stat_activity WHERE pid=%s::int", (p.pid,)).fetchone()
    direct = ro.execute("SELECT count(*) AS n FROM pg_stat_activity "
                        "WHERE %s::int = ANY(pg_blocking_pids(pid))", (p.pid,)).fetchone()["n"]
    # everyone stuck because of this session, directly or through a queue of waiters
    waiters = ro.execute(
        "WITH RECURSIVE chain AS ("
        "  SELECT pid FROM pg_stat_activity WHERE %s::int = ANY(pg_blocking_pids(pid)) "
        "  UNION "
        "  SELECT a.pid FROM pg_stat_activity a JOIN chain c ON c.pid = ANY(pg_blocking_pids(a.pid))"
        ") SELECT array_agg(pid) AS pids FROM chain", (p.pid,)).fetchone()["pids"] or []
    locks = ro.execute("SELECT l.locktype, l.mode, l.granted, c.relname FROM pg_locks l "
                       "LEFT JOIN pg_class c ON c.oid = l.relation "
                       "WHERE l.pid=%s::int AND l.locktype <> 'virtualxid'", (p.pid,)).fetchall()
    return {"exists": row is not None, **(dict(row) if row else {}),
            "direct_waiters": direct, "blocked_waiters": len(waiters), "waiter_pids": waiters,
            "locks_held": [dict(l) for l in locks]}


def verify_postcondition(
    action: ProposedAction, before: dict, after: dict, result: ExecutionResult
) -> ExecutionResult:
    """Verify target anomaly metric improved between before and after snapshots."""
    if result.status != "success":
        return result

    aid = action.action_id
    if aid == ActionId.VACUUM_FREEZE:
        before_age = before.get("xid_age")
        after_age = after.get("xid_age")
        if before_age is not None and after_age is not None and after_age >= before_age:
            return result.model_copy(
                update={
                    "status": ExecutionStatus.FAILED,
                    "error": f"postcondition failed: relfrozenxid age did not decrease ({before_age} -> {after_age})",
                }
            )
    elif aid == ActionId.VACUUM_TABLE:
        before_dead = before.get("dead", 0) or 0
        after_dead = after.get("dead", 0) or 0
        if before_dead > 0 and after_dead >= before_dead:
            return result.model_copy(
                update={
                    "status": ExecutionStatus.FAILED,
                    "error": f"postcondition failed: dead tuples did not decrease ({before_dead} -> {after_dead})",
                }
            )
        if (
            before_dead == 0
            and before.get("last_vacuum") is not None
            and after.get("last_vacuum") == before.get("last_vacuum")
        ):
            return result.model_copy(
                update={
                    "status": ExecutionStatus.FAILED,
                    "error": "postcondition failed: last_vacuum did not advance",
                }
            )
    elif aid == ActionId.ANALYZE_TABLE:
        before_an = before.get("last_analyze")
        after_an = after.get("last_analyze")
        before_mod = before.get("mod_since_analyze", 0) or 0
        after_mod = after.get("mod_since_analyze", 0) or 0
        analyze_advanced = after_an is not None and after_an != before_an
        mod_decreased = before_mod > 0 and after_mod < before_mod
        if not (analyze_advanced or mod_decreased):
            return result.model_copy(
                update={
                    "status": ExecutionStatus.FAILED,
                    "error": (
                        f"postcondition failed: last_analyze did not advance ({before_an} -> {after_an}) "
                        f"and mod_since_analyze did not decrease ({before_mod} -> {after_mod})"
                    ),
                }
            )
    elif aid == ActionId.REINDEX_CONCURRENTLY:
        after_invalid = after.get("invalid_indexes", 0) or 0
        if after_invalid > 0:
            return result.model_copy(
                update={
                    "status": ExecutionStatus.FAILED,
                    "error": f"postcondition failed: {after_invalid} invalid index(es) remain after reindex",
                }
            )
        before_idx_sz = before.get("index_bytes")
        after_idx_sz = after.get("index_bytes")
        if (
            before.get("invalid_indexes", 0) == 0
            and before_idx_sz is not None
            and after_idx_sz is not None
            and after_idx_sz > before_idx_sz
        ):
            return result.model_copy(
                update={
                    "status": ExecutionStatus.FAILED,
                    "error": f"postcondition failed: index size grew ({before_idx_sz} -> {after_idx_sz})",
                }
            )
    elif aid == ActionId.CANCEL_BACKEND:
        after_exists = after.get("exists", False)
        after_state = after.get("state")
        if (
            after_exists
            and after_state == "active"
            and after.get("last_query") == before.get("last_query")
        ):
            return result.model_copy(
                update={
                    "status": ExecutionStatus.FAILED,
                    "error": (
                        f"postcondition failed: backend pid={action.params.get('pid')} "
                        f"still active running the same query"
                    ),
                }
            )
    elif aid == ActionId.TUNE_AUTOVACUUM:
        p = AutovacuumTuneParams(**action.params)
        opts = _parse_reloptions(after.get("reloptions"))
        actual_sf = opts.get("autovacuum_vacuum_scale_factor")
        actual_th = opts.get("autovacuum_vacuum_threshold")
        sf_ok = actual_sf is not None and abs(float(actual_sf) - p.scale_factor) < 1e-9
        th_ok = actual_th is not None and int(actual_th) == p.threshold
        if not (sf_ok and th_ok):
            return result.model_copy(
                update={
                    "status": ExecutionStatus.FAILED,
                    "error": (
                        f"postcondition failed: reloptions did not match requested tuning "
                        f"(got {after.get('reloptions')!r})"
                    ),
                }
            )
    elif aid == ActionId.RESET_AUTOVACUUM:
        opts = _parse_reloptions(after.get("reloptions"))
        if "autovacuum_vacuum_scale_factor" in opts or "autovacuum_vacuum_threshold" in opts:
            return result.model_copy(
                update={
                    "status": ExecutionStatus.FAILED,
                    "error": (
                        f"postcondition failed: autovacuum reloptions still present after reset "
                        f"(got {after.get('reloptions')!r})"
                    ),
                }
            )
    elif isinstance(CATALOG.get(aid).params if CATALOG.get(aid) else None, type) and issubclass(
        CATALOG[aid].params, PidParams
    ):
        after_exists = after.get("exists", False)
        before_state = before.get("state")
        after_state = after.get("state")
        if after_exists and after_state == before_state:
            return result.model_copy(
                update={
                    "status": ExecutionStatus.FAILED,
                    "error": (
                        f"postcondition failed: backend pid={action.params.get('pid')} "
                        f"still exists in state {after_state!r}"
                    ),
                }
            )

    return result


def execute(action: ProposedAction, *, dry_run: bool | None = None) -> ExecutionResult:
    # autocommit is required: VACUUM / REINDEX CONCURRENTLY cannot run inside a transaction block
    effective_dry_run = settings.dry_run or bool(dry_run)
    with psycopg.connect(settings.exec_dsn, autocommit=True, application_name="pgagent_exec",
                         options="-c lock_timeout=5000 -c statement_timeout=600000") as conn:
        sql_text = build_sql(action, conn)
        validate_ast(sql_text, action.action_id)
        if effective_dry_run:
            return ExecutionResult(status="skipped", sql_executed=sql_text)
        t0 = time.monotonic()
        try:
            cur = conn.execute(sql_text)
            if action.action_id in (
                ActionId.TERMINATE_BACKEND,
                ActionId.TERMINATE_IDLE_CONN,
                ActionId.CANCEL_BACKEND,
            ):
                row = cur.fetchone()
                if row is None or row[0] is False:
                    return ExecutionResult(status="failed", sql_executed=sql_text,
                                           error="session no longer eligible (state changed before signal)")
            return ExecutionResult(status="success", sql_executed=sql_text,
                                   duration_ms=int((time.monotonic() - t0) * 1000))
        except Exception as e:
            return ExecutionResult(status="failed", sql_executed=sql_text, error=str(e))
