"""Typed read-only diagnostic tools. Plain dict rows in, no side effects."""

import pglast
import psycopg
from pglast import ast
from pglast.visitors import Visitor

FORBIDDEN_SQL_NODES = (
    ast.InsertStmt,
    ast.UpdateStmt,
    ast.DeleteStmt,
    ast.MergeStmt,
    ast.CopyStmt,
    ast.DoStmt,
    ast.CallStmt,
    ast.CreateStmt,
    ast.AlterTableStmt,
    ast.DropStmt,
    ast.TruncateStmt,
    ast.VacuumStmt,
    ast.ExplainStmt,
    ast.IntoClause,
    ast.LockingClause,
)

FORBIDDEN_ADMIN_FUNCTIONS = frozenset(
    {
        "pg_terminate_backend",
        "pg_cancel_backend",
        "pg_drop_replication_slot",
        "pg_create_physical_replication_slot",
        "pg_create_logical_replication_slot",
        "pg_reload_conf",
        "pg_rotate_logfile",
        "pg_switch_wal",
        "pg_advisory_lock",
        "pg_advisory_xact_lock",
        "pg_try_advisory_lock",
        "pg_sleep",
        "set_config",
        "setval",
        "nextval",
        "lo_import",
        "lo_export",
        "dblink",
        "dblink_exec",
        "agent_set_autovacuum",
        "agent_reset_autovacuum",
    }
)


def extract_func_name(call: ast.FuncCall) -> str:
    """Return the lowercased unqualified function name from a pglast FuncCall node."""
    parts = [str(p.sval).lower() for p in (call.funcname or ()) if hasattr(p, "sval")]
    return parts[-1] if parts else ""


def validate_select_ast(
    select_stmt: ast.SelectStmt,
    *,
    allowed_admin_functions: frozenset[str] = frozenset(),
    func_validator=None,
) -> list[str]:
    """Walk a SelectStmt AST and return any read-only safety violations."""
    violations: list[str] = []

    class _ReadOnlySelectVisitor(Visitor):
        def visit(self, ancestors, node):
            if isinstance(node, FORBIDDEN_SQL_NODES):
                violations.append(f"forbidden SQL construct: {type(node).__name__}")
            elif isinstance(node, ast.FuncCall):
                func_name = extract_func_name(node)
                if func_name in FORBIDDEN_ADMIN_FUNCTIONS and func_name not in allowed_admin_functions:
                    violations.append(f"forbidden function call: {func_name}")
                elif func_validator is not None:
                    err = func_validator(func_name, node)
                    if err:
                        violations.append(err)

    _ReadOnlySelectVisitor()(select_stmt)
    return violations


def get_table_stats(conn) -> list[dict]:
    return conn.execute("""
        SELECT s.schemaname AS schema, s.relname AS "table",
               s.n_live_tup::bigint AS live, s.n_dead_tup::bigint AS dead,
               s.n_mod_since_analyze::bigint AS mod_since_analyze,
               age(c.relfrozenxid)::bigint AS xid_age,
               c.reloptions AS reloptions,
               current_setting('autovacuum_vacuum_scale_factor')::float8 AS default_av_scale_factor,
               current_setting('autovacuum_vacuum_threshold')::bigint AS default_av_threshold
        FROM pg_stat_user_tables s
        JOIN pg_class c ON c.oid = s.relid
        WHERE s.schemaname <> 'agent'
    """).fetchall()

def get_index_stats(conn) -> list[dict]:
    rows = conn.execute("""
        SELECT n.nspname AS schema,
               t.relname AS "table",
               i.relname AS index_name,
               i.oid AS index_oid,
               pg_relation_size(i.oid)::bigint AS index_bytes,
               ix.indisvalid AS is_valid,
               ix.indisunique AS is_unique,
               ix.indisprimary AS is_primary,
               EXISTS (SELECT 1 FROM pg_constraint con WHERE con.conindid = ix.indexrelid) AS has_constraint,
               COALESCE(s.idx_scan, 0)::bigint AS idx_scan,
               am.amname,
               ix.indkey::text AS indkey,
               ix.indnkeyatts AS indnkeyatts,
               ix.indclass::text AS indclass,
               ix.indcollation::text AS indcollation,
               ix.indoption::text AS indoption,
               COALESCE(pg_get_expr(ix.indexprs, ix.indrelid), '') AS indexprs,
               COALESCE(pg_get_expr(ix.indpred, ix.indrelid), '') AS indpred,
               pg_get_indexdef(ix.indexrelid) AS indexdef
        FROM pg_index ix
        JOIN pg_class i ON i.oid = ix.indexrelid
        JOIN pg_class t ON t.oid = ix.indrelid
        JOIN pg_namespace n ON n.oid = t.relnamespace
        JOIN pg_am am ON am.oid = i.relam
        LEFT JOIN pg_stat_user_indexes s ON s.indexrelid = ix.indexrelid
        WHERE n.nspname NOT IN ('pg_catalog', 'information_schema', 'pg_toast', 'agent')
          AND t.relkind = 'r'
    """).fetchall()
    out = [dict(r) for r in rows]
    sig_groups: dict[tuple, list[str]] = {}
    for row in out:
        if row.get("is_valid") and row.get("indkey") is not None and row.get("indclass") is not None:
            sig = (
                row.get("schema"),
                row.get("table"),
                row.get("amname"),
                row.get("indkey"),
                row.get("indnkeyatts"),
                row.get("indclass"),
                row.get("indcollation"),
                row.get("indoption"),
                row.get("indexprs") or "",
                row.get("indpred") or "",
            )
            sig_groups.setdefault(sig, []).append(row["index_name"])
    for row in out:
        dups: list[str] = []
        if row.get("is_valid") and row.get("indkey") is not None and row.get("indclass") is not None:
            sig = (
                row.get("schema"),
                row.get("table"),
                row.get("amname"),
                row.get("indkey"),
                row.get("indnkeyatts"),
                row.get("indclass"),
                row.get("indcollation"),
                row.get("indoption"),
                row.get("indexprs") or "",
                row.get("indpred") or "",
            )
            group = sig_groups.get(sig, [])
            if len(group) >= 2:
                dups = sorted(n for n in group if n != row["index_name"])
        row["duplicate_of"] = dups
    return out

def get_btree_index_stat(conn, index_oid: int) -> dict | None:
    try:
        row = conn.execute("SELECT * FROM pgstatindex(%s::regclass)", (index_oid,)).fetchone()
        return dict(row) if row else None
    except psycopg.Error:
        return None

def get_activity(conn) -> list[dict]:
    return conn.execute("""
        SELECT a.pid, a.usename, a.application_name, a.state, a.wait_event_type, a.wait_event,
               COALESCE(r.rolsuper, false) AS is_superuser,
               EXTRACT(EPOCH FROM now() - a.xact_start)::float8   AS xact_age_s,
               EXTRACT(EPOCH FROM now() - a.state_change)::float8 AS state_age_s,
               EXTRACT(EPOCH FROM now() - a.query_start)::float8  AS query_age_s,
               pg_blocking_pids(a.pid) AS blocked_by,
               left(a.query, 200) AS query
        FROM pg_stat_activity a
        LEFT JOIN pg_roles r ON r.rolname = a.usename
        WHERE a.backend_type = 'client backend'
          AND a.datname = current_database()
          AND a.pid <> pg_backend_pid()
          AND a.application_name NOT LIKE 'pgagent%%'
    """).fetchall()

def get_connection_usage(conn) -> dict | None:
    row = conn.execute("""
        SELECT (SELECT count(*)::int FROM pg_stat_activity WHERE backend_type = 'client backend') AS active_conns,
               current_setting('max_connections')::int AS max_conns
    """).fetchone()
    return dict(row) if row else None

def get_replication(conn) -> list[dict]:
    return conn.execute("""
        SELECT application_name, state,
               pg_wal_lsn_diff(pg_current_wal_lsn(), replay_lsn)::bigint AS lag_bytes,
               EXTRACT(EPOCH FROM replay_lag)::float8 AS replay_lag_s
        FROM pg_stat_replication
    """).fetchall()


def get_replication_slots(conn) -> list[dict]:
    return conn.execute("""
        SELECT slot_name, slot_type, active, wal_status,
               pg_wal_lsn_diff(pg_current_wal_lsn(), restart_lsn)::bigint AS retained_wal_bytes,
               xmin::text AS xmin,
               catalog_xmin::text AS catalog_xmin
        FROM pg_replication_slots
    """).fetchall()


def get_prepared_xacts(conn) -> list[dict]:
    return conn.execute("""
        SELECT gid,
               transaction::text AS xid,
               owner,
               database,
               EXTRACT(EPOCH FROM now() - prepared)::float8 AS age_s
        FROM pg_prepared_xacts
    """).fetchall()


def get_sequences(conn) -> list[dict]:
    return conn.execute("""
        SELECT schemaname,
               sequencename,
               data_type::text AS data_type,
               last_value,
               max_value,
               increment_by,
               cycle
        FROM pg_sequences
        WHERE schemaname NOT IN ('pg_catalog', 'information_schema', 'pg_toast', 'agent')
    """).fetchall()


def get_database_deadlocks(conn) -> dict | None:
    row = conn.execute("""
        SELECT datname,
               deadlocks::bigint AS deadlocks,
               stats_reset
        FROM pg_stat_database
        WHERE datname = current_database()
    """).fetchone()
    return dict(row) if row else None


def get_lock_graph(conn) -> dict:
    """Return live blocking chains, lock modes, relations, and session queries."""
    rows = conn.execute("""
        WITH waiting_clients AS (
            SELECT a.pid, pg_blocking_pids(a.pid) AS blocked_by
            FROM pg_stat_activity a
            WHERE a.backend_type = 'client backend'
              AND a.datname = current_database()
              AND a.pid <> pg_backend_pid()
              AND a.application_name NOT LIKE 'pgagent%%'
        ),
        involved AS (
            SELECT pid FROM waiting_clients WHERE cardinality(blocked_by) > 0
            UNION
            SELECT unnest(blocked_by) AS pid FROM waiting_clients WHERE cardinality(blocked_by) > 0
        )
        SELECT a.pid,
               a.usename,
               a.application_name,
               a.state,
               a.wait_event_type,
               a.wait_event,
               EXTRACT(EPOCH FROM now() - a.xact_start)::float8 AS xact_age_s,
               EXTRACT(EPOCH FROM now() - a.query_start)::float8 AS query_age_s,
               left(a.query, 300) AS query,
               pg_blocking_pids(a.pid) AS blocked_by,
               l.locktype,
               l.mode,
               l.granted,
               CASE
                 WHEN c.oid IS NOT NULL THEN n.nspname || '.' || c.relname
                 ELSE NULL
               END AS relation
        FROM involved inv
        JOIN pg_stat_activity a ON a.pid = inv.pid
        LEFT JOIN pg_locks l
          ON l.pid = a.pid
         AND (l.database IS NULL OR l.database = (SELECT oid FROM pg_database WHERE datname = current_database()))
        LEFT JOIN pg_class c ON c.oid = l.relation
        LEFT JOIN pg_namespace n ON n.oid = c.relnamespace
        ORDER BY a.pid, l.granted DESC NULLS LAST, l.mode NULLS LAST
    """).fetchall()

    nodes_map: dict[int, dict] = {}
    for r in rows:
        pid = int(r["pid"])
        node = nodes_map.get(pid)
        if node is None:
            node = {
                "pid": pid,
                "usename": r.get("usename"),
                "application_name": r.get("application_name"),
                "state": r.get("state"),
                "wait_event_type": r.get("wait_event_type"),
                "wait_event": r.get("wait_event"),
                "xact_age_s": r.get("xact_age_s"),
                "query_age_s": r.get("query_age_s"),
                "query": r.get("query"),
                "blocked_by": sorted({int(b) for b in (r.get("blocked_by") or []) if int(b) != pid}),
                "granted_locks": [],
                "waiting_locks": [],
            }
            nodes_map[pid] = node
        if r.get("mode"):
            lock_entry = {
                "locktype": r.get("locktype"),
                "mode": r.get("mode"),
                "relation": r.get("relation"),
            }
            target_list = node["granted_locks"] if r.get("granted") else node["waiting_locks"]
            if lock_entry not in target_list:
                target_list.append(lock_entry)

    edges: list[dict] = []
    children_map: dict[int, list[int]] = {}
    all_blockers: set[int] = set()
    all_waiters: set[int] = set()

    for waiter_pid in sorted(nodes_map):
        waiter = nodes_map[waiter_pid]
        wait_locks = waiter["waiting_locks"]
        primary_wait = wait_locks[0] if wait_locks else None
        for blocker_pid in waiter["blocked_by"]:
            all_blockers.add(blocker_pid)
            all_waiters.add(waiter_pid)
            children_map.setdefault(blocker_pid, []).append(waiter_pid)

            blocker = nodes_map.get(blocker_pid)
            matched_blocker_lock = None
            if blocker is not None:
                blocker_locks = blocker["granted_locks"] + blocker["waiting_locks"]
                if primary_wait is not None:
                    for lk in blocker_locks:
                        if (
                            lk["relation"] == primary_wait["relation"]
                            and lk["locktype"] == primary_wait["locktype"]
                        ):
                            matched_blocker_lock = lk
                            break
                if matched_blocker_lock is None and blocker_locks:
                    matched_blocker_lock = blocker_locks[0]

            edges.append(
                {
                    "blocker_pid": blocker_pid,
                    "waiter_pid": waiter_pid,
                    "relation": (
                        primary_wait["relation"]
                        if primary_wait and primary_wait["relation"] is not None
                        else (matched_blocker_lock["relation"] if matched_blocker_lock else None)
                    ),
                    "blocker_mode": matched_blocker_lock["mode"] if matched_blocker_lock else None,
                    "waiter_mode": primary_wait["mode"] if primary_wait else None,
                    "locktype": (
                        primary_wait["locktype"]
                        if primary_wait
                        else (matched_blocker_lock["locktype"] if matched_blocker_lock else None)
                    ),
                }
            )

    root_blockers = sorted(b for b in all_blockers if b not in all_waiters)
    if not root_blockers and all_blockers:
        root_blockers = [min(all_blockers)]

    chains: list[list[int]] = []

    def _walk(path: list[int]) -> None:
        cur = path[-1]
        next_pids = [w for w in sorted(children_map.get(cur, [])) if w not in path]
        if not next_pids:
            if len(path) > 1:
                chains.append(path)
            return
        for nxt in next_pids:
            _walk([*path, nxt])

    for root in root_blockers:
        _walk([root])

    return {
        "nodes": [nodes_map[pid] for pid in sorted(nodes_map)],
        "edges": edges,
        "root_blockers": root_blockers,
        "chains": chains,
    }


def get_sequences_and_slots(conn) -> dict:
    """Return live sequence usage ratios, replication slots, and prepared transactions."""
    raw_seqs = get_sequences(conn)
    sequences: list[dict] = []
    for seq in raw_seqs:
        entry = dict(seq)
        schema = entry.get("schemaname", "")
        name = entry.get("sequencename", "")
        entry["sequence"] = f"{schema}.{name}" if schema else name
        last_val = entry.get("last_value")
        max_val = entry.get("max_value")
        inc = entry.get("increment_by") or 1
        if last_val is not None and max_val and max_val > 0 and inc > 0:
            entry["usage_ratio"] = round(float(last_val) / float(max_val), 4)
        else:
            entry["usage_ratio"] = None
        sequences.append(entry)

    return {
        "sequences": sequences,
        "replication_slots": [dict(r) for r in get_replication_slots(conn)],
        "prepared_xacts": [dict(r) for r in get_prepared_xacts(conn)],
    }


def get_top_queries(conn, limit: int = 10) -> list[dict]:
    """Return top queries by total execution time from pg_stat_statements."""
    bounded = max(1, min(int(limit), 50))
    try:
        rows = conn.execute(
            """
            SELECT queryid::bigint AS queryid,
                   calls::bigint AS calls,
                   round(total_exec_time::numeric, 2)::float8 AS total_exec_time_ms,
                   round(mean_exec_time::numeric, 2)::float8 AS mean_exec_time_ms,
                   rows::bigint AS rows,
                   shared_blks_hit::bigint AS shared_blks_hit,
                   shared_blks_read::bigint AS shared_blks_read,
                   left(query, 300) AS query
            FROM pg_stat_statements
            WHERE dbid = (SELECT oid FROM pg_database WHERE datname = current_database())
              AND query NOT ILIKE '%%pg_stat_statements%%'
            ORDER BY total_exec_time DESC
            LIMIT %s
            """,
            (bounded,),
        ).fetchall()
        return [dict(r) for r in rows]
    except psycopg.Error:
        return []


def _validate_read_only_select(sql: str) -> str:
    cleaned = sql.strip()
    if not cleaned:
        raise ValueError("SQL query must not be empty")
    try:
        stmts = pglast.parse_sql(cleaned)
    except pglast.Error as exc:
        raise ValueError(f"Invalid SQL syntax: {exc}") from exc

    if len(stmts) != 1:
        raise ValueError("explain_query only accepts a single SELECT statement")

    root_stmt = stmts[0].stmt
    if type(root_stmt) is not ast.SelectStmt:
        raise ValueError(
            f"explain_query only permits read-only SELECT statements, got {type(root_stmt).__name__}"
        )

    violations = validate_select_ast(root_stmt)
    if violations:
        raise ValueError(f"Unsafe SQL rejected by explain_query: {'; '.join(violations)}")

    return cleaned.rstrip("; \t\r\n")


def explain_query(conn, sql: str) -> list[str]:
    """Run read-only EXPLAIN (never ANALYZE) on a validated single SELECT statement."""
    safe_sql = _validate_read_only_select(sql)
    rows = conn.execute(f"EXPLAIN (FORMAT TEXT, COSTS TRUE) {safe_sql}").fetchall()
    plan: list[str] = []
    for row in rows:
        if isinstance(row, dict):
            if "QUERY PLAN" in row:
                plan.append(str(row["QUERY PLAN"]))
            elif row:
                plan.append(str(next(iter(row.values()))))
        else:
            plan.append(str(row[0]))
    return plan
