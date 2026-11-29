"""Typed read-only diagnostic tools. Plain dict rows in, no side effects."""

import psycopg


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
    return conn.execute("""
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
               COALESCE(pg_get_expr(ix.indpred, ix.indrelid), '') AS indpred
        FROM pg_index ix
        JOIN pg_class i ON i.oid = ix.indexrelid
        JOIN pg_class t ON t.oid = ix.indrelid
        JOIN pg_namespace n ON n.oid = t.relnamespace
        JOIN pg_am am ON am.oid = i.relam
        LEFT JOIN pg_stat_user_indexes s ON s.indexrelid = ix.indexrelid
        WHERE n.nspname NOT IN ('pg_catalog', 'information_schema', 'pg_toast', 'agent')
          AND t.relkind = 'r'
    """).fetchall()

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
