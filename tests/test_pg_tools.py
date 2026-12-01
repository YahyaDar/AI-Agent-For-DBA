import psycopg
import pytest

from pgagent.tools.pg import (
    explain_query,
    get_index_stats,
    get_lock_graph,
    get_sequences_and_slots,
    get_top_queries,
)

pytestmark = pytest.mark.pure


class _FakeCursor:
    def __init__(self, rows):
        self._rows = rows

    def fetchall(self):
        return list(self._rows)

    def fetchone(self):
        return self._rows[0] if self._rows else None


class _FakeConn:
    def __init__(self, handler):
        self._handler = handler
        self.calls: list[tuple[str, tuple]] = []

    def execute(self, sql, params=()):
        self.calls.append((sql, params))
        return _FakeCursor(self._handler(sql, params))


def test_get_lock_graph_builds_blocking_chains_modes_relations_and_queries():
    # 3-session chain: pid 100 (root) blocks pid 101, which blocks pid 102
    lock_rows = [
        {
            "pid": 100,
            "usename": "app_user",
            "application_name": "billing_worker",
            "state": "idle in transaction",
            "wait_event_type": None,
            "wait_event": None,
            "xact_age_s": 42.5,
            "query_age_s": 42.5,
            "query": "UPDATE public.orders SET status = 'paid' WHERE id = 1",
            "blocked_by": [],
            "locktype": "relation",
            "mode": "RowExclusiveLock",
            "granted": True,
            "relation": "public.orders",
        },
        {
            "pid": 101,
            "usename": "app_user",
            "application_name": "migrations",
            "state": "active",
            "wait_event_type": "Lock",
            "wait_event": "relation",
            "xact_age_s": 18.0,
            "query_age_s": 18.0,
            "query": "ALTER TABLE public.orders ADD COLUMN notes text",
            "blocked_by": [100],
            "locktype": "relation",
            "mode": "AccessExclusiveLock",
            "granted": False,
            "relation": "public.orders",
        },
        {
            "pid": 102,
            "usename": "app_user",
            "application_name": "checkout_api",
            "state": "active",
            "wait_event_type": "Lock",
            "wait_event": "relation",
            "xact_age_s": 9.2,
            "query_age_s": 9.2,
            "query": "SELECT * FROM public.orders WHERE id = 2",
            "blocked_by": [101],
            "locktype": "relation",
            "mode": "AccessShareLock",
            "granted": False,
            "relation": "public.orders",
        },
    ]

    conn = _FakeConn(lambda sql, params: lock_rows)
    graph = get_lock_graph(conn)

    assert graph["root_blockers"] == [100]
    assert graph["chains"] == [[100, 101, 102]]
    assert len(graph["nodes"]) == 3
    nodes_by_pid = {n["pid"]: n for n in graph["nodes"]}
    assert nodes_by_pid[100]["query"].startswith("UPDATE public.orders")
    assert nodes_by_pid[100]["granted_locks"] == [
        {"locktype": "relation", "mode": "RowExclusiveLock", "relation": "public.orders"}
    ]
    assert nodes_by_pid[101]["waiting_locks"] == [
        {"locktype": "relation", "mode": "AccessExclusiveLock", "relation": "public.orders"}
    ]
    assert graph["edges"] == [
        {
            "blocker_pid": 100,
            "waiter_pid": 101,
            "relation": "public.orders",
            "blocker_mode": "RowExclusiveLock",
            "waiter_mode": "AccessExclusiveLock",
            "locktype": "relation",
        },
        {
            "blocker_pid": 101,
            "waiter_pid": 102,
            "relation": "public.orders",
            "blocker_mode": "AccessExclusiveLock",
            "waiter_mode": "AccessShareLock",
            "locktype": "relation",
        },
    ]


def test_get_index_stats_includes_indexdef_for_duplicate_and_invalid_inspection():
    conn = _FakeConn(
        lambda sql, params: [
            {
                "schema": "public",
                "table": "orders",
                "index_name": "idx_orders_a",
                "index_oid": 1001,
                "index_bytes": 4_194_304,
                "is_valid": True,
                "is_unique": False,
                "is_primary": False,
                "has_constraint": False,
                "idx_scan": 0,
                "amname": "btree",
                "indkey": "2",
                "indnkeyatts": 1,
                "indclass": "1978",
                "indcollation": "0",
                "indoption": "0",
                "indexprs": "",
                "indpred": "",
                "indexdef": "CREATE INDEX idx_orders_a ON public.orders USING btree (customer_id)",
            },
            {
                "schema": "public",
                "table": "orders",
                "index_name": "idx_orders_b",
                "index_oid": 1002,
                "index_bytes": 4_194_304,
                "is_valid": True,
                "is_unique": False,
                "is_primary": False,
                "has_constraint": False,
                "idx_scan": 12,
                "amname": "btree",
                "indkey": "2",
                "indnkeyatts": 1,
                "indclass": "1978",
                "indcollation": "0",
                "indoption": "0",
                "indexprs": "",
                "indpred": "",
                "indexdef": "CREATE INDEX idx_orders_b ON public.orders USING btree (customer_id)",
            },
        ]
    )
    rows = get_index_stats(conn)
    assert len(rows) == 2
    assert "pg_get_indexdef" in conn.calls[0][0]
    assert rows[0]["indexdef"] == "CREATE INDEX idx_orders_a ON public.orders USING btree (customer_id)"
    assert rows[0]["duplicate_of"] == ["idx_orders_b"]
    assert rows[1]["duplicate_of"] == ["idx_orders_a"]


def test_get_sequences_and_slots_aggregates_usage_ratio_slots_and_prepared_xacts():
    def handler(sql, params):
        if "FROM pg_sequences" in sql:
            return [
                {
                    "schemaname": "public",
                    "sequencename": "orders_id_seq",
                    "data_type": "integer",
                    "last_value": 1_717_986_917,
                    "max_value": 2_147_483_647,
                    "increment_by": 1,
                    "cycle": False,
                },
                {
                    "schemaname": "public",
                    "sequencename": "unused_seq",
                    "data_type": "bigint",
                    "last_value": None,
                    "max_value": 9_223_372_036_854_775_807,
                    "increment_by": 1,
                    "cycle": False,
                },
            ]
        if "FROM pg_replication_slots" in sql:
            return [
                {
                    "slot_name": "stale_slot",
                    "slot_type": "physical",
                    "active": False,
                    "wal_status": "reserved",
                    "retained_wal_bytes": 536_870_912,
                    "xmin": "12345",
                    "catalog_xmin": None,
                }
            ]
        if "FROM pg_prepared_xacts" in sql:
            return [
                {
                    "gid": "orphan_tx_7",
                    "xid": "54321",
                    "owner": "bluebox_owner",
                    "database": "bluebox",
                    "age_s": 615.4,
                }
            ]
        raise AssertionError(f"Unexpected SQL: {sql}")

    conn = _FakeConn(handler)
    result = get_sequences_and_slots(conn)

    assert len(result["sequences"]) == 2
    assert result["sequences"][0]["sequence"] == "public.orders_id_seq"
    assert result["sequences"][0]["usage_ratio"] == pytest.approx(0.8, rel=1e-3)
    assert result["sequences"][1]["usage_ratio"] is None
    assert len(result["replication_slots"]) == 1
    assert result["replication_slots"][0]["slot_name"] == "stale_slot"
    assert len(result["prepared_xacts"]) == 1
    assert result["prepared_xacts"][0]["gid"] == "orphan_tx_7"


def test_get_top_queries_reads_pg_stat_statements_and_degrades_gracefully():
    rows = [
        {
            "queryid": 1001,
            "calls": 250,
            "total_exec_time_ms": 14500.5,
            "mean_exec_time_ms": 58.0,
            "rows": 25000,
            "shared_blks_hit": 10000,
            "shared_blks_read": 4200,
            "query": "SELECT * FROM public.orders WHERE customer_id = $1",
        }
    ]
    conn = _FakeConn(lambda sql, params: rows)
    result = get_top_queries(conn, limit=5)

    assert len(result) == 1
    assert result[0]["queryid"] == 1001
    assert "pg_stat_statements" in conn.calls[0][0]
    assert conn.calls[0][1] == (5,)

    class _UnavailableConn:
        def execute(self, sql, params=()):
            raise psycopg.errors.UndefinedTable("relation pg_stat_statements does not exist")

    assert get_top_queries(_UnavailableConn()) == []


def test_explain_query_runs_plan_only_explain_for_read_only_select():
    plan_rows = [
        {"QUERY PLAN": "Seq Scan on orders  (cost=0.00..35.50 rows=100 width=64)"},
        {"QUERY PLAN": "  Filter: (customer_id = 42)"},
    ]
    conn = _FakeConn(lambda sql, params: plan_rows)

    plan = explain_query(conn, "SELECT * FROM public.orders WHERE customer_id = 42;")

    assert plan == [
        "Seq Scan on orders  (cost=0.00..35.50 rows=100 width=64)",
        "  Filter: (customer_id = 42)",
    ]
    assert len(conn.calls) == 1
    executed_sql = conn.calls[0][0]
    assert executed_sql.startswith("EXPLAIN (FORMAT TEXT, COSTS TRUE) ")
    assert "ANALYZE" not in executed_sql.upper()


@pytest.mark.parametrize(
    "unsafe_sql",
    [
        "",
        "   ",
        "DELETE FROM public.orders",
        "UPDATE public.orders SET status = 'x'",
        "INSERT INTO public.orders VALUES (1)",
        "DROP TABLE public.orders",
        "EXPLAIN ANALYZE SELECT 1",
        "SELECT 1; DROP TABLE public.orders",
        "WITH d AS (DELETE FROM public.orders RETURNING *) SELECT * FROM d",
        "SELECT * INTO public.copy_orders FROM public.orders",
        "SELECT * FROM public.orders FOR UPDATE",
        "SELECT pg_terminate_backend(1234)",
        "SELECT pg_drop_replication_slot('s')",
        "SELECT setval('public.orders_id_seq', 1)",
    ],
)
def test_explain_query_rejects_unsafe_or_non_select_sql_without_executing(unsafe_sql):
    conn = _FakeConn(lambda sql, params: [{"QUERY PLAN": "should never execute"}])
    with pytest.raises(ValueError):
        explain_query(conn, unsafe_sql)
    assert conn.calls == []
