from typing import NamedTuple

from pgagent.config import settings as s
from pgagent.policy.catalog import is_maintenance_query
from pgagent.schemas import Finding, FindingType
from pgagent.tools.pg import (
    get_activity,
    get_btree_index_stat,
    get_connection_usage,
    get_database_deadlocks,
    get_index_stats,
    get_prepared_xacts,
    get_replication,
    get_replication_slots,
    get_sequences,
    get_table_stats,
)


class _DeadlockSample(NamedTuple):
    deadlocks: int
    stats_reset: object


_DEADLOCK_BASELINE: dict[str, _DeadlockSample] = {}


def reset_deadlock_baseline() -> None:
    _DEADLOCK_BASELINE.clear()


def _has_custom_autovacuum(reloptions: list[str] | None) -> bool:
    if not reloptions:
        return False
    return any(
        opt.startswith(("autovacuum_vacuum_scale_factor=", "autovacuum_vacuum_threshold="))
        for opt in reloptions
    )


def _find_root_blockers(pid: int, blocked_by_map: dict[int, list[int]]) -> set[int]:
    """Walk blocked_by edges upward to unblocked root blocker PID(s); cycle-safe."""
    roots: set[int] = set()
    visited: set[int] = {pid}
    blockers_seen: set[int] = set()
    stack = [b for b in blocked_by_map.get(pid, []) if b != pid]
    while stack:
        cur = stack.pop()
        blockers_seen.add(cur)
        if cur in visited:
            continue
        visited.add(cur)
        parents = [p for p in blocked_by_map.get(cur, []) if p != cur]
        if not parents:
            roots.add(cur)
        else:
            for p in parents:
                blockers_seen.add(p)
                if p not in visited:
                    stack.append(p)
    if not roots:
        # Pure cycle (e.g. transient deadlock): pick a deterministic representative among blockers
        candidates = blockers_seen or visited
        roots.add(min(candidates))
    return roots


def check_tables(conn) -> list[Finding]:
    out = []
    for t in get_table_stats(conn):
        target = f"{t['schema']}.{t['table']}"
        total = t["live"] + t["dead"]
        if total and t["dead"] >= s.bloat_min_dead and t["dead"] / total >= s.bloat_dead_ratio:
            ratio = round(t["dead"] / total, 3)
            out.append(Finding(type=FindingType.TABLE_BLOAT,
                               severity="critical" if ratio >= 0.5 else "warning",
                               target=target,
                               evidence={"live": t["live"], "dead": t["dead"], "dead_ratio": ratio}))
        reloptions = t.get("reloptions")
        if not _has_custom_autovacuum(reloptions):
            av_scale = float(t.get("default_av_scale_factor", 0.2))
            av_thresh = int(t.get("default_av_threshold", 50))
            eff_threshold = int(av_thresh + av_scale * t["live"])
            if (
                t["dead"] >= s.autovacuum_lag_min_dead
                and t["dead"] >= eff_threshold * s.autovacuum_lag_multiplier
            ):
                out.append(Finding(
                    type=FindingType.AUTOVACUUM_LAG,
                    severity="warning",
                    target=target,
                    evidence={
                        "live": t["live"],
                        "dead": t["dead"],
                        "effective_threshold": eff_threshold,
                        "reloptions": reloptions,
                    },
                ))
        if (t["mod_since_analyze"] >= s.stale_min_mod
                and t["mod_since_analyze"] >= s.stale_mod_ratio * max(t["live"], 1)):
            out.append(Finding(type=FindingType.STALE_STATS, severity="warning", target=target,
                               evidence={"live": t["live"], "mod_since_analyze": t["mod_since_analyze"]}))
        if t.get("xid_age") is not None and t["xid_age"] >= s.xid_age_warn:
            severity = "critical" if t["xid_age"] >= s.xid_age_emergency else "warning"
            out.append(Finding(
                type=FindingType.XID_WRAPAROUND,
                severity=severity,
                target=target,
                evidence={
                    "xid_age": t["xid_age"],
                    "warn_threshold": s.xid_age_warn,
                    "emergency_threshold": s.xid_age_emergency,
                },
            ))
    return out

def check_indexes(conn) -> list[Finding]:
    out = []
    table_indexes: dict[str, list[dict]] = {}
    for idx in get_index_stats(conn):
        target = f"{idx['schema']}.{idx['table']}"
        table_indexes.setdefault(target, []).append(idx)

    for target, indexes in table_indexes.items():
        invalid = [i["index_name"] for i in indexes if not i["is_valid"]]
        if invalid:
            out.append(Finding(
                type=FindingType.INDEX_BLOAT,
                severity="critical",
                target=target,
                evidence={"invalid_indexes": invalid, "reason": "invalid_index"},
            ))
        else:
            bloated = []
            max_ratio = 0.0
            for i in indexes:
                if i.get("amname") == "btree" and (i.get("index_bytes") or 0) >= s.index_bloat_min_bytes:
                    st = get_btree_index_stat(conn, i["index_oid"])
                    if st and st.get("avg_leaf_density") is not None:
                        bloat_ratio = round((100.0 - float(st["avg_leaf_density"])) / 100.0, 3)
                        if bloat_ratio >= s.index_bloat_ratio:
                            bloated.append({
                                "index_name": i["index_name"],
                                "bloat_ratio": bloat_ratio,
                                "index_bytes": i["index_bytes"],
                                "density": st["avg_leaf_density"],
                            })
                            max_ratio = max(max_ratio, bloat_ratio)
            if bloated:
                out.append(Finding(
                    type=FindingType.INDEX_BLOAT,
                    severity="critical" if max_ratio >= 0.5 else "warning",
                    target=target,
                    evidence={
                        "bloated_indexes": bloated,
                        "bloat_ratio": max_ratio,
                        "index_name": bloated[0]["index_name"],
                    },
                ))

        # Index waste (high-risk escalate-only): duplicate indexes & large unused non-unique indexes
        sig_groups: dict[tuple, list[str]] = {}
        unused: list[dict] = []
        for i in indexes:
            if not i.get("is_valid"):
                continue
            if i.get("indkey") is not None and i.get("indclass") is not None:
                sig = (
                    i.get("amname"),
                    i.get("indkey"),
                    i.get("indnkeyatts"),
                    i.get("indclass"),
                    i.get("indcollation"),
                    i.get("indoption"),
                    i.get("indexprs") or "",
                    i.get("indpred") or "",
                )
                sig_groups.setdefault(sig, []).append(i["index_name"])
            if (
                i.get("idx_scan") == 0
                and not i.get("is_unique", False)
                and not i.get("is_primary", False)
                and not i.get("has_constraint", False)
                and (i.get("index_bytes") or 0) >= s.unused_index_min_bytes
            ):
                unused.append({
                    "index_name": i["index_name"],
                    "index_bytes": i["index_bytes"],
                    "idx_scan": 0,
                })
        duplicate_groups = [sorted(names) for names in sig_groups.values() if len(names) >= 2]
        if duplicate_groups or unused:
            out.append(Finding(
                type=FindingType.INDEX_WASTE,
                severity="warning",
                target=target,
                evidence={
                    "duplicate_groups": duplicate_groups,
                    "unused_indexes": unused,
                    "unused_min_bytes": s.unused_index_min_bytes,
                },
            ))
    return out

def check_sessions(conn) -> list[Finding]:
    out, rows = [], get_activity(conn)
    for r in rows:
        if r["state"] == "idle in transaction" and (r["state_age_s"] or 0) >= s.idle_txn_seconds:
            out.append(Finding(type=FindingType.IDLE_IN_TXN, severity="warning", target=f"pid:{r['pid']}",
                               evidence={"pid": r["pid"], "app": r["application_name"], "user": r["usename"],
                                         "idle_s": round(r["state_age_s"], 1), "xact_age_s": round(r["xact_age_s"] or 0, 1)}))
        if (
            r["state"] == "active"
            and not r.get("is_superuser", False)
            and not (r.get("application_name") or "").startswith("pgagent")
            and (r["query_age_s"] or 0) >= s.runaway_query_seconds
            and not is_maintenance_query(r.get("query"))
        ):
            q_age = round(r["query_age_s"], 1)
            out.append(Finding(
                type=FindingType.RUNAWAY_QUERY,
                severity="critical" if r["query_age_s"] >= s.runaway_query_seconds * 2 else "warning",
                target=f"pid:{r['pid']}",
                evidence={
                    "pid": r["pid"],
                    "app": r["application_name"],
                    "user": r["usename"],
                    "query_age_s": q_age,
                    "query": (r.get("query") or "")[:200],
                },
            ))
    # lock waits: collapse multi-hop chains to one finding per root blocker
    blocked_by_map: dict[int, list[int]] = {
        r["pid"]: list(r.get("blocked_by") or []) for r in rows
    }
    qualifying_roots: set[int] = set()
    for r in rows:
        if (
            r["wait_event_type"] == "Lock"
            and (r["query_age_s"] or 0) >= s.lock_wait_seconds
            and blocked_by_map.get(r["pid"])
        ):
            qualifying_roots.update(_find_root_blockers(r["pid"], blocked_by_map))

    root_waiters: dict[int, dict[int, dict]] = {root: {} for root in qualifying_roots}
    for r in rows:
        if not blocked_by_map.get(r["pid"]):
            continue
        for root in _find_root_blockers(r["pid"], blocked_by_map):
            if root in root_waiters and r["pid"] != root:
                root_waiters[root][r["pid"]] = r

    rows_by_pid = {r["pid"]: r for r in rows}
    for root_pid, waiter_map in root_waiters.items():
        if not waiter_map:
            continue
        direct_waiters = sum(
            1 for r in waiter_map.values() if root_pid in blocked_by_map.get(r["pid"], [])
        )
        transitive_waiters = len(waiter_map)
        wait_ages = [(w["query_age_s"] or 0) for w in waiter_map.values()]
        root_row = rows_by_pid.get(root_pid)
        if root_row and root_row["wait_event_type"] == "Lock" and blocked_by_map.get(root_pid):
            # Pure cycle: include the representative root's own wait time so max_wait_s reflects the cycle
            wait_ages.append(root_row["query_age_s"] or 0)
        out.append(Finding(
            type=FindingType.LOCK_WAIT,
            severity="critical" if transitive_waiters >= 3 else "warning",
            target=f"pid:{root_pid}",
            evidence={
                "blocker_pid": root_pid,
                "waiters": transitive_waiters,
                "direct_waiters": direct_waiters,
                "transitive_waiters": transitive_waiters,
                "waiter_pids": sorted(waiter_map.keys()),
                "max_wait_s": round(max(wait_ages), 1),
            },
        ))

    usage = get_connection_usage(conn)
    if usage and usage.get("max_conns"):
        active_conns = usage["active_conns"]
        max_conns = usage["max_conns"]
        usage_ratio = round(active_conns / max_conns, 3)
        if active_conns / max_conns >= s.conn_usage_ratio:
            eligible = [
                r for r in rows
                if r["state"] == "idle"
                and not r.get("is_superuser", False)
                and not (r.get("application_name") or "").startswith("pgagent")
                and (r.get("application_name") or "") in s.killable_idle_apps
                and (r["state_age_s"] or 0) >= s.idle_conn_seconds
            ]
            eligible.sort(key=lambda r: r["state_age_s"] or 0, reverse=True)
            if eligible:
                severity = "critical" if active_conns / max_conns >= 0.9 else "warning"
                for r in eligible:
                    out.append(Finding(
                        type=FindingType.CONN_EXHAUSTION,
                        severity=severity,
                        target=f"pid:{r['pid']}",
                        evidence={
                            "pid": r["pid"],
                            "app": r["application_name"],
                            "user": r["usename"],
                            "idle_s": round(r["state_age_s"], 1),
                            "active_conns": active_conns,
                            "max_conns": max_conns,
                            "usage_ratio": usage_ratio,
                        },
                    ))
            else:
                out.append(Finding(
                    type=FindingType.CONN_EXHAUSTION,
                    severity="critical",
                    target="cluster:connections",
                    evidence={
                        "active_conns": active_conns,
                        "max_conns": max_conns,
                        "usage_ratio": usage_ratio,
                        "eligible_idle_count": 0,
                    },
                ))
    return out

def check_replication(conn) -> list[Finding]:
    out = [
        Finding(
            type=FindingType.REPLICATION_LAG,
            severity="critical",
            target=f"replica:{r['application_name']}",
            evidence={
                "lag_bytes": r["lag_bytes"],
                "state": r["state"],
                "replay_lag_s": r["replay_lag_s"],
            },
        )
        for r in get_replication(conn)
        if (r["lag_bytes"] or 0) >= s.repl_lag_bytes
    ]
    for slot in get_replication_slots(conn):
        retained = slot.get("retained_wal_bytes")
        if (
            not slot.get("active", False)
            and retained is not None
            and retained >= s.slot_retained_wal_bytes
        ):
            is_crit = (
                retained >= s.slot_retained_wal_bytes * 4
                or slot.get("wal_status") in ("unreserved", "lost")
            )
            out.append(Finding(
                type=FindingType.INACTIVE_REPLICATION_SLOT,
                severity="critical" if is_crit else "warning",
                target=f"slot:{slot['slot_name']}",
                evidence={
                    "slot_name": slot["slot_name"],
                    "slot_type": slot.get("slot_type"),
                    "wal_status": slot.get("wal_status"),
                    "retained_wal_bytes": retained,
                    "threshold_bytes": s.slot_retained_wal_bytes,
                    "xmin": slot.get("xmin"),
                    "catalog_xmin": slot.get("catalog_xmin"),
                },
            ))
    return out

def check_prepared_xacts(conn) -> list[Finding]:
    out = []
    for px in get_prepared_xacts(conn):
        age_s = px.get("age_s")
        if age_s is not None and age_s >= s.prepared_xact_seconds:
            out.append(Finding(
                type=FindingType.PREPARED_XACT,
                severity="critical" if age_s >= s.prepared_xact_seconds * 5 else "warning",
                target=f"prepared_xact:{px['gid']}",
                evidence={
                    "gid": px["gid"],
                    "xid": px.get("xid"),
                    "owner": px.get("owner"),
                    "database": px.get("database"),
                    "age_s": round(age_s, 1),
                    "threshold_s": s.prepared_xact_seconds,
                },
            ))
    return out


def check_sequences(conn) -> list[Finding]:
    out = []
    for seq in get_sequences(conn):
        if seq.get("cycle"):
            continue
        last_val = seq.get("last_value")
        max_val = seq.get("max_value")
        inc = seq.get("increment_by") or 1
        if last_val is None or not max_val or max_val <= 0 or inc <= 0:
            continue
        ratio = last_val / max_val
        if ratio >= s.seq_exhaustion_ratio:
            out.append(Finding(
                type=FindingType.SEQUENCE_EXHAUSTION,
                severity="critical" if ratio >= 0.9 else "warning",
                target=f"{seq['schemaname']}.{seq['sequencename']}",
                evidence={
                    "data_type": seq.get("data_type"),
                    "last_value": last_val,
                    "max_value": max_val,
                    "ratio": round(ratio, 4),
                    "threshold_ratio": s.seq_exhaustion_ratio,
                },
            ))
    return out


def check_deadlocks(conn) -> list[Finding]:
    row = get_database_deadlocks(conn)
    if not row or row.get("deadlocks") is None:
        return []
    datname = row["datname"]
    current = int(row["deadlocks"])
    stats_reset = row.get("stats_reset")

    prev_entry = _DEADLOCK_BASELINE.get(datname)
    _DEADLOCK_BASELINE[datname] = _DeadlockSample(current, stats_reset)

    if prev_entry is None:
        return []

    if stats_reset != prev_entry.stats_reset or current < prev_entry.deadlocks:
        return []

    delta = current - prev_entry.deadlocks
    if delta >= s.deadlock_delta_threshold:
        return [Finding(
            type=FindingType.DEADLOCK,
            severity="critical" if delta >= 5 else "warning",
            target=f"db:{datname}",
            evidence={
                "database": datname,
                "deadlocks_delta": delta,
                "deadlocks_total": current,
                "prev_deadlocks": prev_entry.deadlocks,
                "threshold_delta": s.deadlock_delta_threshold,
            },
        )]
    return []


def run_all_checks(conn) -> list[Finding]:
    return (
        check_tables(conn)
        + check_indexes(conn)
        + check_sessions(conn)
        + check_replication(conn)
        + check_prepared_xacts(conn)
        + check_sequences(conn)
        + check_deadlocks(conn)
    )
