from __future__ import annotations

import hashlib
import math
import re
from collections.abc import Sequence
from typing import Protocol

EMBEDDING_DIM = 384

_TOKEN_RE = re.compile(r"[a-z0-9_]+")

_STOPWORDS = frozenset({
    "a", "an", "and", "are", "as", "at", "be", "by", "can", "do", "for",
    "from", "has", "have", "how", "if", "in", "into", "is", "it", "its",
    "may", "not", "of", "on", "or", "should", "that", "the", "their",
    "then", "there", "these", "this", "to", "was", "we", "what", "when",
    "where", "which", "while", "why", "will", "with", "without", "you",
})

# Domain concept expansions so PostgreSQL catalog identifiers, acronyms, and
# symptom phrasing project onto shared semantic dimensions offline on CPU.
_PG_CONCEPT_GROUPS: dict[str, tuple[str, ...]] = {
    "concept_lock_wait": (
        "lock_wait", "lock", "locks", "locked", "locking", "blocker", "blocking",
        "waiter", "waiters", "pg_blocking_pids", "pg_locks", "wait_event",
        "wait_event_type", "accessexclusivelock", "rowexclusivelock",
        "sharelock", "lock_timeout", "queue", "starvation", "contention",
        "transitive", "chain",
    ),
    "concept_deadlock": (
        "deadlock", "deadlocks", "deadlock_timeout", "cyclic", "cycle",
        "pg_stat_database", "log_lock_waits", "lock_order", "aborted",
        "40p01", "mutual",
    ),
    "concept_replication_lag": (
        "replication_lag", "replication", "replica", "standby", "streaming",
        "pg_stat_replication", "sent_lsn", "write_lsn", "flush_lsn",
        "replay_lsn", "wal_receiver", "pg_wal_lsn_diff", "hot_standby",
        "hot_standby_feedback", "max_standby_streaming_delay", "lag", "delay",
        "apply", "catchup",
    ),
    "concept_inactive_slot": (
        "inactive_replication_slot", "replication_slot", "slot", "slots",
        "pg_replication_slots", "restart_lsn", "confirmed_flush_lsn",
        "wal_status", "max_slot_wal_keep_size", "pg_drop_replication_slot",
        "inactive", "retained_wal", "wal", "pg_wal", "disk_exhaustion",
    ),
    "concept_xid_wraparound": (
        "xid_wraparound", "xid", "txid", "wraparound", "relfrozenxid",
        "datfrozenxid", "autovacuum_freeze_max_age", "vacuum_freeze",
        "freeze", "freezing", "anti_wraparound", "oldestxmin", "xmin",
        "multixact", "relminmxid", "single_user",
    ),
    "concept_prepared_xact": (
        "prepared_xact", "prepared", "pg_prepared_xacts", "2pc", "twophase",
        "two_phase", "gid", "prepare_transaction", "commit_prepared",
        "rollback_prepared", "max_prepared_transactions", "orphaned",
        "orphan", "heuristic",
    ),
    "concept_sequence_exhaustion": (
        "sequence_exhaustion", "sequence", "sequences", "pg_sequences",
        "last_value", "max_value", "nextval", "int4", "integer", "bigint",
        "serial", "bigserial", "overflow", "2147483647", "alter_sequence",
        "exhaustion", "exhausted",
    ),
    "concept_index_bloat": (
        "index_bloat", "reindex", "reindex_concurrently", "pgstatindex",
        "pgstattuple", "leaf_density", "avg_leaf_density", "btree", "b_tree",
        "indisvalid", "invalid_index", "invalid", "bloat", "bloated",
    ),
    "concept_index_waste": (
        "index_waste", "unused", "unused_index", "duplicate", "duplicate_index",
        "redundant", "idx_scan", "pg_stat_user_indexes", "drop_index",
        "indkey", "indpred", "write_amplification", "waste",
    ),
    "concept_table_bloat": (
        "table_bloat", "dead_tuples", "n_dead_tup", "n_live_tup", "vacuum",
        "vacuum_table", "autovacuum", "autovacuum_lag", "vacuum_futility",
        "scale_factor", "stale_stats", "analyze", "n_mod_since_analyze",
        "pg_stat_user_tables", "visibility_map",
    ),
    "concept_connections": (
        "conn_exhaustion", "max_connections", "idle_in_txn", "idle",
        "runaway_query", "pg_stat_activity", "pg_terminate_backend",
        "pg_cancel_backend", "pooler", "pgbouncer", "connection", "connections",
        "saturation", "statement_timeout", "idle_in_transaction_session_timeout",
    ),
}

_TERM_TO_CONCEPTS: dict[str, list[str]] = {}
for _concept, _terms in _PG_CONCEPT_GROUPS.items():
    for _term in _terms:
        _TERM_TO_CONCEPTS.setdefault(_term, []).append(_concept)


def _normalize_token(tok: str) -> str:
    if len(tok) > 4 and tok.endswith("ies"):
        return tok[:-3] + "y"
    if len(tok) > 4 and tok.endswith("ing"):
        return tok[:-3]
    if len(tok) > 3 and tok.endswith("s") and not tok.endswith("ss"):
        return tok[:-1]
    return tok


def _hash_feature(feature: str, dim: int) -> tuple[int, float]:
    digest = hashlib.sha256(feature.encode("utf-8")).digest()
    bucket = int.from_bytes(digest[:4], "little") % dim
    sign = 1.0 if (digest[4] & 1) == 0 else -1.0
    return bucket, sign


class Embedder(Protocol):
    dim: int

    def embed(self, text: str) -> list[float]: ...


class LocalCpuEmbedder:
    """Offline, zero-API-call local CPU embedder using signed feature hashing + PG concept expansion."""

    def __init__(self, dim: int = EMBEDDING_DIM) -> None:
        if dim <= 0:
            raise ValueError(f"embedding dimension must be positive, got {dim}")
        self.dim = dim

    def embed(self, text: str) -> list[float]:
        raw_tokens = _TOKEN_RE.findall(text.lower())
        if not raw_tokens:
            return [0.0] * self.dim

        vec = [0.0] * self.dim
        kept_tokens: list[str] = []

        for tok in raw_tokens:
            if tok in _STOPWORDS:
                continue
            norm = _normalize_token(tok)
            kept_tokens.append(norm)

            # Exact token + normalized token
            self._add(vec, f"tok:{tok}", 1.5)
            if norm != tok:
                self._add(vec, f"tok:{norm}", 1.2)

            # Sub-parts of snake_case identifiers (e.g. inactive_replication_slot)
            if "_" in tok:
                for part in tok.split("_"):
                    if part and part not in _STOPWORDS:
                        self._add(vec, f"sub:{_normalize_token(part)}", 1.0)

            # PostgreSQL domain concept projection
            concepts = set(_TERM_TO_CONCEPTS.get(tok, ())) | set(_TERM_TO_CONCEPTS.get(norm, ()))
            for concept in concepts:
                self._add(vec, f"concept:{concept}", 3.0)

            # Character 4-grams for morphological tolerance
            if len(norm) >= 4:
                for i in range(len(norm) - 3):
                    self._add(vec, f"c4:{norm[i : i + 4]}", 0.25)

        # Bigrams capture multi-word PostgreSQL phrases ("lock queue", "prepared transaction")
        for i in range(len(kept_tokens) - 1):
            pair = f"{kept_tokens[i]}_{kept_tokens[i + 1]}"
            self._add(vec, f"bi:{pair}", 2.0)
            for concept in _TERM_TO_CONCEPTS.get(pair, ()):
                self._add(vec, f"concept:{concept}", 3.5)

        norm_sq = sum(v * v for v in vec)
        if norm_sq == 0.0:
            return [0.0] * self.dim
        inv_norm = 1.0 / math.sqrt(norm_sq)
        return [v * inv_norm for v in vec]

    def _add(self, vec: list[float], feature: str, weight: float) -> None:
        bucket, sign = _hash_feature(feature, self.dim)
        vec[bucket] += sign * weight


def cosine_similarity(a: Sequence[float], b: Sequence[float]) -> float:
    if len(a) != len(b):
        raise ValueError(f"vector length mismatch: {len(a)} != {len(b)}")
    dot = sum(x * y for x, y in zip(a, b, strict=True))
    na = math.sqrt(sum(x * x for x in a))
    nb = math.sqrt(sum(y * y for y in b))
    if na == 0.0 or nb == 0.0:
        return 0.0
    return dot / (na * nb)


def format_pgvector(vec: Sequence[float]) -> str:
    """Serialize a float vector to pgvector literal format: '[0.123456,...]'."""
    return "[" + ",".join(f"{v:.8f}" for v in vec) + "]"
