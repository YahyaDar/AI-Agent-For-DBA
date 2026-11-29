from __future__ import annotations

import json
import math
from datetime import UTC, datetime
from uuid import NAMESPACE_URL, UUID, uuid4, uuid5

from pgagent.rag.context import wrap_untrusted_context
from pgagent.rag.embeddings import Embedder, LocalCpuEmbedder, format_pgvector
from pgagent.rag.knowledge import KnowledgeChunkDoc, load_curated_runbooks
from pgagent.schemas import Chunk, IncidentOutcome
from pgagent.tools.db import use_store

_DEFAULT_EMBEDDER = LocalCpuEmbedder()


def _chunk_uuid(source_key: str) -> UUID:
    return uuid5(NAMESPACE_URL, f"pgagent:kb:{source_key}")


def _safe_score(raw: object) -> float:
    try:
        val = float(raw)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return 0.0
    if math.isnan(val) or math.isinf(val):
        return 0.0
    return val


def seed_knowledge_base(
    store=None,
    *,
    embedder: Embedder | None = None,
    docs: list[KnowledgeChunkDoc] | None = None,
) -> int:
    """Idempotently embed (locally on CPU) and upsert curated PostgreSQL runbooks into agent.kb_chunks."""
    emb = embedder or _DEFAULT_EMBEDDER
    items = docs if docs is not None else load_curated_runbooks()

    with use_store(store) as conn:
        for doc in items:
            embed_input = f"{doc.title}\nTags: {' '.join(doc.topic_tags)}\n{doc.content}"
            vec = emb.embed(embed_input)
            conn.execute(
                "INSERT INTO agent.kb_chunks "
                "(id, source_key, source_type, title, content, topic_tags, pg_version, metadata, embedding) "
                "VALUES (%s, %s, %s, %s, %s, %s, %s, %s::jsonb, %s::vector) "
                "ON CONFLICT (source_key) DO UPDATE SET "
                "source_type = EXCLUDED.source_type, "
                "title = EXCLUDED.title, "
                "content = EXCLUDED.content, "
                "topic_tags = EXCLUDED.topic_tags, "
                "pg_version = EXCLUDED.pg_version, "
                "metadata = EXCLUDED.metadata, "
                "embedding = EXCLUDED.embedding, "
                "updated_at = now()",
                (
                    _chunk_uuid(doc.source_key),
                    doc.source_key,
                    doc.source_type,
                    doc.title,
                    doc.content,
                    list(doc.topic_tags),
                    doc.pg_version,
                    json.dumps(doc.metadata),
                    format_pgvector(vec),
                ),
            )
    return len(items)


def record_incident(
    *,
    finding_type: str,
    target: str,
    title: str,
    diagnosis_summary: str,
    remediation: str,
    finding_id: UUID | str | None = None,
    confirmed: bool = False,
    outcome: IncidentOutcome | str | None = None,
    confirmed_by: str | None = None,
    topic_tags: list[str] | None = None,
    pg_version: str = "17",
    metadata: dict | None = None,
    store=None,
    embedder: Embedder | None = None,
) -> UUID:
    """Persist an Incident Memory record with a local CPU embedding into appdb.agent.incidents."""
    parsed_outcome = IncidentOutcome(outcome) if outcome is not None else None
    clean_confirmer = confirmed_by.strip() if isinstance(confirmed_by, str) else None

    if confirmed:
        if parsed_outcome is None:
            raise ValueError("confirmed incident requires a valid IncidentOutcome ('resolved' or 'false_positive')")
        if not clean_confirmer:
            raise ValueError("confirmed incident requires a non-empty confirmed_by identity")

    inc_id = uuid4()
    tags = list(topic_tags) if topic_tags is not None else [finding_type]
    emb = embedder or _DEFAULT_EMBEDDER
    embed_input = (
        f"{title}\nFinding: {finding_type}\nTarget: {target}\n"
        f"Tags: {' '.join(tags)}\n{diagnosis_summary}\n{remediation}"
    )
    vec = emb.embed(embed_input)
    confirmed_at = datetime.now(UTC) if confirmed else None
    parsed_finding_id = UUID(str(finding_id)) if finding_id is not None else None

    with use_store(store) as conn:
        conn.execute(
            "INSERT INTO agent.incidents "
            "(id, finding_id, finding_type, target, title, diagnosis_summary, remediation, "
            " outcome, confirmed, confirmed_by, confirmed_at, topic_tags, pg_version, metadata, embedding) "
            "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s::jsonb, %s::vector)",
            (
                inc_id,
                parsed_finding_id,
                finding_type,
                target,
                title,
                diagnosis_summary,
                remediation,
                parsed_outcome.value if parsed_outcome is not None else None,
                confirmed,
                clean_confirmer if confirmed else None,
                confirmed_at,
                tags,
                pg_version,
                json.dumps(metadata or {}),
                format_pgvector(vec),
            ),
        )
    return inc_id


def confirm_incident(
    incident_id: UUID | str,
    *,
    outcome: IncidentOutcome | str,
    confirmed_by: str,
    store=None,
) -> bool:
    """Mark an existing Incident Memory entry as human-confirmed with an Incident Outcome."""
    parsed_outcome = IncidentOutcome(outcome)
    clean_confirmer = confirmed_by.strip()
    if not clean_confirmer:
        raise ValueError("confirmed_by must be a non-empty identity")

    parsed_id = UUID(str(incident_id))
    with use_store(store) as conn:
        row = conn.execute(
            "UPDATE agent.incidents "
            "SET confirmed = TRUE, outcome = %s, confirmed_by = %s, confirmed_at = now() "
            "WHERE id = %s "
            "RETURNING id",
            (parsed_outcome.value, clean_confirmer, parsed_id),
        ).fetchone()
    return row is not None


def retrieve(
    query: str,
    k: int = 5,
    *,
    store=None,
    embedder: Embedder | None = None,
    include_incidents: bool = True,
) -> list[Chunk]:
    """Retrieve top-k KB chunks and human-confirmed Incident Memory entries via local CPU embeddings + pgvector."""
    if k <= 0:
        return []

    emb = embedder or _DEFAULT_EMBEDDER
    vec_literal = format_pgvector(emb.embed(query))
    chunks: list[Chunk] = []

    with use_store(store) as conn:
        kb_rows = conn.execute(
            "SELECT id, source_type, title, content, topic_tags, pg_version, metadata, "
            "COALESCE(NULLIF((1 - (embedding <=> %s::vector))::float8, 'NaN'::float8), 0.0) AS score "
            "FROM agent.kb_chunks "
            "ORDER BY embedding <=> %s::vector ASC NULLS LAST "
            "LIMIT %s",
            (vec_literal, vec_literal, k),
        ).fetchall()

        for row in kb_rows:
            cid = str(row["id"])
            raw = str(row["content"])
            source_type = row["source_type"]
            title = str(row["title"])
            wrapped = wrap_untrusted_context(
                raw,
                source_type=source_type,
                title=title,
                chunk_id=cid,
            )
            chunks.append(
                Chunk(
                    id=cid,
                    source_type=source_type,
                    title=title,
                    content=wrapped,
                    score=_safe_score(row["score"]),
                    topic_tags=list(row.get("topic_tags") or []),
                    pg_version=str(row.get("pg_version") or "17"),
                    metadata=dict(row.get("metadata") or {}),
                    untrusted=True,
                )
            )

        if include_incidents:
            # Strict SQL filter: unconfirmed incidents must NEVER be retrieved.
            inc_rows = conn.execute(
                "SELECT id, finding_type, target, title, diagnosis_summary, remediation, "
                "outcome, confirmed, confirmed_by, topic_tags, pg_version, metadata, "
                "COALESCE(NULLIF((1 - (embedding <=> %s::vector))::float8, 'NaN'::float8), 0.0) AS score "
                "FROM agent.incidents "
                "WHERE confirmed = TRUE "
                "  AND outcome IS NOT NULL "
                "  AND confirmed_by IS NOT NULL "
                "ORDER BY embedding <=> %s::vector ASC NULLS LAST "
                "LIMIT %s",
                (vec_literal, vec_literal, k),
            ).fetchall()

            for row in inc_rows:
                # Defense-in-depth confirmation guard in Python as well.
                if row.get("confirmed") is not True or not row.get("outcome") or not row.get("confirmed_by"):
                    continue
                cid = str(row["id"])
                title = str(row["title"])
                outcome_val = str(row["outcome"])
                confirmed_by_val = str(row["confirmed_by"])
                raw = (
                    f"Finding Type: {row['finding_type']}\n"
                    f"Target: {row['target']}\n"
                    f"Incident Outcome: {outcome_val} (confirmed by {confirmed_by_val})\n"
                    f"Diagnosis: {row['diagnosis_summary']}\n"
                    f"Remediation: {row['remediation']}"
                )
                wrapped = wrap_untrusted_context(
                    raw,
                    source_type="incident_memory",
                    title=title,
                    chunk_id=cid,
                    outcome=outcome_val,
                )
                meta = dict(row.get("metadata") or {})
                meta.update(
                    {
                        "finding_type": row["finding_type"],
                        "target": row["target"],
                        "outcome": outcome_val,
                        "confirmed_by": confirmed_by_val,
                    }
                )
                chunks.append(
                    Chunk(
                        id=cid,
                        source_type="incident_memory",
                        title=title,
                        content=wrapped,
                        score=_safe_score(row["score"]),
                        topic_tags=list(row.get("topic_tags") or []),
                        pg_version=str(row.get("pg_version") or "17"),
                        metadata=meta,
                        untrusted=True,
                    )
                )

    chunks.sort(key=lambda c: (-c.score, c.id))
    return chunks[:k]
