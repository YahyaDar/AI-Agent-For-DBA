from __future__ import annotations

import re

from pydantic import Field

from pgagent.schemas import Strict

_SLUG_RE = re.compile(r"[^a-z0-9]+")
_TOKEN_RE = re.compile(r"[a-z0-9_]+")


class CopilotSample(Strict):
    """Single structured root-cause hypothesis returned by one LLM sample."""

    root_cause_category: str = Field(min_length=1, max_length=64)
    root_cause: str = Field(min_length=1)
    evidence: list[str] = Field(default_factory=list)
    recommended_steps: list[str] = Field(default_factory=list)
    confidence: float = Field(default=0.7, ge=0.0, le=1.0)


class VotingResult(Strict):
    """Aggregated Self-Consistency Voting output across N independent LLM samples."""

    root_cause_category: str | None = None
    root_cause: str | None = None
    evidence: list[str] = Field(default_factory=list)
    recommended_steps: list[str] = Field(default_factory=list)
    confidence: float = Field(default=0.0, ge=0.0, le=1.0)
    samples_agreeing: int = 0
    samples_total: int = 0


def _normalize_category(raw: str) -> str:
    slug = _SLUG_RE.sub("_", raw.strip().lower()).strip("_")
    return slug or "other"


def _token_set(text: str) -> set[str]:
    return {t for t in _TOKEN_RE.findall(text.lower()) if len(t) >= 3}


def _jaccard(a: set[str], b: set[str]) -> float:
    if not a or not b:
        return 0.0
    return len(a & b) / len(a | b)


def _dedupe_preserve_order(items: list[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for item in items:
        clean = item.strip()
        if not clean:
            continue
        key = clean.lower()
        if key not in seen:
            seen.add(key)
            out.append(clean)
    return out


def aggregate_samples(
    samples: list[CopilotSample],
    *,
    total_requested: int | None = None,
) -> VotingResult:
    """Aggregate N independent Copilot hypotheses using Self-Consistency Voting."""
    samples_total = max(len(samples), total_requested or 0)
    if not samples:
        return VotingResult(
            root_cause_category=None,
            root_cause=None,
            evidence=[],
            recommended_steps=[],
            confidence=0.0,
            samples_agreeing=0,
            samples_total=samples_total,
        )

    clusters: list[tuple[str, list[CopilotSample]]] = []
    by_category: dict[str, list[CopilotSample]] = {}
    unclassified: list[CopilotSample] = []

    for sample in samples:
        cat = _normalize_category(sample.root_cause_category)
        if cat in ("other", "unknown", "general"):
            unclassified.append(sample)
        else:
            by_category.setdefault(cat, []).append(sample)

    for cat, members in by_category.items():
        clusters.append((cat, members))

    # Cluster generic "other" hypotheses by root-cause lexical overlap so matching diagnoses still agree.
    other_clusters: list[list[CopilotSample]] = []
    for sample in unclassified:
        tokens = _token_set(sample.root_cause)
        placed = False
        for group in other_clusters:
            if _jaccard(tokens, _token_set(group[0].root_cause)) >= 0.45:
                group.append(sample)
                placed = True
                break
        if not placed:
            other_clusters.append([sample])
    for group in other_clusters:
        clusters.append(("other", group))

    # Pick largest cluster; break ties by highest mean confidence, then category name.
    clusters.sort(
        key=lambda item: (
            -len(item[1]),
            -(sum(s.confidence for s in item[1]) / len(item[1])),
            item[0],
        )
    )
    winning_cat, winners = clusters[0]
    agreeing = len(winners)
    avg_conf = sum(s.confidence for s in winners) / agreeing
    agreement_ratio = agreeing / samples_total if samples_total > 0 else 0.0
    confidence = round(max(0.0, min(1.0, agreement_ratio * avg_conf)), 3)

    if samples_total >= 2 and agreeing < 2:
        confidence = min(confidence, 0.4)

    # Pick representative root_cause from highest-confidence member of the winning cluster.
    representative = max(winners, key=lambda s: (s.confidence, len(s.evidence)))
    merged_evidence = _dedupe_preserve_order([e for s in winners for e in s.evidence])
    merged_steps = _dedupe_preserve_order([st for s in winners for st in s.recommended_steps])

    return VotingResult(
        root_cause_category=winning_cat,
        root_cause=representative.root_cause.strip(),
        evidence=merged_evidence,
        recommended_steps=merged_steps,
        confidence=confidence,
        samples_agreeing=agreeing,
        samples_total=samples_total,
    )
