"""Evidence correlation and double-counting prevention.

The :class:`EvidenceCorrelator` takes an :class:`EvidenceStore` and identifies
groups of evidence that describe the same underlying observation (e.g., the
same domain seen by YARA, IOC extraction, and MISP). It records the
relationships via ``related_evidence_ids`` without deleting any original
result.

The :class:`DoubleCountingGuard` helps the risk engine avoid inflating scores
when multiple engines report the same indicator. It selects one
representative evidence per group as the "scoring evidence" and marks the
rest as corroboration only.
"""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class CorrelationGroup:
    """One group of related evidence describing the same observation."""

    key: str
    evidence_ids: list[str]
    engines: list[str]
    #: One evidence ID designated as the scoring representative. The rest are
    #: corroboration only and must not contribute additional score.
    scoring_evidence_id: str | None = None
    #: Human-readable rationale for why these were grouped.
    rationale: str = ""


@dataclass
class CorrelationResult:
    """Result of correlating an evidence store."""

    groups: list[CorrelationGroup] = field(default_factory=list)
    total_evidence: int = 0
    total_groups: int = 0
    corroboration_only_ids: set = field(default_factory=set)


class EvidenceCorrelator:
    """Identifies related evidence groups without deleting originals."""

    def correlate_by_indicator(self, store) -> CorrelationResult:
        """Group evidence by (indicator_type, indicator_value).

        All observations of the same indicator value are linked together.
        The first-seen evidence (by observed_at) becomes the scoring
        representative; the rest are corroboration.
        """
        groups = {}
        by_indicator: dict = {}
        for ev in store.all():
            if ev.indicator_type and ev.indicator_value:
                key = (ev.indicator_type, ev.indicator_value)
                by_indicator.setdefault(key, []).append(ev)

        for key, evs in by_indicator.items():
            if len(evs) <= 1:
                continue
            evs_sorted = sorted(evs, key=lambda e: e.observed_at or "")
            ids = [e.evidence_id for e in evs_sorted]
            scoring_id = ids[0]
            groups[key] = CorrelationGroup(
                key=f"{key[0]}:{key[1]}",
                evidence_ids=ids,
                engines=sorted({e.engine for e in evs}),
                scoring_evidence_id=scoring_id,
                rationale=(
                    f"{len(evs)} engines observed the same {key[0]} "
                    f"{key[1]}; only {evs_sorted[0].engine} contributes score."
                ),
            )
            # Symmetrically link all members.
            for i, ev in enumerate(evs_sorted):
                others = [e.evidence_id for j, e in enumerate(evs_sorted) if j != i]
                ev.related_evidence_ids = sorted(set(ev.related_evidence_ids) | set(others))

        return CorrelationResult(
            groups=list(groups.values()),
            total_evidence=store.count(),
            total_groups=len(groups),
            corroboration_only_ids={
                gid
                for g in groups.values()
                for gid in g.evidence_ids
                if gid != g.scoring_evidence_id
            },
        )

    def correlate_by_rule(self, store) -> CorrelationResult:
        """Group YARA/capa evidence by matched rule name."""
        groups = {}
        by_rule: dict = {}
        for ev in store.all():
            if ev.matched_rule:
                by_rule.setdefault(ev.matched_rule, []).append(ev)

        for rule, evs in by_rule.items():
            if len(evs) <= 1:
                continue
            evs_sorted = sorted(evs, key=lambda e: e.observed_at or "")
            ids = [e.evidence_id for e in evs_sorted]
            groups[rule] = CorrelationGroup(
                key=f"rule:{rule}",
                evidence_ids=ids,
                engines=sorted({e.engine for e in evs}),
                scoring_evidence_id=ids[0],
                rationale=f"{len(evs)} matches for rule {rule}; only one contributes score.",
            )
            for i, ev in enumerate(evs_sorted):
                others = [e.evidence_id for j, e in enumerate(evs_sorted) if j != i]
                ev.related_evidence_ids = sorted(set(ev.related_evidence_ids) | set(others))

        return CorrelationResult(
            groups=[
                CorrelationGroup(
                    key=g.key,
                    evidence_ids=g.evidence_ids,
                    engines=g.engines,
                    scoring_evidence_id=g.scoring_evidence_id,
                    rationale=g.rationale,
                )
                for g in groups.values()
            ],
            total_evidence=store.count(),
            total_groups=len(groups),
            corroboration_only_ids={
                gid
                for g in groups.values()
                for gid in g.evidence_ids
                if gid != g.scoring_evidence_id
            },
        )

    def all_related_ids(self, store, evidence_id: str) -> set:
        """Return all evidence IDs transitively related to ``evidence_id``."""
        seen = {evidence_id}
        frontier = [evidence_id]
        while frontier:
            current = frontier.pop()
            ev = store.get(current)
            if ev is None:
                continue
            for rid in ev.related_evidence_ids:
                if rid not in seen:
                    seen.add(rid)
                    frontier.append(rid)
        return seen


@dataclass
class DoubleCountingGuard:
    """Helps the risk engine avoid counting the same observation multiple times.

    The guard is constructed from a correlation result. ``is_scoring``
    returns True only for the designated scoring evidence in each group;
    all others are corroboration only.
    """

    corroboration_only_ids: set = field(default_factory=set)

    def is_scoring(self, evidence_id: str) -> bool:
        """True if this evidence ID is the designated scoring representative."""
        return evidence_id not in self.corroboration_only_ids

    def filter_for_scoring(self, evidence_list) -> list:
        """Return only evidence IDs that should contribute to risk scoring."""
        return [e for e in evidence_list if e.evidence_id not in self.corroboration_only_ids]


__all__ = ["CorrelationGroup", "CorrelationResult", "EvidenceCorrelator", "DoubleCountingGuard"]
