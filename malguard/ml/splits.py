"""Deterministic splitting and data-leakage detection (M9, gate G9 item 4).

Three separate questions, kept separate because conflating them is how leakage
survives an audit:

- **Determinism** — does the same seed and input give the same split?
- **Disjointness** — are the rows in train/val/test actually different rows?
  Distinct *files* is not the same as distinct *samples*: the EMBER2024 splits
  are per-day JSONL, and a sample can legitimately appear under two paths.
- **Leakage** — did any *decision* see data it should not have? A split can be
  perfectly disjoint and still leak, if the winner was picked on the test set.

Sample identity is a hash of the feature-bearing content, deliberately excluding
the label, so that the same sample appearing in two splits with contradictory
labels is still detected as a duplicate.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from typing import Any, Iterable, Sequence

import numpy as np


class LeakageError(RuntimeError):
    """A split invariant was violated. Raised, never warned about."""


# ---------------------------------------------------------------- identity

def sample_digest(record: dict[str, Any]) -> str:
    """Content hash of a sample, excluding the label.

    Excluding the label is the point: if one feature vector appears in both
    train and test carrying different labels, that is a labelling conflict we
    want to surface, not two different samples.
    """
    payload = {k: v for k, v in record.items() if k != "label"}
    blob = json.dumps(payload, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, default=str)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


def file_digest(path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


# ---------------------------------------------------------------- splitting

def stratified_split_indices(
    y: Sequence[int],
    *,
    fractions: dict[str, float],
    seed: int,
) -> dict[str, np.ndarray]:
    """Deterministic, class-stratified split returning positional indices.

    Implemented directly rather than via ``sklearn.train_test_split`` so the
    provenance contract can pin the exact algorithm and the exact seed, and so
    a repeat run can be proved identical rather than assumed identical.

    Invariants: every index appears exactly once; each class is distributed in
    proportion to its overall frequency, to within one row.
    """
    y_arr = np.asarray(y)
    if not fractions:
        raise LeakageError("no fractions supplied")
    total = sum(fractions.values())
    if not np.isclose(total, 1.0):
        raise LeakageError(f"fractions sum to {total}, not 1.0")

    n = len(y_arr)
    out: dict[str, list[np.ndarray]] = {}

    # Deterministic order: sort by class then by a seeded permutation, so the
    # result depends on the seed and the data but never on file iteration order.
    rng = np.random.default_rng(seed)
    for cls in np.unique(y_arr):
        idx = np.flatnonzero(y_arr == cls)
        idx = idx[rng.permutation(len(idx))]
        start = 0
        for j, (name, frac) in enumerate(sorted(fractions.items())):
            if j == len(fractions) - 1:
                take = idx[start:]  # last bucket absorbs the remainder
            else:
                take = idx[start:start + int(round(len(idx) * frac))]
            out.setdefault(name, []).append(take)
            start += len(take)

    result: dict[str, np.ndarray] = {}
    for name in fractions:
        parts = out.get(name, [])
        merged = np.concatenate(parts) if parts else np.array([], dtype=int)
        result[name] = np.sort(merged)

    # Every index exactly once.
    allidx = np.concatenate([result[k] for k in fractions])
    if len(np.unique(allidx)) != n:
        raise LeakageError(
            f"split is not a partition: {len(allidx)} assignments for {n} rows"
        )
    return result


# ---------------------------------------------------------------- audit

@dataclass
class SplitAudit:
    """Result of auditing a set of named splits."""

    names: list[str] = field(default_factory=list)
    sizes: dict[str, int] = field(default_factory=dict)
    positives: dict[str, int] = field(default_factory=dict)
    digests: dict[str, set[str]] = field(default_factory=dict)
    duplicate_pairs: list[tuple[str, str, int]] = field(default_factory=list)
    within_split_duplicates: dict[str, int] = field(default_factory=dict)
    label_conflicts: list[dict[str, Any]] = field(default_factory=list)
    file_overlap: list[tuple[str, str, str]] = field(default_factory=list)
    checks: list[dict[str, Any]] = field(default_factory=list)

    @property
    def passed(self) -> bool:
        return all(c["ok"] for c in self.checks) and not self.duplicate_pairs

    def record(self, name: str, ok: bool, detail: str) -> None:
        self.checks.append({"check": name, "ok": bool(ok), "detail": detail})

    def to_dict(self) -> dict[str, Any]:
        return {
            "splits": self.names,
            "sizes": self.sizes,
            "positives": self.positives,
            "duplicate_pairs": [
                {"a": a, "b": b, "shared_samples": n}
                for a, b, n in self.duplicate_pairs
            ],
            "within_split_duplicates": self.within_split_duplicates,
            "label_conflicts": self.label_conflicts[:50],
            "label_conflict_count": len(self.label_conflicts),
            "file_overlap": [
                {"a": a, "b": b, "path": p} for a, b, p in self.file_overlap
            ],
            "checks": self.checks,
            "passed": self.passed,
        }


def audit_splits(
    splits: dict[str, Iterable[dict[str, Any]]],
    *,
    file_paths: dict[str, Sequence[str]] | None = None,
    allow_duplicate_samples: bool = False,
    max_conflict_examples: int = 50,
) -> SplitAudit:
    """Check pairwise disjointness, within-split duplication, and label conflicts.

    ``allow_duplicate_samples`` exists because some corpora legitimately repeat
    a sample. It does not switch the check off - the audit still measures and
    reports the overlap - it only decides whether the overlap is a failure.
    """
    audit = SplitAudit(names=list(splits))
    seen: dict[str, dict[str, list[str]]] = {}

    for name, records in splits.items():
        digests: set[str] = set()
        n_pos = 0
        n = 0
        labels_by_digest: dict[str, list[str]] = {}
        for rec in records:
            d = sample_digest(rec)
            digests.add(d)
            n += 1
            n_pos += int(rec.get("label", 0))
            labels_by_digest.setdefault(d, []).append(str(rec.get("label")))
        audit.sizes[name] = n
        audit.positives[name] = n_pos
        audit.digests[name] = digests
        seen[name] = labels_by_digest

        dupes_within = n - len(digests)
        audit.within_split_duplicates[name] = dupes_within
        audit.record(
            f"{name}: rows are distinct within the split",
            dupes_within == 0,
            f"{dupes_within} repeated sample(s) of {n}",
        )

    names = list(splits)
    for i, a in enumerate(names):
        for b in names[i + 1:]:
            shared = audit.digests[a] & audit.digests[b]
            if shared:
                audit.duplicate_pairs.append((a, b, len(shared)))
            audit.record(
                f"{a} and {b} are disjoint",
                not shared,
                f"{len(shared)} shared sample(s)",
            )
            # label conflicts on the shared samples
            for d in list(shared)[:max_conflict_examples]:
                la = set(seen[a].get(d, []))
                lb = set(seen[b].get(d, []))
                if la != lb:
                    audit.label_conflicts.append(
                        {"digest": d, a: sorted(la), b: sorted(lb)}
                    )

    if file_paths:
        for i, a in enumerate(names):
            for b in names[i + 1:]:
                shared = set(file_paths.get(a, ())) & set(file_paths.get(b, ()))
                for p in sorted(shared):
                    audit.file_overlap.append((a, b, p))
        audit.record(
            "no split shares a source file",
            not audit.file_overlap,
            f"{len(audit.file_overlap)} shared path(s)",
        )

    if not allow_duplicate_samples and audit.duplicate_pairs:
        audit.record(
            "no sample appears in more than one split",
            False,
            "; ".join(f"{a}/{b}: {n}" for a, b, n in audit.duplicate_pairs),
        )
    return audit


#: Split names that mean "the test set". Selection on any of these makes the
#: reported test metric the maximum of several optimistic estimates rather than
#: a clean held-out score.
TEST_SPLIT_ALIASES = frozenset({
    "test", "test_split", "testset", "test_set", "holdout", "holdout_test",
    "hold-out", "hold-out test", "test_partition",
})


def selection_is_clean(selection_split: str | None) -> bool:
    """True when the selection split is provably not the test split.

    ``None`` returns ``False``: "nobody recorded which split was used" is not
    the same as "the selection was clean", and defaulting it to ``True`` would
    let an unrecorded run pass as a careful one.
    """
    if selection_split is None:
        return False
    return selection_split.strip().lower() not in TEST_SPLIT_ALIASES


def check_selection_leakage(
    selection_split: str | None,
    test_split_name: str = "test",
) -> bool:
    """Backwards-compatible alias for :func:`selection_is_clean`."""
    return selection_is_clean(selection_split)
