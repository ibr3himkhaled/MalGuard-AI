"""Confusion-matrix metrics with honest undefined handling.

Every denominator-dependent metric here returns ``None`` — spelled out as a
JSON ``null`` in a summary — when its denominator is zero, exactly like the
M9 split-level protocol (``docs/ml/EVALUATION_PROTOCOL.md``). A benchmark that
turns "cannot be computed" into a confident ``0.0`` or ``1.0`` fabricates a
measurement; this module is where the benchmark layer refuses to do it.

Two more honesty rules this layer owns (they live here, at the boundary from
raw analysis records to confusion counts, so no script can reimplement them
wrong):

* **Unresolved is not clean.** An ``inconclusive`` or ``failed`` analysis
  never lands in the true-negative cell; it is counted in
  :attr:`BenchResult.unresolved` and lowers coverage. Counting either as
  "no predicted malicious" is indistinguishable from a clean at a glance and
  was the defect class the four-state verdict contract was built to kill.
* **ML-level and verdict-level metrics are separate concepts.** The
  confusion counts of an end-to-end read are built from *verdicts*, while a
  model-level read is built from *predictions*; the two never share a cell
  for the unresolved mass (an ML refusal is unresolved at the verdict level
  and resolution-absent at the prediction level). Nothing here publishes a
  "the model scored X%" figure on corpus rows — that layer already exists in
  ``scripts/evaluation`` on hash-verified held-out splits.
* **A case counts once.** A record set (built directly, not via a validated
  manifest) that repeats a ``case_id`` would double-count those cells while
  looking like more evidence; the coupling refuses it, the same way the
  manifest layer refuses duplicate identifiers.
* **A summary carries its own context.** :meth:`BenchResult.summary` states
  which verdict contract and level it was computed under and echoes the
  caller-supplied provenance (manifest version, evaluation scope, dataset
  declaration), so a frozen report is reproducible without trusting its
  surroundings. Provenance content is the caller's responsibility — this
  module never invents a claim about the data.
"""

from __future__ import annotations

from dataclasses import dataclass, field

#: The only observed outcomes a bench record accepts. ``suspicious`` is not a
#: verdict state in this system and never will be one here.
OBSERVED_STATES = ("malicious", "benign", "inconclusive", "failed")
RESOLVED_STATES = ("malicious", "benign")

LABELS = ("malicious", "benign")


def precision(tp: int, fp: int) -> float | None:
    """Positive predictive value, or ``None`` when no positives were predicted."""
    if tp + fp == 0:
        return None
    return tp / (tp + fp)


def recall(tp: int, fn: int) -> float | None:
    """True positive rate, or ``None`` when there are no labelled positives."""
    if tp + fn == 0:
        return None
    return tp / (tp + fn)


def f1(tp: int, fp: int, fn: int) -> float | None:
    """Harmonic mean of precision and recall, or ``None`` if either is
    undefined or their sum is zero (a zero/zero F1 is not definable)."""
    p = precision(tp, fp)
    r = recall(tp, fn)
    if p is None or r is None or p + r == 0:
        return None
    return 2 * p * r / (p + r)


def fpr(fp: int, tn: int) -> float | None:
    """False positive rate, or ``None`` when no negatives were presented."""
    if fp + tn == 0:
        return None
    return fp / (fp + tn)


def accuracy(tp: int, fp: int, tn: int, fn: int) -> float | None:
    total = tp + fp + tn + fn
    if total == 0:
        return None
    return (tp + tn) / total


@dataclass(frozen=True)
class CaseRecord:
    """One labelled case's ground truth and its observed end-to-end verdict.

    ``observed`` is whatever the analysed system actually recorded — the
    four-state verdict. The *label* is ground truth and is only meaningful
    when evidence for it exists (the manifest layer enforces that).
    """

    case_id: str
    label: str
    observed: str
    #: Optional note explaining the case's resolution state, kept so a
    #: benchmark report can show *why* an analysis came back ``inconclusive``
    #: (e.g. "ml refused: no compatible model") without guessing.
    note: str = ""

    def __post_init__(self) -> None:
        if self.label not in LABELS:
            raise ValueError(f"label must be one of {LABELS}, got {self.label!r}")
        if self.observed not in OBSERVED_STATES:
            raise ValueError(
                f"observed verdict must be one of {OBSERVED_STATES}, got {self.observed!r}"
            )


@dataclass
class BenchResult:
    """Confusion counts plus the coverage story the raw cells hide.

    Mutable by design: ``bench_summary`` accumulates into one instance.
    """

    tp: int = 0
    fp: int = 0
    tn: int = 0
    fn: int = 0
    #: ``inconclusive`` / ``failed`` counts by reason. These cases are NOT in
    #: the four cells above — that is the whole point of this layer.
    unresolved: dict[str, int] = field(default_factory=dict)
    #: Caller-supplied report context (e.g. manifest version, evaluation
    #: scope, whether the dataset is synthetic). Echoed verbatim by
    #: :meth:`summary`; never populated by this module itself.
    provenance: dict[str, str] = field(default_factory=dict)

    @property
    def total(self) -> int:
        return self.tp + self.fp + self.tn + self.fn + sum(self.unresolved.values())

    @property
    def resolved(self) -> int:
        return self.tp + self.fp + self.tn + self.fn

    @property
    def coverage(self) -> float | None:
        """Fraction of labelled cases the analyzed system could actually
        resolve. ``None`` only when the manifest itself is empty."""
        if self.total == 0:
            return None
        return self.resolved / self.total

    def summary(self) -> dict[str, object]:
        """JSON-ready report: every denominator-zero metric is ``None``.

        The report also states the contract it was computed under (which
        observed states exist, which count as resolved, which labels) and the
        measurement level — always ``"end-to-end"``, since verdict-level
        figures are all this layer publishes — so a frozen summary stays
        interpretable without its surrounding manifest.
        """
        return {
            "level": "end-to-end",
            "contract": {
                "observed_states": list(OBSERVED_STATES),
                "resolved_states": list(RESOLVED_STATES),
                "label_vocabulary": list(LABELS),
            },
            "provenance": dict(self.provenance),
            "counts": {
                "tp": self.tp,
                "fp": self.fp,
                "tn": self.tn,
                "fn": self.fn,
                "unresolved": dict(self.unresolved),
                "resolved": self.resolved,
                "total": self.total,
            },
            "coverage": self.coverage,
            "accuracy": accuracy(self.tp, self.fp, self.tn, self.fn),
            "precision": precision(self.tp, self.fp),
            "recall": recall(self.tp, self.fn),
            "f1": f1(self.tp, self.fp, self.fn),
            "fpr": fpr(self.fp, self.tn),
        }


def bench_summary(
    records: list[CaseRecord], provenance: dict[str, str] | None = None
) -> BenchResult:
    """Couple labelled cases with observed verdicts into confusion counts.

    Verdict semantics (single-source in ``AnalysisResult.verdict``) apply
    unchanged: ``malicious``/``benign`` count as predicted-positive/negative;
    ``inconclusive`` and ``failed`` count as unresolved — never as a negative
    prediction, which is what would silently turn a refusal into a clean.

    ``case_id`` must be unique across records, exactly as the manifest layer
    requires: the coupling refuses to convert a duplicated identifier into
    double-counted cells. ``provenance`` is optional report context (manifest
    version, evaluation scope, dataset declaration) echoed by
    :meth:`BenchResult.summary`.
    """
    result = BenchResult(provenance=dict(provenance or {}))
    seen: set[str] = set()
    for record in records:
        if record.case_id in seen:
            raise ValueError(
                f"duplicate case_id {record.case_id!r}: a benchmark case "
                "counts once, or the confusion cells double-count it into "
                "evidence it is not"
            )
        seen.add(record.case_id)
        if record.observed == "inconclusive":
            result.unresolved["inconclusive"] = result.unresolved.get("inconclusive", 0) + 1
            continue
        if record.observed == "failed":
            result.unresolved["failed"] = result.unresolved.get("failed", 0) + 1
            continue
        prediction = record.observed == "malicious"
        truth = record.label == "malicious"
        if prediction and truth:
            result.tp += 1
        elif prediction and not truth:
            result.fp += 1
        elif not prediction and not truth:
            result.tn += 1
        else:
            result.fn += 1
    return result
