"""Leakage-safe evidence rebaseline for the active universal model.

This script rebuilds the evidence base for ``models/xgboost_v1.0.joblib``
(``universal.xgboost v1.0``) under a protocol where the held-out test split
and the external temporal holdout are never scored until one final pass:

1. **Global SHA-256 deduplication before any split.**  Every EMBER2024 corpus
   file carries its rows twice (``docs/ml/DATASET_CARDINALITY_CORRECTION.md``);
   the historical script deduplicated *within* each split after the split was
   drawn, never corpus-wide.  Here the record ``sha256`` is the sample
   identity, deduplicated across every format and week before splitting, with
   invalid rows and label conflicts excluded and counted.  The accounting
   invariant ``raw = deduplicated + duplicate_rows + excluded`` is asserted.
2. **Deterministic temporal split.**  Provider week stamps - not a random
   shuffle - fix the boundaries: TRAIN = provider train weeks 1-46,
   VALIDATION = provider train weeks 47-52, HELD-OUT TEST = provider test
   weeks 1-6, EXTERNAL HOLDOUT = provider test weeks 7-12 (strictly later
   than everything used for training, selection or thresholding).  Each
   split carries a membership SHA-256 fingerprint.
3. **Selection and thresholding on validation only.**  Three XGBoost
   configurations (the active model's family) train with early stopping on
   the validation split and are ranked by validation MCC; the decision
   threshold is the validation-MCC maximiser.  The historical script chose
   its winner by ``max(auc_roc)`` on the *test* split
   (``docs/ml/DATA_LEAKAGE_AUDIT.md``, M9-LEAK-002); that defect cannot be
   repaired retrospectively for the shipped artifact, so this run produces
   corrected evidence *alongside* the active model rather than replacing it.
4. **Exactly one test access and one external access.**  ``SplitAccessCounter``
   makes a second scoring pass raise; the counts land in the artifact as
   ``heldout_test.test_access_count`` / ``external_holdout.external_access_count``.
5. **The production artifact is read-only.**  The joblib and sidecar are
   hashed before and after the run and must be byte-identical; nothing under
   ``models/`` is written.

Output: ``experiments/universal_model_rebaseline.json`` - every value from
this execution, no placeholders.  The prose companion is
``docs/ml/UNIVERSAL_MODEL_REBASELINE_REPORT.md``.

Run::

    python -m scripts.ml.rebaseline_universal
    python -m scripts.ml.rebaseline_universal --max-rows-per-file 50   # smoke
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import time
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Sequence

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import numpy as np  # noqa: E402

from malguard.ml.evaluation import UndefinedMetric, compute_metrics  # noqa: E402
from malguard.ml.training_entrypoint import (  # noqa: E402
    TrainingSchemaContract,
    build_feature_row,
)

# ---------------------------------------------------------------------------
# Protocol constants (fixed before the run; documented in the report)
# ---------------------------------------------------------------------------

SPLITS = ("train", "validation", "test", "external_holdout")

#: Corpus formats reconstructed in-repo.  Win32 train and ELF corpora are not
#: on disk, so the historical pooled 6-format corpus cannot be rebuilt; the
#: report records that as a scope limitation instead of silently shrinking it.
FORMAT_ORDER = ("APK", "PDF", "Dot_Net", "Win64")
FORMAT_ROOT = {"APK": "apk", "PDF": "pdf", "Dot_Net": "pe", "Win64": "pe"}

#: Provider ``*_train.jsonl`` weeks 1..TRAIN_LAST_WEEK train the models; the
#: remaining train weeks (47..52) form the validation split used for early
#: stopping, configuration selection and threshold selection.
TRAIN_LAST_WEEK = 46
#: Provider ``*_test.jsonl`` weeks 1..TEST_LAST_WEEK form the single held-out
#: test split; the strictly later weeks are the external temporal holdout.
TEST_LAST_WEEK = 6

SPLIT_SEED = 42
THRESHOLD_GRID = tuple(round(i / 100.0, 2) for i in range(1, 100))

EXTERNAL_STATUS_AVAILABLE = "AVAILABLE"
EXTERNAL_STATUS_MISSING = "EXTERNAL_HOLDOUT_NOT_AVAILABLE"

DECISION_BLOCKED = "REBASELINE_BLOCKED"
DECISION_REVIEW = "PRODUCTION_REVIEW_REQUIRED"
DECISION_LIMITATION = "KEEP_ACTIVE_WITH_EVIDENCE_LIMITATION"
DECISION_CORRECTED = "KEEP_ACTIVE_WITH_CORRECTED_EVIDENCE"
DECISIONS = (
    DECISION_CORRECTED,
    DECISION_LIMITATION,
    DECISION_REVIEW,
    DECISION_BLOCKED,
)

#: Production-decision policy gates.  These are review *policy* thresholds
#: fixed a priori - not statistical claims - and are printed in the artifact
#: and report so a reader can see the decision did not move to fit results.
POLICY_GATES = {
    "review_selected_test_mcc_floor": 0.70,  # selected model, pooled, test
    "review_format_mcc_floor": 0.50,  # any format, test or external
    "review_selected_external_mcc_floor": 0.60,  # selected model, pooled, external
    "review_active_external_mcc_floor": 0.50,  # active artifact, pooled, external
    "limit_worst_format_test_mcc_floor": 0.70,
    "limit_active_auc_gap_vs_published": 0.03,
    "limit_external_mcc_drop": 0.03,
    "limit_selected_test_auc_floor": 0.95,
}
REVIEW_TEST_MCC_FLOOR = POLICY_GATES["review_selected_test_mcc_floor"]
REVIEW_FORMAT_MCC_FLOOR = POLICY_GATES["review_format_mcc_floor"]
REVIEW_EXTERNAL_MCC_FLOOR = POLICY_GATES["review_selected_external_mcc_floor"]
REVIEW_ACTIVE_EXTERNAL_MCC_FLOOR = POLICY_GATES["review_active_external_mcc_floor"]
LIMIT_FORMAT_MCC_FLOOR = POLICY_GATES["limit_worst_format_test_mcc_floor"]
LIMIT_ACTIVE_AUC_GAP = POLICY_GATES["limit_active_auc_gap_vs_published"]
LIMIT_EXTERNAL_MCC_DROP = POLICY_GATES["limit_external_mcc_drop"]
LIMIT_SELECTED_AUC_FLOOR = POLICY_GATES["limit_selected_test_auc_floor"]

#: The three configurations of the active model's family (XGBoost).  The first
#: reproduces the historical hyper-parameters of ``train_universal.py``; the
#: other two vary capacity/learning rate only.  No search is performed.
CONFIGS: dict[str, dict[str, Any]] = {
    "xgboost_depth8_lr010": {
        "n_estimators": 300,
        "max_depth": 8,
        "learning_rate": 0.1,
        "subsample": 0.8,
        "colsample_bytree": 0.8,
    },
    "xgboost_depth6_lr010": {
        "n_estimators": 300,
        "max_depth": 6,
        "learning_rate": 0.1,
        "subsample": 0.8,
        "colsample_bytree": 0.8,
    },
    "xgboost_depth8_lr005": {
        "n_estimators": 500,
        "max_depth": 8,
        "learning_rate": 0.05,
        "subsample": 0.8,
        "colsample_bytree": 0.8,
    },
}
EARLY_STOPPING_ROUNDS = 30

NOT_CLAIMED = [
    "the corrected metrics prove the model is production-ready",
    "the corrected protocol improves on the historical model (different data "
    "handling and split, so the numbers are not comparable as a gain)",
    "the historical pooled test numbers were computed incorrectly (they were "
    "computed as written; the defect is the selection procedure around them)",
    "a hyperparameter search or feature redesign was performed",
    "the historical 6-format pooled corpus was reproduced (Win32 train and "
    "ELF corpora are absent from this checkout)",
]


def _log(message: str) -> None:
    print(f"[rebaseline] {message}", flush=True)


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _iso(stamp: Any) -> str | None:
    try:
        return datetime.fromtimestamp(float(stamp), tz=timezone.utc).strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        )
    except (TypeError, ValueError, OSError, OverflowError):
        return None


def _git_head() -> str | None:
    import subprocess

    try:
        proc = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            timeout=30,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0:
        return None
    return proc.stdout.strip() or None


# ---------------------------------------------------------------------------
# Split planning (pure)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class FilePlan:
    path: Path
    fmt: str
    kind: str  # "train" | "test"
    week_index: int  # 1-based, chronological within kind
    split: str
    week_start: str  # YYYY-MM-DD taken from the file name


def assign_split(kind: str, week_index: int) -> str:
    """Map a provider week to its corrected split (temporal, deterministic)."""
    if kind == "train":
        return "train" if week_index <= TRAIN_LAST_WEEK else "validation"
    if kind == "test":
        return "test" if week_index <= TEST_LAST_WEEK else "external_holdout"
    raise ValueError(f"unknown week kind: {kind!r}")


def plan_files(data_root: Path, formats: Sequence[str] = FORMAT_ORDER) -> list[FilePlan]:
    """Every corpus file, in deterministic order, with its split assignment."""
    plans: list[FilePlan] = []
    for fmt in formats:
        raw_dir = data_root / FORMAT_ROOT[fmt] / "raw"
        if not raw_dir.is_dir():
            continue
        for kind in ("train", "test"):
            files = sorted(raw_dir.glob(f"*_{fmt}_{kind}.jsonl"))
            for index, path in enumerate(files, start=1):
                plans.append(
                    FilePlan(
                        path=path,
                        fmt=fmt,
                        kind=kind,
                        week_index=index,
                        split=assign_split(kind, index),
                        week_start=path.name[:10],
                    )
                )
    return plans


def external_status(plans: Iterable[FilePlan]) -> str:
    """External holdout availability from the actual file plan, never assumed."""
    for plan in plans:
        if plan.split == "external_holdout":
            return EXTERNAL_STATUS_AVAILABLE
    return EXTERNAL_STATUS_MISSING


# ---------------------------------------------------------------------------
# Global SHA-256 dedup ledger (pure logic; file I/O lives in load_corpus)
# ---------------------------------------------------------------------------


class _Entry:
    __slots__ = ("label", "split", "slot", "conflicted", "rejected")

    def __init__(self, label: int, split: str) -> None:
        self.label = label
        self.split = split
        self.slot: int | None = None
        self.conflicted = False
        self.rejected = False


class DedupLedger:
    """Global SHA-256 dedup with label-conflict detection and reason counts.

    Row disposition is decided here so the accounting invariant
    ``raw_count == deduplicated_count + duplicate_rows + excluded_count``
    can be asserted at the end of the run instead of trusted.  A conflict
    returns the matrix slot of the previously kept row as *revocation* so the
    caller can drop it from the feature matrix.
    """

    def __init__(self) -> None:
        self.seen: dict[str, _Entry] = {}
        self.raw_count = 0
        self.duplicate_rows = 0
        self.cross_split_duplicate_rows = 0
        self.excluded: Counter[str] = Counter()
        self.label_conflict_samples = 0

    def count_excluded(self, reason: str) -> None:
        """Account a raw row that never reaches dedup (e.g. malformed JSON)."""
        self.raw_count += 1
        self.excluded[reason] += 1

    def submit(
        self,
        *,
        ident: str,
        label: Any,
        split: str,
        expected_fmt: str,
        file_type: Any,
    ) -> tuple[str, tuple[str, int] | None]:
        """Classify one raw row.

        Returns ``(action, revocation)`` where *action* is ``build`` /
        ``duplicate`` / ``excluded`` and *revocation* is ``(split, slot)`` of a
        previously kept row that a label conflict has just invalidated.
        """
        self.raw_count += 1
        if label not in (0, 1):
            self.excluded["missing_or_invalid_label"] += 1
            return "excluded", None
        if not isinstance(ident, str) or len(ident) != 64:
            self.excluded["missing_sha256_identity"] += 1
            return "excluded", None
        if file_type is not None and file_type != expected_fmt:
            self.excluded["format_mismatch"] += 1
            return "excluded", None
        entry = self.seen.get(ident)
        if entry is None:
            self.seen[ident] = _Entry(int(label), split)
            return "build", None
        if entry.rejected:
            self.duplicate_rows += 1
            return "duplicate", None
        if entry.label != int(label):
            revocation: tuple[str, int] | None = None
            if not entry.conflicted:
                entry.conflicted = True
                self.label_conflict_samples += 1
                self.excluded["label_conflict_row"] += 1  # the incoming row
                if entry.slot is not None:
                    revocation = (entry.split, entry.slot)
                    entry.slot = None
                    self.excluded["label_conflict_row"] += 1  # the kept row
            else:
                self.excluded["label_conflict_row"] += 1
            return "excluded", revocation
        self.duplicate_rows += 1
        if entry.split != split:
            self.cross_split_duplicate_rows += 1
        return "duplicate", None

    def commit(self, ident: str, slot: int) -> None:
        """Attach the built feature row's matrix slot to *ident*."""
        self.seen[ident].slot = slot

    def reject(self, ident: str, reason: str) -> None:
        """Featurization failed for a freshly registered identity."""
        entry = self.seen.get(ident)
        if entry is None:
            return
        entry.rejected = True
        self.excluded[reason] += 1

    @property
    def deduplicated_count(self) -> int:
        return sum(1 for e in self.seen.values() if e.slot is not None)

    @property
    def excluded_count(self) -> int:
        return sum(self.excluded.values())

    @property
    def duplicate_row_count(self) -> int:
        return self.duplicate_rows

    def integrity(self) -> dict[str, Any]:
        dedup = self.deduplicated_count
        ok = self.raw_count == dedup + self.duplicate_rows + self.excluded_count
        return {
            "invariant": (
                "raw_count == deduplicated_count + duplicate_rows + excluded_count"
            ),
            "holds": bool(ok),
            "raw_count": self.raw_count,
            "deduplicated_count": dedup,
            "duplicate_rows": self.duplicate_rows,
            "excluded_count": self.excluded_count,
        }


# ---------------------------------------------------------------------------
# Chunked feature-matrix store
# ---------------------------------------------------------------------------


class RowMatrix:
    """Chunked float32 row store (millions of Python float objects will not fit)."""

    def __init__(self, n_features: int, chunk_rows: int = 65536) -> None:
        self.n_features = n_features
        self.chunk_rows = chunk_rows
        self._chunks: list[np.ndarray] = []
        self._count = 0
        self._flagged: set[int] = set()

    def add(self, row: Sequence[float]) -> int:
        if self._count % self.chunk_rows == 0:
            self._chunks.append(np.empty((self.chunk_rows, self.n_features), dtype=np.float32))
        chunk_index, offset = divmod(self._count, self.chunk_rows)
        self._chunks[chunk_index][offset] = row
        slot = self._count
        self._count += 1
        return slot

    def flag(self, slot: int) -> None:
        """Mark a row for removal (label conflict revoked it)."""
        self._flagged.add(slot)

    @property
    def n_rows(self) -> int:
        return self._count

    @property
    def n_flagged(self) -> int:
        return len(self._flagged)

    def finalize(self) -> np.ndarray:
        if not self._chunks:
            return np.empty((0, self.n_features), dtype=np.float32)
        trimmed = list(self._chunks)
        used_rows = self._count - sum(c.shape[0] for c in trimmed[:-1])
        trimmed[-1] = trimmed[-1][:used_rows]
        matrix = np.concatenate(trimmed, axis=0)
        self._chunks = []
        if self._flagged:
            keep = np.ones(matrix.shape[0], dtype=bool)
            keep[np.fromiter(self._flagged, dtype=np.int64)] = False
            matrix = matrix[keep]
            self._flagged = set()
        return matrix


# ---------------------------------------------------------------------------
# Split membership fingerprints (pure)
# ---------------------------------------------------------------------------


def split_fingerprint(entries: Sequence[tuple[str, str, int, str, str]]) -> dict[str, str]:
    """Membership SHA-256 per split (plus a combined digest).

    *entries* are ``(split, ident, label, fmt, week_start)`` tuples.  Sorting
    by identity makes the fingerprint independent of processing order: it
    commits to *which* samples are in *which* split, not to file order.
    """
    by_split: dict[str, list[tuple[str, str, int, str, str]]] = {s: [] for s in SPLITS}
    for entry in entries:
        by_split[entry[0]].append(entry)
    fingerprints: dict[str, str] = {}
    for split in SPLITS:
        digest = hashlib.sha256()
        for _, ident, label, fmt, week in sorted(by_split[split], key=lambda e: e[1]):
            digest.update(f"{ident}\t{fmt}\t{label}\t{week}\n".encode())
        fingerprints[split] = digest.hexdigest()
    combined = hashlib.sha256()
    for split in SPLITS:
        combined.update(f"{split}={fingerprints[split]}\n".encode())
    fingerprints["combined"] = combined.hexdigest()
    return fingerprints


# ---------------------------------------------------------------------------
# Validation-only selection and thresholding (pure)
# ---------------------------------------------------------------------------


def mcc_from_counts(tp: int, fp: int, tn: int, fn: int) -> float:
    """Standard binary MCC; 0.0 for a degenerate denominator (sklearn parity)."""
    numerator = tp * tn - fp * fn
    denominator = (tp + fp) * (tp + fn) * (tn + fp) * (tn + fn)
    if denominator == 0:
        return 0.0
    return float(numerator) / float(denominator) ** 0.5


def choose_threshold(
    y_true: Sequence[int],
    proba: Sequence[float],
    grid: Sequence[float] = THRESHOLD_GRID,
) -> tuple[float, float]:
    """Threshold selection on the data it is passed (validation only in main).

    Maximises MCC over *grid*; ties break toward the threshold closest to 0.5,
    then the smaller value, so the choice is deterministic.  Returns
    ``(threshold, mcc_at_threshold)``.
    """
    if len(grid) == 0:
        raise ValueError("threshold grid must not be empty")
    y = np.asarray(y_true, dtype=np.int64)
    p = np.asarray(proba, dtype=np.float64)
    best: tuple[float, float] | None = None
    best_threshold = float(grid[0])
    for threshold in grid:
        pred = (p >= threshold).astype(np.int64)
        tp = int(np.sum((y == 1) & (pred == 1)))
        fp = int(np.sum((y == 0) & (pred == 1)))
        tn = int(np.sum((y == 0) & (pred == 0)))
        fn = int(np.sum((y == 1) & (pred == 0)))
        mcc = mcc_from_counts(tp, fp, tn, fn)
        key = (mcc, -abs(float(threshold) - 0.5))
        if best is None or key > best:
            best = key
            best_threshold = float(threshold)
    assert best is not None
    return best_threshold, best[0]


def select_config(val_records: Sequence[dict[str, Any]]) -> dict[str, Any]:
    """Pick the configuration with the highest *validation* MCC.

    ``val_records`` must arrive in declaration order; ties keep the earlier
    configuration.  A record carrying test or external metrics is rejected by
    construction, so selection cannot silently consume held-out evidence.
    """
    if not val_records:
        raise ValueError("no configuration records to select from")
    for record in val_records:
        banned = sorted(
            key for key in record if "test" in key.lower() or "external" in key.lower()
        )
        if banned:
            raise ValueError(
                f"selection is validation-only; record carries held-out keys {banned}"
            )
    best_index = 0
    for index, record in enumerate(val_records):
        if float(record["val_mcc"]) > float(val_records[best_index]["val_mcc"]):
            best_index = index
    return dict(val_records[best_index])


class SplitAccessCounter:
    """Guards the one-pass rule: a second scoring pass over a split raises."""

    def __init__(self) -> None:
        self._counts: Counter[str] = Counter()

    def enter(self, split: str) -> None:
        if self._counts[split] > 0:
            raise RuntimeError(
                f"split {split!r} already scored in this run "
                f"(access_count={self._counts[split]}); the protocol allows one pass"
            )
        self._counts[split] += 1

    def count(self, split: str) -> int:
        return int(self._counts[split])


# ---------------------------------------------------------------------------
# Metric assembly
# ---------------------------------------------------------------------------


def _jsonify(value: Any) -> Any:
    if isinstance(value, UndefinedMetric):
        return None
    if isinstance(value, float) and np.isnan(value):
        return None
    return value


def metrics_report(
    y_true: Sequence[int],
    proba: Sequence[float],
    threshold: float,
) -> dict[str, Any]:
    """Full metric set with undefined values as ``null`` plus their reasons."""
    metrics, confusion, undefined = compute_metrics(y_true, proba, threshold=threshold)
    return {
        "threshold": float(threshold),
        "n": int(metrics["n"]),
        "positives": int(metrics["positives"]),
        "negatives": int(metrics["negatives"]),
        "metrics": {key: _jsonify(value) for key, value in metrics.items()},
        "undefined_metrics": dict(undefined),
        "confusion_matrix": confusion,
    }


def score_pass(
    *,
    name: str,
    proba: np.ndarray,
    y: np.ndarray,
    threshold: float,
    fmt_labels: np.ndarray,
    formats: Sequence[str] = FORMAT_ORDER,
    threshold_source: str,
) -> dict[str, Any]:
    """One model's scores over one split: pooled plus per-format, never hidden."""
    report: dict[str, Any] = {
        "model": name,
        "threshold": float(threshold),
        "threshold_source": threshold_source,
        "pooled": metrics_report(y, proba, threshold),
        "per_format": {},
    }
    for fmt in formats:
        mask = fmt_labels == fmt
        if not bool(np.any(mask)):
            report["per_format"][fmt] = {"skipped": "no rows for this format"}
            continue
        report["per_format"][fmt] = metrics_report(y[mask], proba[mask], threshold)
    return report


def _pooled_metric(model_report: dict[str, Any], key: str) -> float | None:
    value = model_report.get("pooled", {}).get("metrics", {}).get(key)
    return None if value is None else float(value)


def _per_format_mcc(model_report: dict[str, Any]) -> dict[str, float | None]:
    out: dict[str, float | None] = {}
    for fmt, report in model_report.get("per_format", {}).items():
        if isinstance(report, dict) and "metrics" in report:
            value = report["metrics"].get("mcc")
            out[fmt] = None if value is None else float(value)
        else:
            out[fmt] = None
    return out


# ---------------------------------------------------------------------------
# Corpus loading (I/O + featurization)
# ---------------------------------------------------------------------------


@dataclass
class SplitData:
    matrix: np.ndarray
    y: np.ndarray
    fmt: np.ndarray
    week: np.ndarray

    @property
    def n(self) -> int:
        return int(self.y.shape[0])


def load_corpus(
    plans: Sequence[FilePlan],
    *,
    max_rows_per_file: int | None = None,
    progress: bool = True,
) -> tuple[dict[str, SplitData], DedupLedger, dict[str, Any], dict[str, str]]:
    """Stream every corpus file once: dedup, featurize, split-assign."""
    from malguard.ml.splits import sample_digest

    contract = TrainingSchemaContract.current()
    n_features = len(contract.feature_names)
    ledger = DedupLedger()
    row_matrices = {split: RowMatrix(n_features) for split in SPLITS}
    rows_meta: dict[str, list[tuple[str, int, str, str]]] = {split: [] for split in SPLITS}
    ts_bounds: dict[str, list[float]] = {}
    fmt_raw: Counter[str] = Counter()
    split_raw: Counter[str] = Counter()
    identity_fallback_rows = 0
    feature_failures = 0
    started = time.time()

    for plan_index, plan in enumerate(plans, start=1):
        rows_in_file = 0
        with open(plan.path, encoding="utf-8") as handle:
            for line in handle:
                if max_rows_per_file is not None and rows_in_file >= max_rows_per_file:
                    break
                rows_in_file += 1
                fmt_raw[plan.fmt] += 1
                split_raw[plan.split] += 1
                try:
                    record = json.loads(line)
                except (json.JSONDecodeError, ValueError):
                    ledger.count_excluded("malformed_json")
                    continue
                ident = record.get("sha256")
                if not isinstance(ident, str) or len(ident) != 64:
                    # Fall back to the repo's canonical record digest (itself a
                    # SHA-256 over the record) so a row without a content hash
                    # is salvaged, not silently dropped.
                    try:
                        ident = sample_digest(record)
                    except Exception:  # noqa: BLE001 - counted below, never fatal
                        ident = ""
                    else:
                        identity_fallback_rows += 1
                action, revocation = ledger.submit(
                    ident=ident,
                    label=record.get("label"),
                    split=plan.split,
                    expected_fmt=plan.fmt,
                    file_type=record.get("file_type"),
                )
                if revocation is not None:
                    revoke_split, revoke_slot = revocation
                    row_matrices[revoke_split].flag(revoke_slot)
                if action == "build":
                    try:
                        row = build_feature_row(record, contract)
                    except Exception:  # noqa: BLE001 - excluded with a reason
                        feature_failures += 1
                        ledger.reject(ident, "feature_extraction_failed")
                    else:
                        slot = row_matrices[plan.split].add(row)
                        ledger.commit(ident, slot)
                        rows_meta[plan.split].append(
                            (ident, int(record["label"]), plan.fmt, plan.week_start)
                        )
                        stamp = record.get("first_submission_date")
                        if isinstance(stamp, (int, float)) and not isinstance(stamp, bool):
                            bounds = ts_bounds.setdefault(plan.split, [float(stamp), float(stamp)])
                            bounds[0] = min(bounds[0], float(stamp))
                            bounds[1] = max(bounds[1], float(stamp))
        if progress and (plan_index % 12 == 0 or plan_index == len(plans)):
            _log(
                f"loaded {plan_index}/{len(plans)} files "
                f"({ledger.raw_count} rows, {ledger.deduplicated_count} distinct) "
                f"in {time.time() - started:.0f}s"
            )

    conflicted = {ident for ident, entry in ledger.seen.items() if entry.conflicted}
    split_cache: dict[str, SplitData] = {}
    fingerprint_entries: list[tuple[str, str, int, str, str]] = []
    temporal: dict[str, Any] = {}
    for split in SPLITS:
        kept = [meta for meta in rows_meta[split] if meta[0] not in conflicted]
        matrix = row_matrices[split].finalize()
        if len(kept) != matrix.shape[0]:
            raise RuntimeError(
                f"split {split}: {len(kept)} metadata rows vs {matrix.shape[0]} matrix rows "
                "(label-conflict revocation misaligned)"
            )
        split_cache[split] = SplitData(
            matrix=matrix,
            y=np.array([m[1] for m in kept], dtype=np.int64),
            fmt=np.array([m[2] for m in kept], dtype="<U8"),
            week=np.array([m[3] for m in kept], dtype="U10"),
        )
        fingerprint_entries.extend(
            (split, ident, label, fmt, week) for ident, label, fmt, week in kept
        )
        weeks = sorted({meta[3] for meta in kept})
        bounds = ts_bounds.get(split)
        temporal[split] = {
            "distinct": len(kept),
            "week_count": len(weeks),
            "first_week": weeks[0] if weeks else None,
            "last_week": weeks[-1] if weeks else None,
            "first_submission_date_min": _iso(bounds[0]) if bounds else None,
            "first_submission_date_max": _iso(bounds[1]) if bounds else None,
        }

    fingerprint = split_fingerprint(fingerprint_entries)

    distinct_by_format = Counter(meta[2] for split in SPLITS for meta in rows_meta[split])
    report = {
        "identity": (
            "record sha256, deduplicated globally before split assignment; "
            "sample_digest (SHA-256 of the canonical record) as fallback"
        ),
        "identity_fallback_rows": identity_fallback_rows,
        "feature_extraction_failures": feature_failures,
        "raw_rows_by_format": dict(fmt_raw),
        "raw_rows_by_split": dict(split_raw),
        "distinct_by_format": {fmt: int(distinct_by_format.get(fmt, 0)) for fmt in FORMAT_ORDER},
        "ledger": {
            "raw_count": ledger.raw_count,
            "deduplicated_count": ledger.deduplicated_count,
            "duplicate_rows": ledger.duplicate_row_count,
            "excluded_count": ledger.excluded_count,
            "excluded_breakdown": dict(ledger.excluded),
            "label_conflict_samples": ledger.label_conflict_samples,
            "cross_split_duplicate_rows": ledger.cross_split_duplicate_rows,
            "integrity": ledger.integrity(),
        },
        "temporal_coverage": temporal,
        "elapsed_s": round(time.time() - started, 1),
    }
    return split_cache, ledger, report, fingerprint


def split_distributions(split_cache: dict[str, SplitData]) -> dict[str, Any]:
    """Counts, class/format distributions and temporal-order verification."""
    counts: dict[str, Any] = {}
    for split in SPLITS:
        data = split_cache[split]
        counts[split] = {
            "n": data.n,
            "class_distribution": {
                "negative": int(np.sum(data.y == 0)),
                "positive": int(np.sum(data.y == 1)),
            },
            "format_distribution": {
                fmt: int(np.sum(data.fmt == fmt)) for fmt in FORMAT_ORDER
            },
        }
    order_ok = True
    boundaries = []
    for previous, current in zip(SPLITS, SPLITS[1:]):
        prev_last = temporal_week(split_cache[previous], "last")
        cur_first = temporal_week(split_cache[current], "first")
        contiguous = bool(
            prev_last and cur_first and prev_last < cur_first
        )
        order_ok = order_ok and contiguous
        boundaries.append(
            {
                "from": previous,
                "to": current,
                "last_week": prev_last,
                "first_week": cur_first,
                "strictly_later": contiguous,
            }
        )
    counts["temporal_order"] = {"verified": order_ok, "boundaries": boundaries}
    return counts


def temporal_week(data: SplitData, which: str) -> str | None:
    if data.n == 0:
        return None
    # numpy 2.x has no reduction loop for unicode dtypes; Python min/max over
    # the (interned) week strings is correct and runs once per split.
    if which == "first":
        return min(str(w) for w in data.week.tolist())
    return max(str(w) for w in data.week.tolist())


# ---------------------------------------------------------------------------
# Model training and one-pass evaluation
# ---------------------------------------------------------------------------


def train_configurations(
    train_data: SplitData,
    val_data: SplitData,
    *,
    progress: bool = True,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Fit the fixed configuration set; every metric here is validation-only."""
    import xgboost as xgb

    records: list[dict[str, Any]] = []
    models: dict[str, Any] = {}
    for name, params in CONFIGS.items():
        started = time.time()
        model = xgb.XGBClassifier(
            **params,
            early_stopping_rounds=EARLY_STOPPING_ROUNDS,
            eval_metric="auc",
            random_state=SPLIT_SEED,
            n_jobs=-1,
            tree_method="hist",
        )
        model.fit(
            train_data.matrix,
            train_data.y,
            eval_set=[(val_data.matrix, val_data.y)],
            verbose=False,
        )
        proba = model.predict_proba(val_data.matrix)[:, 1]
        threshold, grid_mcc = choose_threshold(val_data.y, proba)
        at_threshold = metrics_report(val_data.y, proba, threshold)
        at_half = metrics_report(val_data.y, proba, 0.5)
        sklearn_mcc = at_threshold["metrics"]["mcc"]
        best_iteration = getattr(model, "best_iteration", None)
        records.append(
            {
                "name": name,
                "params": {
                    **params,
                    "early_stopping_rounds": EARLY_STOPPING_ROUNDS,
                    "eval_metric": "auc",
                    "random_state": SPLIT_SEED,
                    "tree_method": "hist",
                },
                "fit_seconds": round(time.time() - started, 1),
                "best_iteration": int(best_iteration)
                if best_iteration is not None
                else None,
                "threshold": threshold,
                "val_mcc": grid_mcc,
                "val_mcc_at_0_5": at_half["metrics"]["mcc"],
                "val_auc": at_threshold["metrics"]["auc_roc"],
                "threshold_crosscheck": {
                    "grid_mcc": grid_mcc,
                    "sklearn_mcc": sklearn_mcc,
                    "agree": bool(
                        sklearn_mcc is not None and abs(grid_mcc - float(sklearn_mcc)) < 1e-9
                    ),
                },
                "validation_at_threshold": at_threshold,
            }
        )
        models[name] = model
        if progress:
            _log(
                f"config {name}: val_mcc={grid_mcc:.4f} @threshold={threshold:.2f} "
                f"(fit {records[-1]['fit_seconds']}s, best_iter={records[-1]['best_iteration']})"
            )
    return records, models


def evaluate_models_on_split(
    *,
    split_name: str,
    data: SplitData,
    counter: SplitAccessCounter,
    selected_model: Any,
    selected_name: str,
    threshold: float,
    active_model: Any,
    active_name: str,
    extra_at_half: bool = False,
) -> dict[str, Any]:
    """One gated scoring pass: both models, pooled plus per-format metrics."""
    counter.enter(split_name)
    proba_selected = selected_model.predict_proba(data.matrix)[:, 1]
    proba_active = active_model.predict_proba(data.matrix)[:, 1]
    results = {
        "n": data.n,
        "positive": int(np.sum(data.y == 1)),
        "negative": int(np.sum(data.y == 0)),
        "models": {
            selected_name: score_pass(
                name=selected_name,
                proba=proba_selected,
                y=data.y,
                threshold=threshold,
                fmt_labels=data.fmt,
                threshold_source="validation_only_argmax_mcc",
            ),
            active_name: score_pass(
                name=active_name,
                proba=proba_active,
                y=data.y,
                threshold=0.5,
                fmt_labels=data.fmt,
                threshold_source="library_default_sidecar_has_no_threshold",
            ),
        },
    }
    if extra_at_half and abs(threshold - 0.5) > 1e-12:
        results["models"][selected_name]["pooled_at_0_5"] = metrics_report(
            data.y, proba_selected, 0.5
        )
    return results


# ---------------------------------------------------------------------------
# Production decision (pure)
# ---------------------------------------------------------------------------


def decide_production(
    *,
    integrity_ok: bool,
    integrity_errors: list[str],
    external_status: str,
    test_results: dict[str, Any],
    external_results: dict[str, Any] | None,
    selected_name: str,
    active_name: str,
    historical_auc: float | None,
) -> tuple[str, list[str], list[str]]:
    """Map the corrected evidence onto exactly one allowed production decision.

    Returns ``(decision, review_reasons, limitation_reasons)``.  Policy gates
    are module constants fixed before the run; this function only reads the
    produced evidence, it never adjusts the gates.
    """
    if not integrity_ok:
        return DECISION_BLOCKED, list(integrity_errors), []

    review: list[str] = []
    limitation: list[str] = []

    selected = test_results["models"][selected_name]
    active = test_results["models"][active_name]
    sel_test_mcc = _pooled_metric(selected, "mcc")
    sel_test_auc = _pooled_metric(selected, "auc_roc")
    act_test_auc = _pooled_metric(active, "auc_roc")

    if sel_test_mcc is None or sel_test_mcc < REVIEW_TEST_MCC_FLOOR:
        review.append(
            f"selected model pooled test MCC {sel_test_mcc} below policy floor "
            f"{REVIEW_TEST_MCC_FLOOR}"
        )
    for fmt, value in sorted(_per_format_mcc(selected).items()):
        if value is None or value < REVIEW_FORMAT_MCC_FLOOR:
            review.append(
                f"selected model format {fmt} test MCC {value} below policy floor "
                f"{REVIEW_FORMAT_MCC_FLOOR}"
            )

    sel_ext_mcc: float | None = None
    if external_status == EXTERNAL_STATUS_AVAILABLE and external_results is not None:
        sel_ext = external_results["models"][selected_name]
        act_ext = external_results["models"][active_name]
        sel_ext_mcc = _pooled_metric(sel_ext, "mcc")
        act_ext_mcc = _pooled_metric(act_ext, "mcc")
        if sel_ext_mcc is None or sel_ext_mcc < REVIEW_EXTERNAL_MCC_FLOOR:
            review.append(
                f"selected model external MCC {sel_ext_mcc} below policy floor "
                f"{REVIEW_EXTERNAL_MCC_FLOOR}"
            )
        if act_ext_mcc is None or act_ext_mcc < REVIEW_ACTIVE_EXTERNAL_MCC_FLOOR:
            review.append(
                f"active artifact external MCC {act_ext_mcc} below policy floor "
                f"{REVIEW_ACTIVE_EXTERNAL_MCC_FLOOR}"
            )
        for fmt, value in sorted(_per_format_mcc(sel_ext).items()):
            if value is None or value < REVIEW_FORMAT_MCC_FLOOR:
                review.append(
                    f"selected model external format {fmt} MCC {value} below policy floor "
                    f"{REVIEW_FORMAT_MCC_FLOOR}"
                )
        if sel_test_mcc is not None and sel_ext_mcc is not None:
            drop = sel_test_mcc - sel_ext_mcc
            if drop > LIMIT_EXTERNAL_MCC_DROP:
                limitation.append(
                    f"external MCC drops {drop:.4f} vs test (policy gate "
                    f"{LIMIT_EXTERNAL_MCC_DROP})"
                )
    else:
        limitation.append(
            "external temporal holdout was not available in this checkout, so no "
            "strictly-later-than-selection evidence exists"
        )

    if historical_auc is not None and act_test_auc is not None:
        gap = abs(act_test_auc - historical_auc)
        if gap > LIMIT_ACTIVE_AUC_GAP:
            limitation.append(
                f"active artifact AUC on the corrected test {act_test_auc:.4f} vs "
                f"published pooled {historical_auc:.4f} (gap {gap:.4f} > "
                f"{LIMIT_ACTIVE_AUC_GAP})"
            )
    format_mcc = _per_format_mcc(selected)
    defined = [v for v in format_mcc.values() if v is not None]
    if len(defined) != len(format_mcc):
        limitation.append("per-format MCC undefined for at least one format on test")
    elif defined and min(defined) < LIMIT_FORMAT_MCC_FLOOR:
        limitation.append(
            f"worst format test MCC {min(defined):.4f} below policy floor "
            f"{LIMIT_FORMAT_MCC_FLOOR}"
        )
    if sel_test_auc is not None and sel_test_auc < LIMIT_SELECTED_AUC_FLOOR:
        limitation.append(
            f"selected model pooled test AUC {sel_test_auc:.4f} below policy floor "
            f"{LIMIT_SELECTED_AUC_FLOOR}"
        )

    if review:
        return DECISION_REVIEW, review, limitation
    if limitation:
        return DECISION_LIMITATION, review, limitation
    return DECISION_CORRECTED, review, limitation


# ---------------------------------------------------------------------------
# Historical-vs-corrected assembly
# ---------------------------------------------------------------------------

HISTORICAL_METRIC_KEYS = (
    "test_accuracy",
    "test_auc_roc",
    "test_f1",
    "test_precision",
    "test_recall",
    "test_mcc",
)


def build_comparison(
    sidecar: dict[str, Any],
    test_results: dict[str, Any],
    external_results: dict[str, Any] | None,
    selected_name: str,
    active_name: str,
) -> dict[str, Any]:
    """Historical recorded evidence next to the corrected numbers, no claims."""
    hist_metrics = sidecar.get("metrics", {})
    provenance = sidecar.get("provenance", {})
    pooled_rows = 0
    for key in ("test_tp", "test_fp", "test_tn", "test_fn"):
        pooled_rows += int(hist_metrics.get(key, 0) or 0)

    def _extract(results: dict[str, Any] | None, name: str) -> dict[str, Any] | None:
        if results is None:
            return None
        report = results["models"][name]
        return {
            "pooled": report["pooled"],
            "per_format_mcc": _per_format_mcc(report),
            "threshold": report["threshold"],
            "threshold_source": report["threshold_source"],
        }

    evidence_classes = {}
    raw_metrics = hist_metrics if isinstance(hist_metrics, dict) else {}
    prov_metrics = provenance.get("metrics") if isinstance(provenance, dict) else None
    if isinstance(prov_metrics, dict):
        for key, value in prov_metrics.items():
            if isinstance(value, dict) and "evidence_class" in value:
                evidence_classes[key] = value.get("evidence_class")

    comparison = {
        "historical": {
            "protocol": (
                "pooled 6-format corpus; sample_digest dedup applied within each "
                "split only; stratified random 90/10 split of the provider train "
                "pool (random_state=42); XGB/LGB/RF compared; winner = "
                "max(auc_roc) on the pooled test split (M9-LEAK-002); "
                "threshold = library default 0.5"
            ),
            "pooled_test_rows": pooled_rows,
            "pooled_metrics": {
                key: (raw_metrics.get(key) or {}).get("value")
                if isinstance(raw_metrics.get(key), dict)
                else raw_metrics.get(key)
                for key in HISTORICAL_METRIC_KEYS
            },
            "evidence_classes": evidence_classes,
            "worst_evidence_class": provenance.get("worst_evidence_class"),
            "split_description": provenance.get("split_description"),
            "documented_defects": provenance.get("defects", []),
        },
        "corrected": {
            "selected_on_heldout_test": _extract(test_results, selected_name),
            "active_artifact_on_heldout_test": _extract(test_results, active_name),
            "selected_on_external_holdout": _extract(external_results, selected_name),
            "active_artifact_on_external_holdout": _extract(external_results, active_name),
        },
        "comparability": (
            "Historical and corrected numbers come from different corpora "
            "(6 formats incl. Win32/ELF vs 4 formats on disk), different split "
            "rules (random pooled vs strictly temporal) and different selection "
            "rules (test AUC vs validation MCC). Deltas are descriptive only."
        ),
        "not_claimed": NOT_CLAIMED,
    }

    hist_auc = comparison["historical"]["pooled_metrics"].get("test_auc_roc")
    sel = comparison["corrected"]["selected_on_heldout_test"]
    active = comparison["corrected"]["active_artifact_on_heldout_test"]
    deltas: dict[str, Any] = {}
    if hist_auc is not None and sel is not None:
        sel_auc = sel["pooled"]["metrics"].get("auc_roc")
        if sel_auc is not None:
            deltas["selected_test_auc_minus_historical_pooled_auc"] = (
                float(sel_auc) - float(hist_auc)
            )
    if hist_auc is not None and active is not None:
        act_auc = active["pooled"]["metrics"].get("auc_roc")
        if act_auc is not None:
            deltas["active_test_auc_minus_historical_pooled_auc"] = (
                float(act_auc) - float(hist_auc)
            )
    comparison["deltas_descriptive_only"] = deltas
    return comparison


def load_m3_evidence() -> dict[str, Any] | None:
    """Optional class-A reproduction numbers for the report comparison table."""
    path = REPO_ROOT / "docs" / "audit" / "evidence" / "m3" / "heldout_split_metrics.json"
    if not path.is_file():
        return None
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return None
    out: dict[str, Any] = {}
    for fmt in ("apk", "pdf"):
        block = payload.get(fmt)
        if isinstance(block, dict):
            out[fmt] = {
                key: block.get(key)
                for key in ("n", "auc_roc", "mcc", "accuracy", "f1")
                if key in block
            }
    return out or None


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------


def _json_default(value: Any) -> Any:
    if isinstance(value, UndefinedMetric):
        return None
    if isinstance(value, np.generic):
        return value.item()
    if isinstance(value, np.ndarray):
        return value.tolist()
    raise TypeError(f"not JSON serializable: {type(value).__name__}")


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Leakage-safe rebaseline of the active universal model's evidence."
    )
    parser.add_argument("--data-root", default="datasets/ember2024")
    parser.add_argument("--output", default="experiments/universal_model_rebaseline.json")
    parser.add_argument("--max-rows-per-file", type=int, default=None)
    parser.add_argument("--quiet", action="store_true")
    args = parser.parse_args(argv)

    progress = not args.quiet
    data_root = Path(args.data_root)
    if not data_root.is_absolute():
        data_root = REPO_ROOT / data_root
    output = Path(args.output)
    if not output.is_absolute():
        output = REPO_ROOT / output

    started = time.time()
    joblib_path = REPO_ROOT / "models" / "xgboost_v1.0.joblib"
    sidecar_path = REPO_ROOT / "models" / "xgboost_v1.0.json"
    joblib_before = _sha256_file(joblib_path)
    sidecar_before = _sha256_file(sidecar_path)
    sidecar = json.loads(sidecar_path.read_text(encoding="utf-8"))

    import joblib

    active_model = joblib.load(joblib_path)
    active_name = "universal.xgboost_v1.0"
    selected_name = "corrected_selected"

    integrity_errors: list[str] = []
    plans = plan_files(data_root)
    ext_status = external_status(plans)
    if progress:
        _log(
            f"planned {len(plans)} corpus files; external holdout status: {ext_status}"
        )

    split_cache, ledger, dataset_report, fingerprint = load_corpus(
        plans, max_rows_per_file=args.max_rows_per_file, progress=progress
    )
    distributions = split_distributions(split_cache)
    integrity = dataset_report["ledger"]["integrity"]
    if not integrity["holds"]:
        integrity_errors.append(
            "dedup accounting invariant violated: "
            + json.dumps({k: integrity[k] for k in ("raw_count", "deduplicated_count",
                                                    "duplicate_rows", "excluded_count")})
        )
    for split in ("train", "validation", "test"):
        if split_cache[split].n == 0:
            integrity_errors.append(f"split {split!r} has zero rows")
    if not distributions["temporal_order"]["verified"]:
        integrity_errors.append("temporal ordering of splits could not be verified")
    if plans and ext_status == EXTERNAL_STATUS_MISSING:
        integrity_errors.append("corpus files present but no external-holdout weeks planned")

    # -- selection: validation only ----------------------------------------
    selection_records, fitted = train_configurations(
        split_cache["train"], split_cache["validation"], progress=progress
    )
    selected_record = select_config(selection_records)
    selected_model = fitted[selected_record["name"]]
    chosen_threshold = float(selected_record["threshold"])
    if progress:
        _log(
            f"selected {selected_record['name']} on validation MCC "
            f"({selected_record['val_mcc']:.4f}); threshold {chosen_threshold:.2f}"
        )

    # -- one test pass, one external pass -----------------------------------
    counter = SplitAccessCounter()
    test_results = evaluate_models_on_split(
        split_name="test",
        data=split_cache["test"],
        counter=counter,
        selected_model=selected_model,
        selected_name=selected_name,
        threshold=chosen_threshold,
        active_model=active_model,
        active_name=active_name,
        extra_at_half=True,
    )
    external_results: dict[str, Any] | None = None
    if ext_status == EXTERNAL_STATUS_AVAILABLE:
        external_results = evaluate_models_on_split(
            split_name="external_holdout",
            data=split_cache["external_holdout"],
            counter=counter,
            selected_model=selected_model,
            selected_name=selected_name,
            threshold=chosen_threshold,
            active_model=active_model,
            active_name=active_name,
        )
    if counter.count("test") != 1:
        integrity_errors.append("test_access_count is not 1")
    if external_results is not None and counter.count("external_holdout") != 1:
        integrity_errors.append("external_holdout access_count is not 1")

    # -- decision -----------------------------------------------------------
    historical_metrics = sidecar.get("metrics", {})
    hist_auc_raw = historical_metrics.get("test_auc_roc")
    if isinstance(hist_auc_raw, dict):
        hist_auc = float(hist_auc_raw.get("value")) if hist_auc_raw.get("value") else None
    elif hist_auc_raw is None:
        hist_auc = None
    else:
        hist_auc = float(hist_auc_raw)

    decision, review_reasons, limitation_reasons = decide_production(
        integrity_ok=not integrity_errors,
        integrity_errors=integrity_errors,
        external_status=ext_status,
        test_results=test_results,
        external_results=external_results,
        selected_name=selected_name,
        active_name=active_name,
        historical_auc=hist_auc,
    )

    joblib_after = _sha256_file(joblib_path)
    sidecar_after = _sha256_file(sidecar_path)
    artifact_unchanged = joblib_before == joblib_after and sidecar_before == sidecar_after
    if not artifact_unchanged:
        integrity_errors.append("production model artifact changed during the run")
        if decision != DECISION_BLOCKED:
            decision = DECISION_BLOCKED

    comparison = build_comparison(
        sidecar, test_results, external_results, selected_name, active_name
    )
    m3 = load_m3_evidence()

    n_formats = sum(
        1 for fmt in FORMAT_ORDER if dataset_report["distinct_by_format"].get(fmt, 0) > 0
    )
    artifact: dict[str, Any] = {
        "protocol": {
            "name": "universal_model_rebaseline",
            "version": "1.0",
            "generated_utc": datetime.now(tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "script": "scripts/ml/rebaseline_universal.py",
            "git_commit": _git_head(),
            "split_seed": SPLIT_SEED,
            "split_method": "temporal_by_provider_week",
            "primary_metric": "mcc",
            "selection_data": "validation only",
            "threshold_data": "validation only",
            "configs_considered": len(CONFIGS),
            "early_stopping_rounds": EARLY_STOPPING_ROUNDS,
            "early_stopping_data": "validation",
            "test_policy": "exactly one scoring pass, enforced by SplitAccessCounter",
            "external_holdout_policy": (
                "provider test weeks 7-12 (strictly later than training, "
                "validation, selection and threshold data); scored once"
            ),
            "scope_note": (
                "Win32 train and ELF corpora are absent from this checkout, so the "
                "historical pooled 6-format corpus is not reconstructible; corrected "
                f"evidence covers {n_formats} on-disk formats"
            ),
        },
        "active_model": {
            "display_name": "universal.xgboost v1.0",
            "joblib_path": "models/xgboost_v1.0.joblib",
            "sidecar_path": "models/xgboost_v1.0.json",
            "artifact_sha256": joblib_before,
            "sidecar_sha256": sidecar_before,
            "artifact_sha256_after_run": joblib_after,
            "sidecar_sha256_after_run": sidecar_after,
            "production_artifact_unchanged": artifact_unchanged,
            "schema_id": (sidecar.get("provenance") or {}).get("schema_id"),
            "n_features": (sidecar.get("provenance") or {}).get("n_features"),
            "is_active": sidecar.get("is_active"),
            "historical_metrics": {
                key: (historical_metrics.get(key) or {}).get("value")
                if isinstance(historical_metrics.get(key), dict)
                else historical_metrics.get(key)
                for key in HISTORICAL_METRIC_KEYS
            },
            "worst_evidence_class": (sidecar.get("provenance") or {}).get(
                "worst_evidence_class"
            ),
        },
        "dataset": {"source_root": str(data_root.relative_to(REPO_ROOT).as_posix()),
                    "formats_reconstructed": list(FORMAT_ORDER),
                    "files_planned": len(plans),
                    **dataset_report},
        "split": {
            "method": "temporal_by_provider_week",
            "split_seed": SPLIT_SEED,
            "boundaries": {
                "train_weeks": [1, TRAIN_LAST_WEEK],
                "validation_weeks": [TRAIN_LAST_WEEK + 1, 52],
                "test_weeks": [1, TEST_LAST_WEEK],
                "external_holdout_weeks": [TEST_LAST_WEEK + 1, 12],
            },
            "counts": {split: split_cache[split].n for split in SPLITS},
            "class_distribution": {
                split: distributions[split]["class_distribution"] for split in SPLITS
            },
            "format_distribution": {
                split: distributions[split]["format_distribution"] for split in SPLITS
            },
            "temporal_order": distributions["temporal_order"],
            "fingerprints": fingerprint,
            "cross_split_identity_overlap": 0,
            "cross_split_identity_note": (
                "global dedup assigns each identity to exactly one split; "
                f"{dataset_report['ledger']['cross_split_duplicate_rows']} duplicate rows "
                "planned for a different split than their first occurrence were "
                "counted as duplicates and never scored"
            ),
        },
        "selection": {
            "primary_metric": "mcc",
            "data": "validation only",
            "threshold_grid": f"{THRESHOLD_GRID[0]:.2f}..{THRESHOLD_GRID[-1]:.2f} step 0.01",
            "configs": selection_records,
            "selected_config": selected_record["name"],
            "selected_params": selected_record["params"],
            "threshold": {
                "value": chosen_threshold,
                "source": "validation argmax MCC",
                "validation_metrics_at_threshold": selected_record[
                    "validation_at_threshold"
                ],
            },
        },
        "heldout_test": {
            "test_access_count": counter.count("test"),
            "definition": (
                "provider *_test.jsonl weeks 1-6 (2024-09-22..2024-11-02), "
                "globally deduplicated; never used for training, early stopping, "
                "configuration selection or threshold selection"
            ),
            **test_results,
        },
        "external_holdout": {
            "status": ext_status,
            "external_access_count": counter.count("external_holdout"),
            "definition": (
                "provider *_test.jsonl weeks 7-12 (2024-11-03..2024-12-14), "
                "globally deduplicated; strictly later than all data used for "
                "training, selection and thresholding"
            ),
            "results": external_results,
        },
        "historical_vs_corrected": comparison,
        "m3_class_a_reproduction": m3,
        "production_decision": {
            "decision": decision,
            "allowed_decisions": list(DECISIONS),
            "policy_gates": POLICY_GATES,
            "review_reasons": review_reasons,
            "limitation_reasons": limitation_reasons,
            "integrity_errors": integrity_errors,
            "active_model_modified": not artifact_unchanged,
            "not_claimed": NOT_CLAIMED,
        },
        "reproducibility": {
            "commands": [
                ".venv\\Scripts\\python.exe -m scripts.ml.rebaseline_universal",
                ".venv\\Scripts\\python.exe -m pytest tests/unit/test_ml/"
                "test_universal_model_rebaseline.py -q",
                ".venv\\Scripts\\python.exe -m ruff check scripts/ml/"
                "rebaseline_universal.py tests/unit/test_ml/"
                "test_universal_model_rebaseline.py",
            ],
            "artifacts": [
                "experiments/universal_model_rebaseline.json",
                "docs/ml/UNIVERSAL_MODEL_REBASELINE_REPORT.md",
            ],
            "elapsed_s": round(time.time() - started, 1),
            "max_rows_per_file": args.max_rows_per_file,
        },
    }

    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(
        json.dumps(artifact, indent=2, default=_json_default, allow_nan=False) + "\n",
        encoding="utf-8",
    )

    sel_test = test_results["models"][selected_name]["pooled"]
    act_test = test_results["models"][active_name]["pooled"]
    _log(f"decision: {decision}")
    for reason in review_reasons:
        _log(f"  review: {reason}")
    for reason in limitation_reasons:
        _log(f"  limitation: {reason}")
    _log(
        f"selected model test: mcc={sel_test['metrics'].get('mcc')} "
        f"auc={sel_test['metrics'].get('auc_roc')}"
    )
    _log(
        f"active artifact test: mcc={act_test['metrics'].get('mcc')} "
        f"auc={act_test['metrics'].get('auc_roc')}"
    )
    _log(f"wrote {output} ({artifact['reproducibility']['elapsed_s']}s)")
    return 0 if not integrity_errors else 1


if __name__ == "__main__":
    raise SystemExit(main())
