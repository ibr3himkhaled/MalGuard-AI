"""M9 integration: the real EMBER2024 corpus is duplicated row-for-row.

The unit tests in ``tests/unit/test_m9_reproducibility.py`` pin the audit
*logic* against miniature fixtures. This file pins the *finding* against the
real corpus, so that if someone regenerates the data, fixes the duplication, or
reintroduces it, the test says so rather than letting a stale report survive.

These tests read the 10 GB corpus and are therefore slower than the unit suite.
They never write to ``datasets/``.

M9-LEAK-001: every JSONL row appears exactly twice, so all recorded row counts
are 2x the effective sample size. See docs/ml/DATA_LEAKAGE_AUDIT.md.
"""

from __future__ import annotations

import hashlib
import json
from collections import Counter
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
CORPUS = REPO_ROOT / "datasets" / "ember2024"
FORMATS = ("apk", "pdf")
SPLITS = ("train", "test")

#: Recorded in M3/M8 reports. M9 found these are raw row counts, not distinct
#: samples; the distinction is the whole point of this file.
RECORDED_ROWS = {
    ("apk", "train"): 416_000,
    ("apk", "test"): 96_000,
    ("pdf", "train"): 104_000,
    ("pdf", "test"): 24_000,
}
#: The true effective sample sizes.
DISTINCT_SAMPLES = {
    ("apk", "train"): 208_000,
    ("apk", "test"): 48_000,
    ("pdf", "train"): 52_000,
    ("pdf", "test"): 12_000,
}


def _files(fmt: str, split: str) -> list[Path]:
    return sorted((CORPUS / fmt / "raw").glob(f"*_{fmt.upper()}_{split}.jsonl"))


def _scan(fmt: str, split: str) -> tuple[int, dict[str, int], dict[str, set[str]]]:
    """Return (rows, multiplicity, labels-per-digest) for one split."""
    multiplicity: Counter[str] = Counter()
    labels: dict[str, set[str]] = {}
    rows = 0
    for fp in _files(fmt, split):
        with open(fp, "r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                rows += 1
                rec = json.loads(line)
                h = hashlib.sha256(
                    json.dumps(rec, sort_keys=True, separators=(",", ":"),
                               default=str).encode("utf-8")
                ).hexdigest()
                multiplicity[h] += 1
                labels.setdefault(h, set()).add(str(rec.get("label")))
    return rows, dict(multiplicity), labels


def _corpus_present() -> bool:
    return all(_files(f, s) for f in FORMATS for s in SPLITS)


requires_corpus = pytest.mark.skipif(
    not _corpus_present(),
    reason="EMBER2024 raw corpus not present on this machine",
)


@pytest.fixture(scope="module")
def scans() -> dict[tuple[str, str], tuple[int, dict[str, int], dict[str, set[str]]]]:
    return {k: _scan(*k) for k in
            [(f, s) for f in FORMATS for s in SPLITS]}


class TestRowDuplication:
    @requires_corpus
    @pytest.mark.parametrize("fmt,split", list(RECORDED_ROWS))
    def test_every_row_appears_exactly_twice(
        self, scans, fmt: str, split: str
    ):
        """M9-LEAK-001. If this fails, either the corpus was fixed or the
        duplication moved - both need the reports updated."""
        rows, multiplicity, _ = scans[(fmt, split)]
        hist = Counter(multiplicity.values())
        assert hist == {2: len(multiplicity)}, (
            f"{fmt}/{split} multiplicity histogram is {dict(hist)}, expected "
            f"every distinct sample to appear exactly twice"
        )

    @requires_corpus
    @pytest.mark.parametrize("fmt,split", list(RECORDED_ROWS))
    def test_recorded_row_count_is_twice_the_distinct_count(
        self, scans, fmt: str, split: str
    ):
        rows, multiplicity, _ = scans[(fmt, split)]
        assert rows == RECORDED_ROWS[(fmt, split)]
        assert len(multiplicity) == DISTINCT_SAMPLES[(fmt, split)]
        assert rows == 2 * len(multiplicity)

    @requires_corpus
    def test_corpus_totals(self, scans):
        total_rows = sum(v[0] for v in scans.values())
        total_distinct = sum(len(v[1]) for v in scans.values())
        assert total_rows == 640_000
        assert total_distinct == 320_000

    @requires_corpus
    def test_duplication_is_within_each_file(self):
        """Distinguishes 'file written twice' from 'each file doubled'."""
        for fmt in FORMATS:
            for split in SPLITS:
                for fp in _files(fmt, split):
                    rows: set[str] = set()
                    total = 0
                    with open(fp, "r", encoding="utf-8") as fh:
                        for line in fh:
                            line = line.strip()
                            if not line:
                                continue
                            total += 1
                            rows.add(line)
                    assert len(rows) * 2 == total, (
                        f"{fp.name}: {total} rows but {len(rows)} distinct"
                    )


class TestNoCrossSplitLeakage:
    @requires_corpus
    @pytest.mark.parametrize("fmt", FORMATS)
    def test_train_and_test_samples_are_disjoint(self, scans, fmt: str):
        train_digests = set(scans[(fmt, "train")][1])
        test_digests = set(scans[(fmt, "test")][1])
        shared = train_digests & test_digests
        assert not shared, (
            f"{fmt}: {len(shared)} distinct samples appear in both train and "
            f"test, e.g. {sorted(shared)[:3]}"
        )

    @requires_corpus
    @pytest.mark.parametrize("fmt", FORMATS)
    def test_train_and_test_files_are_disjoint(self, fmt: str):
        train = {p.name for p in _files(fmt, "train")}
        test = {p.name for p in _files(fmt, "test")}
        assert not train & test

    @requires_corpus
    @pytest.mark.parametrize("key", list(RECORDED_ROWS))
    def test_no_label_conflicts(self, scans, key: tuple[str, str]):
        """A repeated sample with two labels is a labelling bug, not duplication."""
        _, _, labels = scans[key]
        conflicts = {d: v for d, v in labels.items() if len(v) > 1}
        assert not conflicts, f"{key}: {len(conflicts)} samples have conflicting labels"


class TestRecordedMetricsSurviveDeduplication:
    """Uniform duplication cannot move a point estimate, only ``n``.

    This is why the M3/M8 metric values stand as measured while their sample
    counts do not. If this test ever fails, the recorded values are not
    reproducible and the G9 claim is void.
    """

    @staticmethod
    def _metrics(y_true: list[int], y_pred: list[int], proba: list[float]) -> dict:
        from sklearn.metrics import (
            accuracy_score,
            f1_score,
            matthews_corrcoef,
            roc_auc_score,
        )

        return {
            "accuracy": accuracy_score(y_true, y_pred),
            "auc_roc": roc_auc_score(y_true, proba),
            "f1": f1_score(y_true, y_pred),
            "mcc": matthews_corrcoef(y_true, y_pred),
        }

    @requires_corpus
    def test_pdf_metrics_identical_raw_vs_deduplicated(self):
        import joblib
        import numpy as np

        from malguard.ml.universal_features import flatten_features
        from malguard.ml.universal_schema import FEATURE_NAMES

        names = list(FEATURE_NAMES)
        idx = {n: i for i, n in enumerate(names)}
        model = joblib.load(str(REPO_ROOT / "models" / "xgboost_v1.0.joblib"))

        def _run(dedup: bool) -> dict:
            y: list[int] = []
            rows: list[list[float]] = []
            seen: set[str] = set()
            for fp in _files("pdf", "test"):
                with open(fp, "r", encoding="utf-8") as fh:
                    for line in fh:
                        line = line.strip()
                        if not line:
                            continue
                        rec = json.loads(line)
                        h = hashlib.sha256(
                            json.dumps(rec, sort_keys=True, separators=(",", ":"),
                                       default=str).encode("utf-8")).hexdigest()
                        if dedup and h in seen:
                            continue
                        seen.add(h)
                        flat = flatten_features(rec)
                        vec = [0.0] * len(names)
                        for k, v in flat.items():
                            j = idx.get(k)
                            if j is not None:
                                vec[j] = float(v)
                        rows.append(vec)
                        y.append(int(rec.get("label", 0)))
            X = np.asarray(rows, dtype=np.float32)
            p = model.predict_proba(X)[:, 1]
            return self._metrics(y, (p >= 0.5).astype(int).tolist(), p.tolist())

        raw = _run(dedup=False)
        dedup = _run(dedup=True)
        for k in raw:
            assert raw[k] == pytest.approx(dedup[k], abs=0.0), (
                f"{k} changed under deduplication: {raw[k]} -> {dedup[k]}"
            )
        assert dedup["accuracy"] == pytest.approx(0.9423333333333334)
        assert dedup["auc_roc"] == pytest.approx(0.9801176388888889)
        assert dedup["f1"] == pytest.approx(0.9402314734841941)
        assert dedup["mcc"] == pytest.approx(0.8868629431063326)
