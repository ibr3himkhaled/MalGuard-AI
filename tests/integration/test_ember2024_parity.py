"""Parity and scoring checks against real, labelled EMBER2024 rows.

The local corpus under ``datasets/ember2024/{apk,pdf}/raw`` holds the official
EMBER2024 ``*_test.jsonl`` splits: raw ``thrember`` feature dicts plus a
``label``. They are the rows ``train_universal.py`` scored its metrics on for
the ``APK`` and ``PDF`` members of the training population.

Skipped automatically when the corpus is not present.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from malguard.ml.inference import InferenceService
from malguard.ml.universal_features import flatten_features
from malguard.ml.universal_schema import FEATURE_NAMES
from tests.conftest import requires_external_corpus, requires_model_artifacts

EMBER_ROOT = Path(__file__).resolve().parents[2] / "datasets" / "ember2024"
PDF_RAW = EMBER_ROOT / "pdf" / "raw"

NAMES = list(FEATURE_NAMES)


def _rows(subtype: str, limit: int) -> list[dict]:
    raw_dir = EMBER_ROOT / subtype / "raw"
    files = sorted(raw_dir.glob(f"*_{subtype.upper()}_test.jsonl"))
    rows: list[dict] = []
    for path in files:
        with open(path, "r", encoding="utf-8") as handle:
            for line in handle:
                line = line.strip()
                if line:
                    rows.append(json.loads(line))
                if len(rows) >= limit:
                    return rows
    return rows


pytestmark = [
    pytest.mark.skipif(
        not PDF_RAW.exists() or not list(PDF_RAW.glob("*_test.jsonl")),
        reason="EMBER2024 PDF test split not available on this machine",
    ),
    requires_external_corpus(str(PDF_RAW)),
]


class TestFlattenerMatchesTrainingOnLabelledRows:
    def test_no_drift_against_the_training_implementation(
        self, training_pipeline
    ) -> None:
        """100 real rows must flatten identically in both implementations."""
        _, training_flatten = training_pipeline
        for record in _rows("pdf", 100):
            reference = training_flatten(record)
            shipped = flatten_features(record)
            assert set(reference) == set(shipped)
            for key, value in reference.items():
                assert float(value) == float(shipped[key]), key

    def test_required_keys_are_present_on_labelled_rows(self) -> None:
        from malguard.ml.universal_features import required_feature_keys

        required = required_feature_keys()
        for record in _rows("pdf", 100):
            flat = flatten_features(record)
            assert not (required - set(flat))

    def test_string_header_fields_are_absent_in_these_rows(self) -> None:
        """Documented: EMBER2024 APK/PDF rows carry no coff.machine/subsystem,
        so the two features with the documented deviation are 0.0 on both
        sides here. The deviation is exercised by real PE bytes instead."""
        for record in _rows("pdf", 100):
            header = record.get("header") or {}
            coff = header.get("coff") or {}
            optional = header.get("optional") or {}
            assert coff.get("machine") is None
            assert optional.get("subsystem") is None


@requires_model_artifacts
class TestModelScoresLabelledRows:
    def test_inference_on_held_out_pdf_rows_is_not_random(self) -> None:
        """A sanity floor, not a headline metric: the shipped path must beat
        chance on held-out labelled data. Full figures live in
        docs/ml/PE_INFERENCE_VALIDATION.md."""
        import numpy as np

        rows = _rows("pdf", 500)
        assert len(rows) == 500

        labels = np.asarray([int(r.get("label", 0)) for r in rows], dtype=np.int32)
        service = InferenceService()
        scores: list[float] = []
        for record in rows:
            flat = flatten_features(record)
            sample = {name: float(flat.get(name, 0.0)) for name in NAMES}
            scores.append(float(
                service.predict(sample, file_type="pdf", target_analyzer="pdf").confidence
            ))

        # Threshold comes from the model's own sidecar, not a hard 0.5.
        from malguard.execution.executor import AnalysisExecutor

        active = (
            AnalysisExecutor()
            .inference_service.engine.registry.get_active_for_analyzer("pdf")
        )
        threshold, _source = AnalysisExecutor._legacy_threshold(
            Path(active.file_path).with_suffix(".json")
        )
        assert threshold is not None
        predicted = np.asarray([1 if s >= threshold else 0 for s in scores])
        accuracy = float((predicted == labels).mean())
        assert accuracy >= 0.85, f"accuracy {accuracy:.4f} on held-out PDF rows"

        from sklearn.metrics import roc_auc_score

        auc = float(roc_auc_score(labels, np.asarray(scores)))
        assert auc >= 0.9, f"auc {auc:.4f} on held-out PDF rows"
