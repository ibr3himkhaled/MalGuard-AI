"""Publication rules for an experimental candidate sidecar.

The defect these tests exist to prevent is concrete: ``win32_candidate v0.2.0``
records its artifact digest at the top level only, so discovery rejects it as
``artifact-not-bound`` even though the file beside it is the right file. A
sidecar that repeats that mistake looks complete to a human reader and is
useless to the loader.

They also pin the two claims that would turn a candidate into an accidental
production model: ``is_active`` must be false and no Win64 coverage may be
claimed for a Win32-only run.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from malguard.ml.discovery import sidecar_violations
from scripts.training.publish_candidate_sidecar import build_sidecar


def _metrics(value: float) -> dict[str, float]:
    return {
        "roc_auc": value,
        "average_precision": value,
        "mcc": value,
        "f1": value,
        "precision": value,
        "recall": value,
        "accuracy": value,
        "false_positive_rate": value,
        "false_negative_rate": value,
        "n_rows": 100,
    }


def _training_record() -> dict:
    return {
        "run_name": "exp-012-win32-v03",
        "milestone": "M49",
        "completed_utc": "2026-10-30T12:00:00+00:00",
        "source_commit": "a" * 40,
        "source_dirty": True,
        "dataset": {
            "name": "EMBER2024 Win32 (PE)",
            "version": "1.2.0",
            "source": "https://huggingface.co/datasets/joyce8/EMBER2024",
            "digest": "d" * 64,
            "digest_kind": "sha256 over sorted [name, sha256] source JSONL pairs",
            "file_count": 128,
            "rows_prepared": 1862117,
            "cache_key": "56a00b1c8d49aade",
        },
        "training": {
            "seed": 20261004,
            "winner": {"model_type": "xgboost"},
            "threshold": {"objective": "youden_j"},
        },
        "manifest": {
            "path": "experiments/exp-012-win32-v03/split_manifest.json",
            "canonical_digest": "m" * 64,
            "split_algorithm": {"strategy": "temporal", "validation_fraction": 0.15},
            "splits": {
                "train": {"rows": 10, "members_digest": "1" * 64},
                "validation": {"rows": 5, "members_digest": "2" * 64},
                "test": {"rows": 7, "members_digest": "3" * 64},
                "challenge": {"rows": 2, "members_digest": "4" * 64},
            },
            "cross_split_overlap": {"train__test": 0},
            "binding": {"verified": True},
        },
    }


def _evaluation(*, include_recorded_point: bool = True) -> dict:
    point = {
        "name": "each_artifact_recorded",
        "validation": {"candidate": _metrics(0.81)},
        "test": {"candidate": _metrics(0.82)},
    }
    manifest_path = "experiments/exp-012-win32-v03/split_manifest.json"
    return {
        "protocol": {"split_manifest": {"path": manifest_path}},
        "operating_points": [point] if include_recorded_point else [],
        "challenge": {"candidate": _metrics(0.83)},
    }


def _payload() -> dict:
    return {
        "threshold": 0.4173818315437171,
        "feature_names": [f"f{i}" for i in range(3)],
        "schema_id": "4e90a866324b0758",
        "schema_version": "1.2.0",
    }


def _sidecar(**overrides: object) -> dict:
    kwargs: dict = dict(
        training_record=_training_record(),
        evaluation=_evaluation(),
        payload=_payload(),
        artifact_sha256="e" * 64,
        training_record_sha256="f" * 64,
        evaluation_sha256="0" * 64,
        name="win32_candidate",
        version="0.3.0",
        artifact_filename="win32_candidate_v0.3.0.joblib",
    )
    kwargs.update(overrides)
    return build_sidecar(**kwargs)


def test_sidecar_is_accepted_by_discovery_and_bound_to_the_artifact() -> None:
    sidecar = _sidecar()
    assert sidecar_violations(sidecar) == ()
    assert sidecar["provenance"]["artifact_sha256"] == "e" * 64
    assert sidecar["provenance"]["artifact_filename"] == "win32_candidate_v0.3.0.joblib"


def test_sidecar_is_not_active_and_claims_only_win32() -> None:
    sidecar = _sidecar()
    assert sidecar["is_active"] is False
    assert sidecar["activation"]["auto_activate"] is False
    assert sidecar["supported_pe_subtypes"] == ["win32"]
    assert sidecar["supported_format"] == "pe"


def test_each_metric_carries_its_evidence_class_and_value() -> None:
    provenance = _sidecar()["provenance"]["metrics"]
    assert provenance["test_roc_auc"]["evidence_class"] == "A"
    assert provenance["test_roc_auc"]["value"] == pytest.approx(0.82)
    assert provenance["validation_roc_auc"]["value"] == pytest.approx(0.81)
    assert provenance["challenge_false_negative_rate"]["evidence_class"] == "A"


def test_undefined_metrics_are_not_given_a_class_or_a_zero() -> None:
    evaluation = _evaluation()
    evaluation["challenge"]["candidate"]["false_positive_rate"] = float("nan")
    sidecar = _sidecar(evaluation=evaluation)
    # The raw challenge block keeps the undefined value (serialised to null by
    # jsonable later); the per-metric provenance must not claim a class for it.
    assert "challenge_false_positive_rate" not in sidecar["provenance"]["metrics"]


def test_missing_recorded_operating_point_is_refused() -> None:
    with pytest.raises(SystemExit, match="each_artifact_recorded"):
        _sidecar(evaluation=_evaluation(include_recorded_point=False))


def test_removing_the_provenance_binding_reproduces_the_v0_2_0_defect(
    tmp_path: Path,
) -> None:
    artifact = tmp_path / "win32_candidate_v0.3.0.joblib"
    artifact.write_bytes(b"not really a model")
    sidecar = _sidecar()
    del sidecar["provenance"]["artifact_sha256"]
    # A top-level digest alone is exactly what discovery rejects.
    sidecar["artifact_sha256"] = "e" * 64
    problems = sidecar_violations(sidecar, artifact=artifact, verify_digest=True)
    assert any("artifact-not-bound" in problem for problem in problems)


def test_sidecar_serialises_as_strict_json() -> None:
    sidecar = _sidecar()
    sidecar["metrics"]["challenge"]["false_positive_rate"] = float("nan")
    # jsonable is what the publisher writes through; undefined values become
    # null, and allow_nan=False is the proof that no NaN token survives.
    import json as _json

    from malguard.ml.provenance import jsonable

    text = _json.dumps(jsonable(sidecar), allow_nan=False)
    assert "NaN" not in text
    assert _json.loads(text)["is_active"] is False
