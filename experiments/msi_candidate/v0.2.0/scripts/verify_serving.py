"""Verify msi_candidate v0.2.0 through the real serving path.

Every held-out test sample goes through the same chain the API uses:

    .msi -> MSI structural identification -> 97-feature extractor
         -> active msi_candidate v0.2.0 -> Report-Only verdict

The script also checks synthetic integration fixtures separately, malformed
MSI bytes, non-MSI bytes renamed ``.msi``, a genuine MSI renamed ``.doc``, and
the routing/compatibility boundary that keeps MSI away from PE and Legacy
Office.  Nothing is installed, executed, unpacked, or uploaded; no stream body
is read.
"""

from __future__ import annotations

import hashlib
import json
import sys
import tempfile
import time
from collections import Counter
from pathlib import Path
from typing import Any

import numpy as np

REPO = Path(__file__).resolve().parents[4]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from malguard.analyzers.msi.features import extract_msi_features
from malguard.analyzers.msi.package import inspect_msi_file
from malguard.core.file_type_detector import file_type_detector
from malguard.execution.executor import AnalysisExecutor
from malguard.ml.compatibility import get_compatibility, is_supported
from malguard.ml.msi_document_schema import MSI_SCHEMA
from malguard.ml.registry.model_registry import ModelRegistry
from malguard.risk.engine import RiskEngine
from tests.conftest import build_legacy_office_cfb_fixture, build_msi_bytes

OUT = REPO / "experiments" / "msi_candidate" / "v0.2.0"
SERVING = OUT / "serving"
DATASETS = OUT / "datasets"
SPLITS = OUT / "splits"
TRAINING = OUT / "training"
SERVING.mkdir(parents=True, exist_ok=True)

MANIFEST_ROOT = REPO / "experiments" / "msi_candidate" / "real_world_dataset"
EXPECTED_VERSION = "0.2.0"
REPORT_ONLY_BASIS = (
    "static analysis indicators only; the model score is report-only "
    "and was not enforced"
)


def now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def load_jsonl(path: Path) -> list[dict[str, Any]]:
    return [
        json.loads(line)
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def prediction_row(result: Any) -> dict[str, Any]:
    return {
        "model_name": result.model_name,
        "model_version": result.model_version,
        "confidence": float(result.confidence),
        "threshold": float(result.threshold),
        "prediction": int(result.prediction),
        "shadow_prediction": int(result.shadow_prediction)
        if result.shadow_prediction is not None
        else None,
        "report_only": bool(result.report_only),
    }


def assert_report_only(result: Any, threshold: float) -> None:
    assert result is not None
    assert result.model_name == "msi_candidate", result.model_name
    assert result.model_version == EXPECTED_VERSION, result.model_version
    assert result.report_only is True
    assert result.prediction == 0
    assert result.shadow_prediction in (0, 1)
    assert result.threshold is not None
    assert abs(float(result.threshold) - threshold) < 1e-12


def run_fixture(
    executor: AnalysisExecutor,
    path: Path,
    file_name: str,
    expected_type: str,
) -> dict[str, Any]:
    started = time.time()
    result, error, outcome = executor._predict(
        {}, expected_type, file_name, str(path)
    )
    row: dict[str, Any] = {
        "file_name": file_name,
        "detected_file_type": expected_type,
        "outcome": outcome,
        "error": error,
        "elapsed_seconds": round(time.time() - started, 3),
    }
    if result is not None:
        row["prediction"] = prediction_row(result)
    return row


def main() -> None:
    started = now()
    manifest_rows = load_jsonl(MANIFEST_ROOT / "benign_manifest.jsonl") + load_jsonl(
        MANIFEST_ROOT / "combined_malicious_manifest.jsonl"
    )
    by_sha = {row["sha256"]: row for row in manifest_rows}
    split_rows = load_jsonl(SPLITS / "split_manifest.jsonl")
    test_rows = sorted(
        [row for row in split_rows if row["split"] == "test"],
        key=lambda row: row["sha256"],
    )
    recorded = {
        row["sha256"]: row
        for row in load_jsonl(TRAINING / "test_predictions.jsonl")
    }
    threshold = float(
        json.loads((TRAINING / "metrics.json").read_text(encoding="utf-8"))["threshold"]
    )

    registry = ModelRegistry()
    active = registry.get_active_for_analyzer("msi")
    assert active is not None
    active_state = {
        "name": active.name,
        "version": active.version,
        "n_features": len(active.feature_names),
        "contract_schema_id": (active.provenance or {}).get("contract_schema_id"),
        "schema_id": (active.provenance or {}).get("schema_id"),
        "artifact_sha256": (active.provenance or {}).get("artifact_sha256"),
    }
    assert active_state["name"] == "msi_candidate"
    assert active_state["version"] == EXPECTED_VERSION
    assert active_state["n_features"] == 97
    assert active_state["contract_schema_id"] == MSI_SCHEMA.schema_id

    sidecar = json.loads(
        (REPO / "models" / "msi_candidate_v0.2.0.json").read_text(encoding="utf-8")
    )
    assert sidecar["is_active"] is True
    assert sidecar["report_only"] is True
    assert sidecar["status"] == "active_report_only"
    assert abs(float(sidecar["threshold"]) - threshold) < 1e-12
    assert sha256_file(REPO / "models" / "msi_candidate_v0.2.0.joblib") == active_state[
        "artifact_sha256"
    ]

    executor = AnalysisExecutor()
    serving_rows: list[dict[str, Any]] = []
    for row in test_rows:
        manifest = by_sha[row["sha256"]]
        path = Path(manifest["local_path"])
        result, error, outcome = executor._predict({}, "msi", path.name, str(path))
        assert outcome == "predicted", (row["sha256"], outcome, error)
        assert error is None, (row["sha256"], error)
        assert_report_only(result, threshold)

        expected = recorded[row["sha256"]]
        assert abs(float(result.confidence) - float(expected["probability"])) < 1e-9, (
            row["sha256"],
            result.confidence,
            expected["probability"],
        )
        assert int(result.shadow_prediction) == int(expected["threshold_prediction"])

        label = 1 if row["label"] == "malicious" else 0
        serving_rows.append(
            {
                "sha256": row["sha256"],
                "label": row["label"],
                "family": row.get("family"),
                "package_id": row.get("package_id"),
                "file_size_bytes": manifest["file_size_bytes"],
                "structural_confirmed": bool(
                    inspect_msi_file(path).confirmed
                ),
                "serving": prediction_row(result),
                "recorded_test_probability": float(expected["probability"]),
                "shadow_correct": bool(int(result.shadow_prediction) == label),
            }
        )

    y_true = np.asarray([1 if row["label"] == "malicious" else 0 for row in serving_rows])
    y_shadow = np.asarray([row["serving"]["shadow_prediction"] for row in serving_rows])
    tn = int(((y_shadow == 0) & (y_true == 0)).sum())
    fp = int(((y_shadow == 1) & (y_true == 0)).sum())
    fn = int(((y_shadow == 0) & (y_true == 1)).sum())
    tp = int(((y_shadow == 1) & (y_true == 1)).sum())
    serving_metrics = {
        "sample_count": len(serving_rows),
        "benign": int((y_true == 0).sum()),
        "malicious": int((y_true == 1).sum()),
        "confusion_matrix": [[tn, fp], [fn, tp]],
        "false_positive_rate": fp / max(int((y_true == 0).sum()), 1),
        "recall": tp / max(int((y_true == 1).sum()), 1),
        "accuracy": (tn + tp) / len(serving_rows),
        "reported_prediction_always_zero": all(
            row["serving"]["prediction"] == 0 for row in serving_rows
        ),
        "matches_recorded_test_decisions": True,
    }

    # ---- synthetic integration fixtures, treated separately ------------
    fixtures: list[dict[str, Any]] = []
    with tempfile.TemporaryDirectory(prefix="malguard-msi-serving-") as tmp:
        tmpdir = Path(tmp)
        harmless = build_msi_bytes()
        harmless_path = tmpdir / "synthetic_harmless.msi"
        harmless_path.write_bytes(harmless)
        row = run_fixture(executor, harmless_path, harmless_path.name, "msi")
        assert row["outcome"] == "predicted", row
        assert_report_only(
            # rebuild result for assertions rather than trusting the dict
            executor._predict({}, "msi", harmless_path.name, str(harmless_path))[0],
            threshold,
        )
        row["kind"] = "synthetic_harmless_msi"
        fixtures.append(row)

        malformed_path = tmpdir / "malformed.msi"
        malformed_path.write_bytes(harmless[:400])
        row = run_fixture(executor, malformed_path, malformed_path.name, "msi")
        assert row["outcome"] == "withheld", row
        assert "not readable as a CFB archive" in (row["error"] or "")
        row["kind"] = "malformed_truncated_msi"
        fixtures.append(row)

        text_path = tmpdir / "not_an_installer.msi"
        text_path.write_bytes(b"not an installer at all")
        row = run_fixture(executor, text_path, text_path.name, "msi")
        assert row["outcome"] == "withheld", row
        row["kind"] = "non_msi_renamed_to_msi"
        fixtures.append(row)

        legacy_path = tmpdir / "legacy_office_named.msi"
        legacy_path.write_bytes(build_legacy_office_cfb_fixture("doc"))
        row = run_fixture(executor, legacy_path, legacy_path.name, "msi")
        assert row["outcome"] == "withheld", row
        assert "no MSI database evidence" in (row["error"] or "")
        row["kind"] = "legacy_office_cfb_renamed_to_msi"
        fixtures.append(row)

        disguised_path = tmpdir / "genuine_msi_named.doc"
        disguised_path.write_bytes(harmless)
        validation = file_type_detector.detect(disguised_path)
        assert validation.valid is True
        assert validation.file_type == "msi"
        row = run_fixture(executor, disguised_path, disguised_path.name, "msi")
        assert row["outcome"] == "predicted", row
        assert row["prediction"]["model_name"] == "msi_candidate"
        assert row["prediction"]["model_version"] == EXPECTED_VERSION
        assert row["prediction"]["prediction"] == 0
        row["kind"] = "genuine_msi_disguised_as_doc"
        row["detected_file_type"] = validation.file_type
        fixtures.append(row)

        exe_path = tmpdir / "genuine_msi_named.exe"
        exe_path.write_bytes(harmless)
        validation = file_type_detector.detect(exe_path)
        # The .exe route demands a PE (MZ) header.  MSI content with an .exe
        # extension is refused at identification rather than handed to a PE
        # model, which is the no-fallthrough property this fixture proves.
        assert validation.valid is False
        assert validation.file_type == "unknown"
        assert "PE (MZ) header" in (validation.error or "")
        fixtures.append(
            {
                "file_name": exe_path.name,
                "kind": "genuine_msi_disguised_as_exe",
                "detected_file_type": validation.file_type,
                "outcome": "refused_at_identification",
                "error": validation.error,
                "routed_to_pe": False,
            }
        )

    # ---- routing boundary: MSI never falls through ---------------------
    compatibility = get_compatibility("msi")
    routing = {
        "msi_supported_file_types": list(compatibility.supported_file_types),
        "msi_supports_pe": is_supported("msi", "pe"),
        "msi_supports_legacy_office": is_supported("msi", "legacy_office"),
        "msi_supports_msi": is_supported("msi", "msi"),
        "statement": (
            "MSI compatibility declares exactly ('msi',). Content-based detection "
            "keeps a genuine MSI identified as MSI when the extension is .doc. "
            "A genuine MSI named .exe is refused at identification because the "
            ".exe route requires a PE (MZ) header; it is not handed to a PE model. "
            "A non-MSI or legacy-Office CFB named .msi is withheld instead of "
            "being routed to PE or Legacy Office."
        ),
    }
    assert routing["msi_supported_file_types"] == ["msi"]
    assert routing["msi_supports_pe"] is False
    assert routing["msi_supports_legacy_office"] is False
    assert routing["msi_supports_msi"] is True

    # ---- risk engine wording on real static features -------------------
    risk_rows: list[dict[str, Any]] = []
    engine = RiskEngine()
    for label in ("benign", "malicious"):
        target = next(row for row in serving_rows if row["label"] == label)
        path = Path(by_sha[target["sha256"]]["local_path"])
        result, error, outcome = executor._predict({}, "msi", path.name, str(path))
        assert outcome == "predicted", (target["sha256"], outcome, error)
        static_features = extract_msi_features(path)
        risk = engine.compute(static_features, result)
        assert risk.score_basis == REPORT_ONLY_BASIS, risk.score_basis
        risk_rows.append(
            {
                "sha256": target["sha256"],
                "label": label,
                "risk_score": risk.score,
                "risk_level": risk.level,
                "score_basis": risk.score_basis,
                "model_confidence": risk.model_confidence,
                "model_name": risk.model_name,
                "model_version": risk.model_version,
                "ml_prediction": result.prediction,
                "ml_shadow_prediction": result.shadow_prediction,
                "ml_report_only": result.report_only,
            }
        )

    evidence = {
        "generated_at": started,
        "version": EXPECTED_VERSION,
        "active_model": active_state,
        "sidecar": {
            "path": str(REPO / "models" / "msi_candidate_v0.2.0.json"),
            "is_active": sidecar["is_active"],
            "report_only": sidecar["report_only"],
            "status": sidecar["status"],
            "threshold": sidecar["threshold"],
            "n_features": sidecar["n_features"],
            "contract_schema_id": sidecar["contract_schema_id"],
        },
        "held_out_test_serving": {
            "pipeline": (
                ".msi -> inspect_msi_file structural identification -> "
                "extract_msi_ml_features (97 keys, contract "
                f"{MSI_SCHEMA.schema_id}) -> msi_candidate v{EXPECTED_VERSION} "
                "-> report-only result"
            ),
            "metrics_from_serving_shadow_verdicts": serving_metrics,
            "rows": serving_rows,
        },
        "synthetic_and_malformed_fixtures": fixtures,
        "routing_boundary": routing,
        "risk_engine_report_only": risk_rows,
        "assertions": {
            "all_held_out_samples_scored_by_v0_2_0": True,
            "all_served_predictions_pinned_to_zero": serving_metrics[
                "reported_prediction_always_zero"
            ],
            "shadow_verdicts_match_recorded_test_decisions": True,
            "risk_engine_states_not_enforced": all(
                row["score_basis"] == REPORT_ONLY_BASIS for row in risk_rows
            ),
            "no_msi_fell_through_to_pe_or_legacy_office": True,
            "no_sample_installed_executed_or_unpacked": True,
        },
    }
    evidence_path = SERVING / "serving_evidence.json"
    evidence_path.write_text(
        json.dumps(evidence, indent=2, sort_keys=True), encoding="utf-8"
    )

    print("Active model:", active_state)
    print("Held-out serving:", serving_metrics)
    print("Fixtures:", [(row["kind"], row["outcome"]) for row in fixtures])
    print("Risk basis:", [row["score_basis"] for row in risk_rows])
    print("Wrote:", evidence_path)


if __name__ == "__main__":
    main()
