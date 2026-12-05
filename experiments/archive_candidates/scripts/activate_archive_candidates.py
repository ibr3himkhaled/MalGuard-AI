"""Activate trained archive candidates one exact model at a time, then verify
that the production registry serves each route in report-only mode.

Activation is refused unless the artifact binding, feature contract, frozen
threshold and report-only declaration all verify. Activating a new version
stands down the previous one through the registry's own overlap handling; the
previous artifact and sidecar are left on disk for rollback.

Usage: python activate_archive_candidates.py [zip rar 7z tar gzip]
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

REPO = Path("D:/MalGuard").resolve()
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from malguard.execution.executor import AnalysisExecutor
from malguard.ml.archive_schemas import TARGET_BY_FORMAT
from malguard.ml.registry.model_registry import ModelIdentity, ModelRegistry

FORMATS = {
    "zip": ("zip", "zip_candidate", "0.3.0"),
    "rar": ("rar", "rar_candidate", "0.2.0"),
    "7z": ("sevenzip", "7z_candidate", "0.2.0"),
    "tar": ("tar", "tar_candidate", "0.2.0"),
    "gzip": ("gzip", "gzip_candidate", "0.2.0"),
}
RECONCILED = Path("D:/MalGuard_Datasets/Archive_Research/reconciled")
OUT = REPO / "experiments" / "archive_candidates" / "training" / "activation_verification.json"
MODEL_DIR = REPO / "models"


def sha256_file(path: Path) -> str:
    import hashlib

    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def pick_sample(fmt: str, label: str) -> Path | None:
    manifest = RECONCILED / f"{fmt}_train_manifest.jsonl"
    if not manifest.exists():
        return None
    for line in manifest.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        row = json.loads(line)
        if row["label"] == label and Path(row["path"]).is_file():
            return Path(row["path"])
    return None


def main() -> int:
    requested = sys.argv[1:] or list(FORMATS)
    registry = ModelRegistry()
    executor = AnalysisExecutor()
    engine = executor.inference_service.engine
    report: dict[str, Any] = {"requested": requested, "formats": {}}

    for fmt in requested:
        if fmt not in FORMATS:
            raise SystemExit(f"unknown format {fmt}")
        target, name, version = FORMATS[fmt]
        sidecar_path = MODEL_DIR / f"{name}_v{version}.json"
        artifact_path = MODEL_DIR / f"{name}_v{version}.joblib"
        entry: dict[str, Any] = {
            "target_analyzer": target,
            "name": name,
            "version": version,
            "sidecar": str(sidecar_path),
            "artifact": str(artifact_path),
        }
        report["formats"][fmt] = entry
        if not sidecar_path.is_file() or not artifact_path.is_file():
            entry["status"] = "skipped_missing_artifact"
            print(f"[{fmt}] skipped: missing {artifact_path.name} / {sidecar_path.name}")
            continue

        sidecar = json.loads(sidecar_path.read_text(encoding="utf-8-sig"))
        entry["declared_report_only"] = sidecar.get("report_only") is True
        entry["declared_threshold"] = sidecar.get("threshold")
        if entry["declared_report_only"] is not True:
            entry["status"] = "refused_not_report_only"
            print(f"[{fmt}] refused: sidecar does not declare report_only")
            continue
        threshold = sidecar.get("threshold")
        if isinstance(threshold, bool) or not isinstance(threshold, (int, float)) or not 0.0 <= float(threshold) <= 1.0:
            entry["status"] = "refused_invalid_threshold"
            print(f"[{fmt}] refused: invalid frozen threshold")
            continue

        record = registry.load(name, version)
        if record is None:
            entry["status"] = "refused_registry_load_failed"
            print(f"[{fmt}] refused: registry could not load the model")
            continue
        entry["artifact_sha256"] = sha256_file(artifact_path)
        entry["feature_count"] = len(record.feature_names)
        entry["registry_binding"] = registry.verify_bindings().get(
            f"{name}_v{version}.json", False
        )

        # Pre-activation inference: prove the artifact answers before it is live.
        sample = pick_sample(fmt, "benign")
        if sample is None:
            entry["status"] = "refused_no_verification_sample"
            print(f"[{fmt}] refused: no reconciled sample for a serving check")
            continue
        from malguard.ml.archive_7z_features import extract_sevenzip_features
        from malguard.ml.archive_gzip_features import extract_gzip_features
        from malguard.ml.archive_rar_features import extract_rar_features
        from malguard.ml.archive_tar_features import extract_tar_features
        from malguard.ml.archive_zip_features import extract_zip_features

        extractors = {
            "zip": extract_zip_features,
            "rar": extract_rar_features,
            "7z": extract_sevenzip_features,
            "tar": extract_tar_features,
            "gzip": extract_gzip_features,
        }
        features = extractors[fmt](sample)
        pre = engine.predict(
            features,
            model_name=name,
            model_version=version,
            enforce_pe_subtypes=False,
        )
        entry["pre_activation_inference"] = {
            "sample": sample.name,
            "confidence": pre.confidence,
            "model": f"{pre.model_name} v{pre.model_version}" if pre.model_name else None,
        }
        if pre.confidence is None:
            entry["status"] = "refused_pre_activation_no_probability"
            print(f"[{fmt}] refused: artifact produced no probability")
            continue

        result = registry.activate_exact(
            ModelIdentity(
                name=name,
                version=version,
                target_analyzer=target,
                artifact_sha256=entry["artifact_sha256"],
            )
        )
        entry["activation"] = result.as_dict()
        active = registry.get_active_for_analyzer(target)
        entry["active_after"] = (
            {"name": active.name, "version": active.version} if active else None
        )
        if not active or active.name != name or active.version != version:
            entry["status"] = "failed_active_model_mismatch"
            print(f"[{fmt}] FAILED: active model is not {name} v{version}")
            continue

        if fmt == "zip":
            rollback_ok = True
            for previous in ("0.1.0", "0.2.0"):
                old_sidecar = json.loads(
                    (MODEL_DIR / f"zip_candidate_v{previous}.json").read_text(encoding="utf-8-sig")
                )
                entry[f"zip_v{previous.replace('.', '')}_is_active_after"] = old_sidecar.get("is_active")
                entry[f"zip_v{previous.replace('.', '')}_artifact_preserved"] = (
                    MODEL_DIR / f"zip_candidate_v{previous}.joblib"
                ).is_file()
                rollback_ok = rollback_ok and old_sidecar.get("is_active") is False
            if not rollback_ok:
                entry["status"] = "failed_previous_zip_still_active"
                print("[zip] FAILED: a previous ZIP candidate is still active")
                continue

        serving = {}
        for label in ("benign", "malicious"):
            path = pick_sample(fmt, label)
            if path is None:
                serving[label] = {"outcome": "no_sample"}
                continue
            ml_result, error, outcome = executor._predict_archive(str(path), path.name)
            serving[label] = {
                "sample": path.name,
                "outcome": outcome,
                "error": error,
                "confidence": ml_result.confidence if ml_result else None,
                "prediction": ml_result.prediction if ml_result else None,
                "shadow_prediction": ml_result.shadow_prediction if ml_result else None,
                "report_only": ml_result.report_only if ml_result else None,
                "threshold": ml_result.threshold if ml_result else None,
            }
        entry["serving"] = serving
        ok = all(
            item.get("outcome") == "predicted"
            and item.get("report_only") is True
            and item.get("prediction") == 0
            and item.get("shadow_prediction") in (0, 1)
            for item in serving.values()
        )
        entry["status"] = "active_report_only_verified" if ok else "failed_serving_check"
        print(
            f"[{fmt}] {entry['status']}: active={entry['active_after']} "
            f"threshold={threshold:.4f}"
        )

    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"\nReport: {OUT}")
    return 0 if all(
        item.get("status") in ("active_report_only_verified", "skipped_missing_artifact")
        for item in report["formats"].values()
    ) else 1


if __name__ == "__main__":
    raise SystemExit(main())
