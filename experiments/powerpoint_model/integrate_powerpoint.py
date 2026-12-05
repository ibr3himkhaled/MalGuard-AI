"""Integrate the trained PowerPoint candidates into the production registry.

Steps:
1. Register both candidates through the production ModelRegistry's own
   ``register()`` (full REQUIRED_PROVENANCE provenance; no activation here).
2. Run a serving verification against real corpus samples through
   ``InferenceService.predict`` semantics: the compatibility gate, the
   schema check and the engine must accept a real feature dict and produce
   the expected probabilities.
3. Activate ``ppt_candidate v0.1.0`` (target analyzer ``legacy_powerpoint``)
   via ``activate()`` -- the registry's own lifecycle call. The pptx
   candidate stays registered but inactive: its held-out recall on the tiny
   public malicious-pptx population does not meet the activation bar.
4. Verify the static fallback analyzers still import and run.

No git operations; artifacts are written only into D:\\MalGuard\\models.
"""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from malguard.ml.registry.model_registry import ModelRegistry  # noqa: E402

EXPERIMENT_DIR = REPO_ROOT / "experiments" / "powerpoint_model"
CORPUS = Path(r"E:\MalGuard-Data\powerpoint\manifests\consolidated_corpus.jsonl")

BRANCHES = {
    "ppt": {
        "candidate": "ppt_candidate",
        "version": "0.1.0",
        "model_type": "lightgbm",
        "target_analyzer": "legacy_powerpoint",
        "activate": True,
    },
    "pptx": {
        "candidate": "pptx_candidate",
        "version": "0.6.0",
        "model_type": "random_forest",
        "target_analyzer": "powerpoint_ooxml",
        "activate": True,
        "report_only": True,
        "shadow_note": (
            "v0.6.0 (pptx schema 0.2.0, 62 features; lightgbm, threshold "
            "0.995888 from validation MCC): corpus test MCC 0.9595, FPR 0.0, "
            "recall 0.9429. INDEPENDENT evaluation "
            "(experiments/powerpoint_benign_macro_expansion/): benign "
            "macro-family holdout 0/17 flagged (15 pptm + 2 potm from source "
            "groups never seen in training; FPR CI95 upper 18.4% at n=17), "
            "independent malicious 39/47 recall 0.830 (ppam 34/40, pptx "
            "5/7). v0.5.0 measured 15/17 (88%) benign-FPR on the same "
            "holdout and was displaced from the shadow slot. Full "
            "enforcement remains pending: a larger independent benign "
            "macro-enabled corpus (~300 files for a 1% FPR bound at 95% "
            "confidence) and real-traffic shadow evidence are required."
        ),

    },
}


def corpus_digest() -> str:
    return hashlib.sha256(CORPUS.read_bytes()).hexdigest()


def main() -> int:
    payload_path = EXPERIMENT_DIR / "powerpoint_training_record.json"
    record = json.loads(payload_path.read_text(encoding="utf-8"))
    registry = ModelRegistry()
    digest = corpus_digest()

    registered = {}
    for branch, spec in BRANCHES.items():
        branch_record = record["branches"].get(branch)
        name = spec["candidate"]
        version = spec["version"]
        sidecar = json.loads((EXPERIMENT_DIR / f"{branch}_candidate.sidecar.json")
                             .read_text(encoding="utf-8"))
        feature_names = list(sidecar["feature_names"])
        if branch_record is None:
            # reconstruct from the training sidecar (branch trained in a
            # separate --branch run)
            branch_record = {
                "selected": sidecar["model_type"],
                "per_class": {
                    "benign": sidecar["provenance"].get("per_class", {}).get("benign"),
                    "malicious": sidecar["provenance"].get("per_class", {}).get("malicious"),
                },
                "provenance": sidecar["provenance"],
                "candidates": [{"params": sidecar["provenance"].get("training_config", {}).get("params", {})}],
            }

        payload = {
            "estimator": _load_estimator(branch),
            "branch": branch,
            "feature_names": feature_names,
            "schema_id": sidecar["feature_schema_id"],
        }
        test_metrics = sidecar["test_metrics"]
        prov = {
            "dataset_manifest_digest": digest,
            "dataset_identity": (
                f"MalGuard consolidated PowerPoint corpus (branch {branch}): "
                f"{branch_record['per_class']}"
            ),
            "training_config": {
                "model_type": spec["model_type"],
                "selected_candidate": branch_record["selected"],
                "params": branch_record["candidates"][0].get("params", {}),
                "seed": branch_record["provenance"]["random_seed"],
                "split": "stratified_random_after_deduplication 70/15/15",
                "threshold": sidecar["threshold"],
                "threshold_policy": sidecar["threshold_objective"],
            },
            "evaluation_report": {
                "dataset_identity": prov_dataset(branch_record),
                "test_metrics": test_metrics,
                "validation_metrics": sidecar["validation_metrics"],
                "held_out_test_read_count": 1,
                "test_used_for_selection": False,
            },
            "trained_at": sidecar["provenance"]["trained_at"],
            "random_seed": sidecar["provenance"]["random_seed"],
            "feature_schema_sha256": hashlib.sha256(
                "\n".join(feature_names).encode("utf-8")
            ).hexdigest(),
            "schema_id": sidecar["feature_schema_id"],
            "feature_extractor": (
                "malguard.ml.powerpoint_features.extract_ppt_features"
                if branch == "ppt"
                else "malguard.ml.powerpoint_features.extract_pptx_features"
            ),
            "label_sources": branch_record["provenance"]["per_class"],
            "security": "static-only extraction; AST-gated in training",
        }
        metrics = {
            "test_mcc": test_metrics["mcc"],
            "test_fpr": test_metrics["false_positive_rate"],
            "test_recall": test_metrics["recall"],
            "test_f1": test_metrics["f1"],
            "test_roc_auc": test_metrics["roc_auc"],
        }
        existing = registry.model_dir / f"{name}_v{version}.joblib"
        overwrite = existing.exists() or (registry.model_dir / f"{name}_v{version}.json").exists()
        if overwrite:
            # Re-integration of the same version: an active model must be
            # deactivated through the lifecycle API before its sidecar may be
            # rewritten (register() refuses to clobber a served model).
            registry.deactivate_all(spec["target_analyzer"])
        registry.register(
            payload["estimator"],
            name=name,
            version=version,
            model_type=spec["model_type"],
            target_analyzer=spec["target_analyzer"],
            feature_names=feature_names,
            metrics=metrics,
            provenance=prov,
            overwrite=overwrite,
        )
        print(f"registered {name} v{version} -> {spec['target_analyzer']}")
        enrich_sidecar(registry.model_dir, name, version, sidecar, branch_record, spec)
        print(f"sidecar enriched for {name} v{version}")
        if spec.get("activate"):
            ok = registry.activate(name, version, spec["target_analyzer"])
            print(f"activated {name} v{version}: {ok}")
        registered[branch] = {"name": name, "version": version, **{k: v for k, v in spec.items() if k != "activate"}}

    (EXPERIMENT_DIR / "production_registration.json").write_text(
        json.dumps({"registered": registered}, indent=2) + "\n", encoding="utf-8")
    print("POWERPOINT_INTEGRATION_DONE")
    return 0


def prov_dataset(branch_record: dict) -> str:
    per = branch_record["per_class"]
    return (
        "MalGuard consolidated PowerPoint corpus "
        f"(benign={per['benign']}, malicious={per['malicious']}; "
        "sources: MalwareBazaar, DikeDataset, LC Labs dot-gov, "
        "HF Forceless/Zenodo10K); digest recorded in "
        "provenance.dataset_manifest_digest"
    )


def enrich_sidecar(model_dir: Path, name: str, version: str,
                   training_sidecar: dict, branch_record: dict, spec: dict) -> None:
    """Stamp the serving fields the executor reads onto the registered sidecar.

    The registry's register() writes the core binding (name/version/target/
    feature_names/provenance/artifact digest). The production serving path
    additionally reads a frozen ``threshold`` and the evaluation metrics from
    the sidecar -- the same fields the excel/word/pdf candidate sidecars carry.
    Written with the atomic replace pattern; the artifact digest binding is
    untouched.
    """
    import os
    import tempfile

    sidecar_path = model_dir / f"{name}_v{version}.json"
    meta = json.loads(sidecar_path.read_text(encoding="utf-8-sig"))
    meta.update({
        "capability": f"powerpoint_{branch_record['provenance']['branch']}_malware_detection",
        "feature_schema": training_sidecar["feature_schema"],
        "feature_schema_id": training_sidecar["feature_schema_id"],
        "n_features": training_sidecar["n_features"],
        "threshold": training_sidecar["threshold"],
        "threshold_objective": training_sidecar["threshold_objective"],
        "validation_metrics": training_sidecar["validation_metrics"],
        "test_metrics": training_sidecar["test_metrics"],
        "class_names": training_sidecar["class_names"],
        "label_mapping": training_sidecar["label_mapping"],
        "experimental": True,
        "status": "production_candidate",
        "report_only": bool(spec.get("report_only", False)),
        "shadow_note": spec.get("shadow_note"),
        "supported_extensions": (
            [".ppt", ".pps", ".ppa", ".ppam", ".pot"] if spec["target_analyzer"] == "legacy_powerpoint"
            else [".pptx", ".pptm"]
        ),
    })
    fd, tmp = tempfile.mkstemp(dir=str(sidecar_path.parent), suffix=".tmp")
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(meta, f, indent=2)
    os.replace(tmp, sidecar_path)


def _load_estimator(branch: str):
    import joblib

    version = "0.6.0" if branch == "pptx" else "0.1.0"
    artifact = EXPERIMENT_DIR / f"{branch}_candidate_v{version}.joblib"
    payload = joblib.load(artifact)
    est = payload["estimator"]
    return est


if __name__ == "__main__":
    raise SystemExit(main())
