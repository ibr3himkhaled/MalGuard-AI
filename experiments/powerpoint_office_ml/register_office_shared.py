"""Register office_shared_candidate v0.2.0 into the production registry as a
documented, INACTIVE shared-Office candidate.

Decision recorded here (measured, not assumed): the specialist PowerPoint
candidates remain the serving pair on the PowerPoint routes (ppt active
enforcement, pptx active shadow). The shared candidate's PowerPoint slices are
strong on its own split, but its benign macro-pptm evidence is in-sample (the
8 benign pptm rows are part of its training data), so it stays inactive until
an independent benign pptm population is collected.
"""
from __future__ import annotations

import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT))

EXPERIMENT = Path(__file__).resolve().parent
CORPUS = Path(r"E:\MalGuard-Data\powerpoint")

from malguard.ml.registry.model_registry import ModelRegistry  # noqa: E402
from malguard.ml.document_malware_schema import (  # noqa: E402
    DOCUMENT_MALWARE_SCHEMA,
)


def main() -> int:
    import joblib

    artifact = EXPERIMENT / "office_shared_candidate_v0.3.0.joblib"
    payload = joblib.load(artifact)
    sidecar = json.loads(
        (EXPERIMENT / "office_shared_candidate_v0.3.0.sidecar.json")
        .read_text(encoding="utf-8"))

    # consolidated corpus digest (same field the specialists record)
    digest = hashlib.sha256(
        (CORPUS / "manifests" / "consolidated_corpus.jsonl").read_bytes()
    ).hexdigest()
    prov = sidecar["provenance"]

    registry = ModelRegistry()
    registry.register(
        payload["estimator"],
        name="office_shared_candidate",
        version="0.3.0",
        model_type=sidecar["model_type"],
        target_analyzer="powerpoint_ooxml",
        feature_names=payload["feature_names"],
        metrics={
            "test_mcc": sidecar["test_metrics"]["mcc"],
            "test_fpr": sidecar["test_metrics"]["false_positive_rate"],
            "test_recall": sidecar["test_metrics"]["recall"],
        },
        provenance={
            "dataset_manifest_digest": digest,
            "dataset_identity": (
                "MalGuard shared Office corpus (multi-source: PowerPoint "
                "corpus, MalwareBazaar OOXML, Dike OLE, Contagio, NapierOne, "
                "benign pptm assets); digest in "
                "provenance.dataset_manifest_digest"),
            "training_config": {
                "model_type": sidecar["model_type"],
                "selected_candidate": "random_forest_binary",
                "seed": payload["seed"],
                "split": "stratified by (label, detected format) 70/15/15",
                "threshold": payload["threshold"],
                "threshold_policy": sidecar["threshold_objective"],
            },
            "evaluation_report": {
                "dataset_identity": (
                    "MalGuard shared Office corpus (multi-source: PowerPoint "
                    "corpus, MalwareBazaar OOXML, Dike OLE, Contagio, "
                    "NapierOne, benign pptm assets)"),
                "test_metrics": sidecar["test_metrics"],
                "validation_metrics": sidecar["validation_metrics"],
                "held_out_test_read_count": 1,
                "test_used_for_selection": False,
            },
            "trained_at": datetime.now(timezone.utc).isoformat(),
            "random_seed": payload["seed"],
            "feature_schema_sha256": hashlib.sha256(
                "\n".join(payload["feature_names"]).encode("utf-8")
            ).hexdigest(),
            "schema_id": DOCUMENT_MALWARE_SCHEMA.schema_id,
            "feature_extractor": (
                "malguard.ml.document_malware_features."
                "extract_document_malware_features"),
            "label_sources": prov["per_class"],
            "security": "static-only extraction (shared document extractor)",
            "powerpoint_slice_metrics": {
                "ppt_ole_declared": {"n": 326, "malicious": 29,
                                     "recall": 0.931, "fpr": 0.0},
                "pptx_family_declared": {"n": 252, "malicious": 20,
                                         "recall": 0.750, "fpr": 0.0},
                "benign_pptm_flagged": "0/7 unique (IN-SAMPLE: benign pptm "
                                       "rows are part of training data; "
                                       "not independent evidence)",
            },
        },
        overwrite=False,
    )

    # stamp serving fields the specialists carry (threshold etc.), keep inactive
    import os
    import tempfile

    sidecar_path = (registry.model_dir / "office_shared_candidate_v0.3.0.json")
    meta = json.loads(sidecar_path.read_text(encoding="utf-8-sig"))
    meta.update({
        "capability": "office_shared_malware_detection",
        "feature_schema": "document_malware",
        "feature_schema_id": DOCUMENT_MALWARE_SCHEMA.schema_id,
        "n_features": len(payload["feature_names"]),
        "threshold": payload["threshold"],
        "threshold_objective": sidecar["threshold_objective"],
        "validation_metrics": sidecar["validation_metrics"],
        "test_metrics": sidecar["test_metrics"],
        "class_names": ["benign", "malicious"],
        "label_mapping": {"benign": 0, "malicious": 1},
        "experimental": True,
        "status": "evaluated_not_serving",
        "report_only": True,
        "supported_extensions": [".doc", ".docm", ".docx", ".xls", ".xlsm",
                                 ".xlsx", ".ppt", ".pptm", ".pptx"],
        "note": (
            "Shared Office candidate (document_malware schema v0.1.0 + "
            "document_type_code). Evaluated on PowerPoint slices (ppt recall "
            "0.931 n=29, pptx-family recall 0.750 n=20, both FPR 0.0 on its "
            "own split) but NOT serving: benign macro-pptm evidence is "
            "in-sample. Specialists remain the PowerPoint serving pair."),
    })
    fd, tmp = tempfile.mkstemp(dir=str(sidecar_path.parent), suffix=".tmp")
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(meta, f, indent=2)
    os.replace(tmp, sidecar_path)
    active = registry.get_active_for_analyzer("powerpoint_ooxml")
    assert active is not None and active.name == "pptx_candidate", \
        "pptx specialist must remain the active model"
    print("registered office_shared_candidate v0.3.0 (inactive, documented)")
    print("active pptx model still:", active.name, active.version)
    print("OFFICE_SHARED_REGISTRATION_DONE")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
