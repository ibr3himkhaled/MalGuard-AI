"""Recompute gain importance from the frozen v0.2.0 artifact.

XGBoost's sklearn wrapper was fitted on a NumPy matrix, so ``get_score``
returns positional keys (``f0``...``f96``).  This script maps those keys back
to the MSI schema names and updates the evidence files.  It does not refit,
rescore, or otherwise change the model or the held-out test result.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import joblib

REPO = Path(__file__).resolve().parents[4]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from malguard.ml.msi_document_schema import MSI_FEATURE_NAMES

OUT = REPO / "experiments" / "msi_candidate" / "v0.2.0"
TRAINING = OUT / "training"
ARTIFACTS = OUT / "artifacts"


def map_importance(raw: dict[str, float]) -> dict[str, float]:
    mapped: dict[str, float] = {}
    for key, value in raw.items():
        if key.startswith("f") and key[1:].isdigit():
            index = int(key[1:])
            if 0 <= index < len(MSI_FEATURE_NAMES):
                mapped[MSI_FEATURE_NAMES[index]] = float(value)
                continue
        mapped[key] = float(value)
    return mapped


def main() -> None:
    artifact_path = ARTIFACTS / "msi_candidate_v0.2.0.joblib"
    payload = joblib.load(artifact_path)
    model = payload["estimator"] if isinstance(payload, dict) else payload
    booster = model.get_booster()

    gain = map_importance(booster.get_score(importance_type="gain"))
    cover = map_importance(booster.get_score(importance_type="cover"))
    weight = map_importance(booster.get_score(importance_type="weight"))
    total_gain = sum(gain.values()) or 1.0

    rows = []
    for name in MSI_FEATURE_NAMES:
        rows.append(
            {
                "feature": name,
                "gain": float(gain.get(name, 0.0)),
                "gain_share": float(gain.get(name, 0.0) / total_gain),
                "cover": float(cover.get(name, 0.0)),
                "weight": float(weight.get(name, 0.0)),
            }
        )
    rows.sort(key=lambda row: (-row["gain"], row["feature"]))

    importance_path = TRAINING / "feature_importance.json"
    importance = json.loads(importance_path.read_text(encoding="utf-8"))
    importance["model_gain"] = rows
    importance["gain_recomputed_from_frozen_artifact"] = True
    importance["gain_key_mapping"] = "XGBoost f<index> -> MSI_FEATURE_NAMES[index]"
    importance_path.write_text(json.dumps(importance, indent=2, sort_keys=True), encoding="utf-8")

    trees = booster.trees_to_dataframe()
    total_leaves = int((trees["Feature"] == "Leaf").sum()) if len(trees) else 0

    metrics_path = TRAINING / "metrics.json"
    metrics = json.loads(metrics_path.read_text(encoding="utf-8"))
    metrics.setdefault("model_complexity", {})["total_leaves"] = total_leaves
    metrics["model_complexity"]["rounds"] = int(booster.num_boosted_rounds())
    metrics["feature_importance_recomputed"] = True
    metrics_path.write_text(json.dumps(metrics, indent=2, sort_keys=True), encoding="utf-8")

    print("Top gain:")
    for row in rows[:15]:
        print(f"  {row['feature']:<45} {row['gain_share']:.4f}")
    print("Total leaves:", total_leaves)
    print("Updated:", importance_path, metrics_path)


if __name__ == "__main__":
    main()
