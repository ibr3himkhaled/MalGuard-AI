"""Phase 1: preserve and record the current PowerPoint production state.

Writes experiments/powerpoint_benign_macro_expansion/baseline_state.json with
artifact SHA-256s, sidecar configs, thresholds, activation states, and dataset
manifest digests. Modifies nothing.
"""
import hashlib
import json
import sys
from pathlib import Path
from datetime import datetime, timezone

sys.path.insert(0, r"D:\MalGuard")
from malguard.ml.registry.model_registry import ModelRegistry  # noqa: E402

OUT = Path(r"D:\MalGuard\experiments\powerpoint_benign_macro_expansion")
OUT.mkdir(parents=True, exist_ok=True)

MODELS = Path(r"D:\MalGuard\models")


def sha256(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def freeze(name: str, version: str, analyzer: str) -> dict:
    art = MODELS / f"{name}_v{version}.joblib"
    side = MODELS / f"{name}_v{version}.json"
    meta = json.loads(side.read_text(encoding="utf-8-sig"))
    return {
        "name": name,
        "version": version,
        "target_analyzer": analyzer,
        "artifact_path": str(art),
        "artifact_sha256": sha256(art),
        "artifact_bytes": art.stat().st_size,
        "sidecar_path": str(side),
        "sidecar_sha256": sha256(side),
        "is_active": meta.get("is_active"),
        "report_only": meta.get("report_only"),
        "threshold": meta.get("threshold"),
        "threshold_objective": meta.get("threshold_objective"),
        "test_metrics": meta.get("test_metrics"),
        "feature_schema_id": meta.get("feature_schema_id"),
        "n_features": meta.get("n_features"),
    }


registry = ModelRegistry()
state = {
    "frozen_at": datetime.now(timezone.utc).isoformat(),
    "models": [
        freeze("ppt_candidate", "0.1.0", "legacy_powerpoint"),
        freeze("pptx_candidate", "0.5.0", "powerpoint_ooxml"),
        freeze("office_shared_candidate", "0.3.0", "powerpoint_ooxml"),
    ],
    "active_map": {
        a: (lambda m: {"name": m.name, "version": m.version})(
            registry.get_active_for_analyzer(a))
        for a in ("legacy_powerpoint", "powerpoint_ooxml")
    },
    "corpus_manifests": {
        "consolidated_corpus": sha256(
            Path(r"E:\MalGuard-Data\powerpoint\manifests\consolidated_corpus.jsonl")),
        "benign_pptm_manifest": sha256(
            Path(r"E:\MalGuard-Data\powerpoint\manifests\benign_pptm_manifest.jsonl")),
        "mod2sad_ppt_downloads": sha256(
            Path(r"E:\MalGuard-Data\powerpoint\manifests\mod2sad_ppt_downloads.jsonl")),
    },
    "experiment_artifacts": {
        f.name: sha256(f)
        for f in sorted(Path(r"D:\MalGuard\experiments\powerpoint_model").glob(
            "*.joblib"))
    },
}
(OUT / "baseline_state.json").write_text(
    json.dumps(state, indent=1), encoding="utf-8")
for m in state["models"]:
    print(f"{m['name']} v{m['version']}: active={m['is_active']} "
          f"report_only={m['report_only']} thr={m['threshold']:.6f} "
          f"sha={m['artifact_sha256'][:16]}")
print("baseline_state.json written")
