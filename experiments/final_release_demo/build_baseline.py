"""P5 release baseline recorder.

Captures the release state BEFORE any P5 change: git working tree, full model
registry truth (sidecars + artifacts + integrity bindings), experimental
serving services, configuration file hashes, the route snapshot, the recorded
test baseline and known limitations. Written once and made read-only: this is
immutable evidence, not a live document.

Usage:  .venv\\Scripts\\python.exe experiments\\final_release_demo\\build_baseline.py
"""
from __future__ import annotations

import hashlib
import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

REPO = Path(r"D:\MalGuard")
OUT = REPO / "experiments" / "final_release_demo"
sys.path.insert(0, str(REPO))


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def git_state() -> dict:
    def run(args: list[str]) -> str:
        return subprocess.run(
            ["git"] + args, cwd=str(REPO), capture_output=True, text=True
        ).stdout.strip()

    head = run(["log", "--oneline", "-1"])
    branch = run(["rev-parse", "--abbrev-ref", "HEAD"])
    porcelain = run(["status", "--porcelain=v1"])
    dirty = [line[3:] for line in porcelain.splitlines() if line.strip()]
    return {
        "head": head,
        "branch": branch,
        "dirty_count": len(dirty),
        "dirty_files": dirty,
        "note": "Working tree was already dirty before P5 began (pre-existing, unrelated user work preserved).",
    }


def sidecar_record(meta_path: Path) -> dict:
    import json as _json

    meta = _json.loads(meta_path.read_text(encoding="utf-8-sig"))
    artifact = meta_path.with_suffix(".joblib")
    rec: dict = {
        "sidecar_path": str(meta_path.relative_to(REPO)).replace("\\", "/"),
        "name": meta.get("name", meta_path.stem),
        "version": str(meta.get("version", "")),
        "target_analyzer": meta.get("target_analyzer"),
        "is_active": bool(meta.get("is_active", False)),
        "report_only": meta.get("report_only"),
        "experimental": meta.get("experimental"),
        "threshold": meta.get("threshold"),
        "threshold_source": meta.get("threshold_source") or meta.get("threshold_objective"),
        "schema_id": meta.get("schema_id") or meta.get("feature_schema_id"),
        "schema_version": meta.get("schema_version") or meta.get("feature_schema"),
        "n_features": meta.get("n_features"),
        "supported_pe_subtypes": meta.get("supported_pe_subtypes"),
        "supported_extensions": meta.get("supported_extensions"),
        "supported_file_types": meta.get("supported_file_types"),
        "serving_scope": meta.get("serving_scope"),
        "status": meta.get("status"),
    }
    if artifact.exists():
        rec["artifact_path"] = str(artifact.relative_to(REPO)).replace("\\", "/")
        rec["artifact_sha256"] = sha256_file(artifact)
        try:
            from malguard.ml.provenance import verify_binding

            ok, detail = verify_binding(meta_path, artifact)
            rec["artifact_bound"] = bool(ok)
            rec["binding_detail"] = detail if not ok else "ok"
        except Exception as exc:  # noqa: BLE001 - recorded, never fatal
            rec["artifact_bound"] = None
            rec["binding_detail"] = f"{type(exc).__name__}: {exc}"
    else:
        rec["artifact_path"] = None
        rec["artifact_sha256"] = None
        rec["artifact_bound"] = False
        rec["binding_detail"] = "artifact absent"
    rec["sidecar_sha256"] = sha256_file(meta_path)
    return rec


def service_artifacts() -> dict:
    """Artifacts served outside the production registry directory."""
    out: dict = {}
    script_dir = REPO / "experiments" / "exp-009-script-model"
    for name in (
        "powershell_candidate_v0.1.0.joblib",
        "powershell_candidate_v0.1.0.sidecar.json",
        "powershell_candidate_v0.1.0.json",
    ):
        p = script_dir / name
        if p.exists():
            out[f"script/{name}"] = {
                "path": str(p.relative_to(REPO)).replace("\\", "/"),
                "sha256": sha256_file(p),
                "size_bytes": p.stat().st_size,
            }
    apk_active = (
        REPO / "experiments" / "apk_candidate_v0.3.0.joblib",
        REPO / "experiments" / "apk_candidate_v0.3.0.json",
    )
    for p in apk_active:
        if p.exists():
            out[f"apk/active/{p.name}"] = {
                "path": str(p.relative_to(REPO)).replace("\\", "/"),
                "sha256": sha256_file(p),
                "size_bytes": p.stat().st_size,
            }
    apk_preserved = (
        REPO / "experiments" / "apk_candidate" / "v030" / "apk_candidate_v0.3.0.joblib",
        REPO / "experiments" / "apk_candidate" / "v030" / "apk_candidate_v0.3.0.json",
    )
    for p in apk_preserved:
        if p.exists():
            out[f"apk/preserved/{p.name}"] = {
                "path": str(p.relative_to(REPO)).replace("\\", "/"),
                "sha256": sha256_file(p),
                "size_bytes": p.stat().st_size,
            }
    return out


def config_hashes() -> dict:
    rel_paths = (
        "config/settings.py",
        "config/database.py",
        "config/logging.yaml",
        "config/feature_configs/pe_features.yaml",
        "malguard/ml/compatibility.py",
        "malguard/core/file_type_detector.py",
        "malguard/common/constants.py",
        "malguard/core/capability_registry.py",
        "malguard/ml/registry/model_registry.py",
        "malguard/ml/inference.py",
        "malguard/execution/executor.py",
        "malguard/analyzers/ooxml/analyzer.py",
        "malguard/risk/engine.py",
        "models/model_refresh.gen",
    )
    out = {}
    for rel in rel_paths:
        p = REPO / rel
        out[rel] = sha256_file(p) if p.exists() else "ABSENT"
    return out


def active_route_map() -> dict:
    """Per-target active models, from sidecar truth (sidecar scan)."""
    by_target: dict[str, list[str]] = {}
    for meta_path in sorted((REPO / "models").glob("*.json")):
        import json as _json

        meta = _json.loads(meta_path.read_text(encoding="utf-8-sig"))
        if not meta.get("is_active"):
            continue
        by_target.setdefault(str(meta.get("target_analyzer")), []).append(
            f"{meta.get('name')} v{meta.get('version')}"
        )
    return by_target


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    baseline = {
        "recorded_at_utc": datetime.now(timezone.utc).isoformat(),
        "purpose": (
            "P5 release baseline captured BEFORE any P5 change. Immutable "
            "evidence of the inspected release state; not a live document."
        ),
        "git": git_state(),
        "production_registry": [
            sidecar_record(p) for p in sorted((REPO / "models").glob("*.json"))
        ],
        "experimental_service_artifacts": service_artifacts(),
        "config_and_source_hashes": config_hashes(),
        "active_models_by_target": active_route_map(),
        "test_baseline_recorded": {
            "source": "MALGUARD_P3_SCRIPT_LANGUAGE_DETECTION_REPORT.md (2026-11-17)",
            "result": "1732 passed / 0 failed / 74 skipped / 1 xfailed",
            "note": "Historic full-suite baseline; re-verification happens in the P5 campaign.",
        },
        "known_limitations": [
            "DOCX/XLSX: static analysis only, ML inconclusive (P4 decision (a)); no active Word/Excel OOXML model.",
            "office_shared_candidate v0.3.0 registered inactive (report-only, target powerpoint_ooxml).",
            "M10 structural-validator modules absent for ooxml/legacy_office (+6 other formats) -> NOT_CHECKED (m10_uncovered).",
            "Two stale production docstrings identified in P4 (executor _predict_legacy_office; ooxml analyzer) - correction approved for P5, applied after this baseline.",
            "Template extensions (.dotx/.dotm/.xltx/.xltm/.dot) unsupported by design: generic archive analysis or safe rejection.",
            "APK v0.3.0 experimental: independent real-world Android-malware validation not completed; recall unknown (serving disclaimer).",
            "pptx v0.6.0: independent benign macro holdout 0/17 FP; CI upper bound ~18.4%; independent malicious recall 0.830; Full Enforcement is a documented graduation-deadline delivery decision.",
            "elf_candidate v0.2.0 active; experimental ember_elf_candidate v0.1.0 inactive.",
        ],
    }
    target = OUT / "release_baseline.json"
    target.write_text(json.dumps(baseline, indent=1), encoding="utf-8")
    # Make the baseline immutable evidence (read-only attribute).
    subprocess.run(["attrib", "+R", str(target)], capture_output=True)
    print("baseline written:", target)
    print("registry sidecars:", len(baseline["production_registry"]))
    print("active by target:", json.dumps(baseline["active_models_by_target"], indent=1))


if __name__ == "__main__":
    main()
