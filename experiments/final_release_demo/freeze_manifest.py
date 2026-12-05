"""P5 release artifact and configuration freeze manifest.

Re-measures the complete release state AFTER the docstring corrections and the
test campaign, and compares it field-by-field against the immutable pre-P5
baseline (release_baseline.json, captured read-only before any P5 change).

Outputs:
    experiments/final_release_demo/MALGUARD_RELEASE_FREEZE_MANIFEST.json
    experiments/final_release_demo/freeze_verification.json  (compact diff)

Expected differences vs the baseline (and the only permitted ones):
  * config/source hashes: malguard/execution/executor.py and
    malguard/analyzers/ooxml/analyzer.py -- the two approved comment-only
    docstring corrections (proven comment-only by verify_docstring_edits.py,
    which reverses both replacements and reproduces the baseline digests).
  * git working tree: new untracked P5 evidence files only.
Everything else -- every model artifact byte, sidecar hash, threshold,
feature-schema id, activation state, service artifact -- must match exactly.
"""
from __future__ import annotations

import hashlib
import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

REPO = Path(r"D:\MalGuard")
DEMO = REPO / "experiments" / "final_release_demo"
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

    porcelain = run(["status", "--porcelain=v1"])
    dirty = [line[3:] for line in porcelain.splitlines() if line.strip()]
    return {
        "head": run(["log", "--oneline", "-1"]),
        "branch": run(["rev-parse", "--abbrev-ref", "HEAD"]),
        "dirty_count": len(dirty),
        "dirty_files": dirty,
    }


def sidecar_record(meta_path: Path) -> dict:
    meta = json.loads(meta_path.read_text(encoding="utf-8-sig"))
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
    for label, base in (
        ("apk/active", REPO / "experiments"),
        ("apk/preserved", REPO / "experiments" / "apk_candidate" / "v030"),
    ):
        for suffix in (".joblib", ".json"):
            p = base / f"apk_candidate_v0.3.0{suffix}"
            if p.exists():
                out[f"{label}/{p.name}"] = {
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
    by_target: dict[str, list[str]] = {}
    for meta_path in sorted((REPO / "models").glob("*.json")):
        meta = json.loads(meta_path.read_text(encoding="utf-8-sig"))
        if not meta.get("is_active"):
            continue
        by_target.setdefault(str(meta.get("target_analyzer")), []).append(
            f"{meta.get('name')} v{meta.get('version')}"
        )
    return by_target


def index_records(records: list[dict]) -> dict[str, dict]:
    return {r["sidecar_path"]: r for r in records}


def compare_registry(baseline: list[dict], current: list[dict]) -> dict:
    b, c = index_records(baseline), index_records(current)
    added = sorted(set(c) - set(b))
    removed = sorted(set(b) - set(c))
    changed: dict[str, list[str]] = {}
    for name in sorted(set(b) & set(c)):
        diffs = [
            k
            for k in set(b[name]) | set(c[name])
            if b[name].get(k) != c[name].get(k)
        ]
        if diffs:
            changed[name] = sorted(diffs)
    return {"added": added, "removed": removed, "changed_fields": changed}


def main() -> int:
    baseline = json.loads((DEMO / "release_baseline.json").read_text(encoding="utf-8"))
    now = datetime.now(timezone.utc)

    registry = [sidecar_record(p) for p in sorted((REPO / "models").glob("*.json"))]
    services = service_artifacts()
    configs = config_hashes()
    routes = active_route_map()
    git_now = git_state()

    reg_diff = compare_registry(baseline["production_registry"], registry)
    svc_diff = compare_registry(
        [
            {"sidecar_path": k, **{kk: vv for kk, vv in v.items()}}
            for k, v in baseline["experimental_service_artifacts"].items()
        ],
        [
            {"sidecar_path": k, **{kk: vv for kk, vv in v.items()}}
            for k, v in services.items()
        ],
    )
    cfg_diff = {
        path: {"baseline": baseline["config_and_source_hashes"].get(path), "now": digest}
        for path, digest in configs.items()
        if baseline["config_and_source_hashes"].get(path) != digest
    }
    added_dirty = sorted(set(git_now["dirty_files"]) - set(baseline["git"]["dirty_files"]))
    removed_dirty = sorted(set(baseline["git"]["dirty_files"]) - set(git_now["dirty_files"]))

    # Integrity assertions: only the two approved docstring files may differ.
    permitted_cfg_changes = {
        "malguard/execution/executor.py",
        "malguard/analyzers/ooxml/analyzer.py",
    }
    unexpected_cfg = sorted(set(cfg_diff) - permitted_cfg_changes)
    unexpected_reg = [
        name
        for name, diffs in reg_diff["changed_fields"].items()
        if diffs  # any changed sidecar field is drift
    ] + reg_diff["added"] + reg_diff["removed"]
    unexpected_svc = sorted(svc_diff["added"] + svc_diff["removed"] + list(svc_diff["changed_fields"]))
    # untracked P5 evidence additions are expected; modified/deleted paths are
    # not — except the two approved comment-only correction files, which may
    # appear as newly dirty if they were clean at baseline.
    permitted_production_edits = {
        "malguard/execution/executor.py",
        "malguard/analyzers/ooxml/analyzer.py",
    }
    dirty_additions_outside_evidence = [
        p
        for p in added_dirty
        if not p.startswith("experiments/final_release_demo/")
        and p not in permitted_production_edits
    ]

    integrity = {
        "artifact_or_sidecar_drift": unexpected_reg,
        "service_artifact_drift": unexpected_svc,
        "unexpected_config_changes": unexpected_cfg,
        "activation_state_changed": sorted(
            name
            for name, diffs in reg_diff["changed_fields"].items()
            if "is_active" in diffs or "report_only" in diffs
        ),
        "dirty_paths_added_outside_p5_evidence": dirty_additions_outside_evidence,
        "dirty_paths_removed_since_baseline": removed_dirty,
        "verdict": (
            "NO_DRIFT"
            if not (unexpected_reg or unexpected_svc or unexpected_cfg or dirty_additions_outside_evidence)
            else "DRIFT_DETECTED"
        ),
    }

    docstring_evidence = json.loads(
        (DEMO / "docstring_corrections_verification.json").read_text(encoding="utf-8")
    )

    test_campaign = {
        "stage_a_focused": {
            "batch_1_pe_dotnet_win32_win64_capability_schema": "285 passed, 1 skipped",
            "batch_2_legacy_office_powerpoint_ooxml": "96 passed",
            "batch_3_script_elf_apk_compatibility_registry": "240 passed",
            "end_to_end_demo_validation": "16/16 route matches (run_demo.py, two runs)",
        },
        "stage_b_full_ml_suite": {
            "command": "python -m pytest tests/unit/test_ml -q --no-header",
            "first_run": "1 failed, 1731 passed, 74 skipped, 1 xfailed",
            "first_run_failure": (
                "test_pdf_feature_readiness.py::test_report_matches_json_and_no_raw_pdfs_tracked "
                "-- repo-hygiene invariant (no tracked .pdf under experiments/): the demo stored its "
                "malformed-scenario fixture as demo_unsupported_input.pdf (a text file). Fixed by storing "
                "it as .pdf.txt (uploaded name unchanged); no production file involved."
            ),
            "module_rerun_after_fix": "tests/unit/test_ml/test_pdf_feature_readiness.py: 11 passed",
            "final_run": "1732 passed, 0 failed, 74 skipped, 1 xfailed",
            "baseline_comparison": "EXACT match with the recorded P3 baseline (1732/0/74/1xf)",
            "intermittent_test_observed": (
                "test_shared_byte_stats::test_concurrent_analyses_compute_their_own_statistics "
                "did NOT fail in either full run; the flake protocol was not triggered."
            ),
        },
        "stage_c_broader_repository": {
            "c1_analyzers_execution_validation": {
                "result": "1191 passed, 1 skipped, 3 failed",
                "failures": [
                    "test_execution/test_vector_identity_pipeline.py::test_executor_parity_matrix_collect_and_no_collect (documented pre-existing: GOVDOCS1_MACRO_ROBUSTNESS_PRODUCTION_ACTIVATION_REPORT.md -- reproduced there with unmodified backup code)",
                    "test_validation/test_fabricated_vector_boundary.py::TestHeaderOnlyPdf::test_production_schema_still_accepts_the_fabricated_vector (documented pre-existing: MALGUARD_DEDICATED_PDF_PIPELINE_AND_MODEL_ENHANCEMENT_REPORT.md)",
                    "test_validation/test_fabricated_vector_boundary.py::TestHeaderOnlyPdf::test_envelope_records_partly_unbacked_vector (documented pre-existing: same report)",
                ],
            },
            "c2_selected_integration": {
                "result": "46 passed, 12 failed",
                "failures": [
                    "test_final_office_integration_e2e.py::test_office_end_to_end[ppt_legacy] (stale HEAD-era expectation 'no model for .ppt' vs the activated ppt_candidate v0.1.0)",
                    "test_elf_validation.py (6) (stale 'inconclusive-era' expectations vs the activated elf_candidate v0.2.0; documented pre-existing baseline)",
                    "test_legacy_office_validation.py::test_ppt_is_not_scored_by_the_legacy_models (stale expectation: asserts .ppt is withheld; production now serves ppt_candidate)",
                    "test_ooxml_validation.py::TestVbaPlusTwelveProportionality::test_vba_only_docm_scores_the_single_declared_factor (stale expectation: old compatibility refusal message; the ooxml->powerpoint_ooxml pairing is now allowed)",
                    "test_ooxml_validation.py::TestRealFileRegression::test_real_apk_keeps_production_inference (documented pre-existing: apk-side drift)",
                    "test_ooxml_validation.py::TestRealFileRegression::test_real_pe_scores_static_only_and_blocks_inactive_candidates (documented pre-existing: win64-side drift)",
                ],
            },
            "c3_supported_types_contract_api": {"result": "93 passed"},
            "stage_c_note": "A green tests/unit/test_ml alone is not proof all repository tests pass; Stage C records the broader suites above with exact failure IDs.",
        },
    }

    manifest = {
        "manifest_created_utc": now.isoformat(),
        "purpose": (
            "P5 release freeze: complete artifact/configuration checksum manifest for the "
            "December 21, 2026 graduation release. Evidence of the inspected release state, "
            "not a guarantee that files cannot change later."
        ),
        "baseline_reference": {
            "file": "experiments/final_release_demo/release_baseline.json",
            "recorded_at_utc": baseline["recorded_at_utc"],
            "immutability": "written read-only (attrib +R) before any P5 change",
        },
        "git": git_now,
        "git_delta_since_baseline": {
            "added_paths": added_dirty,
            "removed_paths": removed_dirty,
            "note": "Additions are P5 evidence files under experiments/final_release_demo/ only.",
        },
        "production_registry": registry,
        "active_models_by_target": routes,
        "experimental_service_artifacts": services,
        "config_and_source_hashes": configs,
        "docstring_corrections": {
            "files": [
                "malguard/execution/executor.py (_predict_legacy_office docstring)",
                "malguard/analyzers/ooxml/analyzer.py (class docstring)",
            ],
            "nature": "comment-only; no executable logic changed",
            "proof": (
                "verify_docstring_edits.py reverses both replacements on the current files and "
                "reproduces the baseline pre-edit SHA-256 digests exactly"
            ),
            "verification_result": docstring_evidence["all_verified"],
            "isolated_diff": "experiments/final_release_demo/docstring_corrections.diff",
        },
        "integrity_vs_baseline": integrity,
        "test_campaign": test_campaign,
        "hashing_policy": (
            "SHA-256 over full file bytes. Sidecar JSONs and joblib artifacts are static release "
            "files and hash byte-stable. models/model_refresh.gen is a generation counter that may "
            "be bumped by lifecycle operations; it is hashed as-inspected at manifest creation and "
            "compared against the baseline value."
        ),
        "known_limitations_carried": baseline["known_limitations"],
    }
    (DEMO / "MALGUARD_RELEASE_FREEZE_MANIFEST.json").write_text(
        json.dumps(manifest, indent=1), encoding="utf-8"
    )
    (DEMO / "freeze_verification.json").write_text(
        json.dumps(
            {
                "manifest_created_utc": now.isoformat(),
                "registry_diff": reg_diff,
                "service_diff": svc_diff,
                "config_diff": cfg_diff,
                "integrity": integrity,
                "registry_sidecar_count": len(registry),
                "all_bindings_ok": all(r.get("artifact_bound") for r in registry),
            },
            indent=1,
        ),
        encoding="utf-8",
    )
    print("manifest written:", DEMO / "MALGUARD_RELEASE_FREEZE_MANIFEST.json")
    print("integrity verdict:", integrity["verdict"])
    print("registry sidecars:", len(registry), "| bindings ok:", all(r.get("artifact_bound") for r in registry))
    print("config changes vs baseline:", sorted(cfg_diff) or "none")
    print("dirty paths added outside P5 evidence:", dirty_additions_outside_evidence or "none")
    return 0 if integrity["verdict"] == "NO_DRIFT" else 1


if __name__ == "__main__":
    sys.exit(main())
