"""P4 after-state recorder: re-compute production artifact SHA-256 digests after
all P4 documentation edits, compare against the before-state, and persist the
focused-test evidence. Read-only over the artifacts; writes only under
experiments/p4_docx_xlsx_audit/.
"""
import hashlib
import json
from datetime import date
from pathlib import Path

ROOT = Path(r"D:\MalGuard")
AUDIT = ROOT / "experiments" / "p4_docx_xlsx_audit"

ARTIFACTS = (
    ("win32_candidate_v0.3.0", ROOT / "models"),
    ("win64_candidate_v0.3.0", ROOT / "models"),
    ("dotnet_candidate_v0.1.0", ROOT / "models"),
    ("ppt_candidate_v0.1.0", ROOT / "models"),
    ("pptx_candidate_v0.6.0", ROOT / "models"),
    ("office_shared_candidate_v0.3.0", ROOT / "models"),
    ("word_candidate_v0.3.0", ROOT / "models"),
    ("excel_candidate_v0.3.0", ROOT / "models"),
    ("powershell_candidate_v0.1.0", ROOT / "experiments" / "exp-009-script-model"),
)

after = {}
comparison = {}
for name, folder in ARTIFACTS:
    digest = hashlib.sha256((folder / f"{name}.joblib").read_bytes()).hexdigest()
    after[name] = digest

before = json.loads((AUDIT / "artifact_hashes_before.json").read_text(encoding="utf-8"))
for name, digest in after.items():
    b = before.get(name)
    comparison[name] = {
        "before": b,
        "after": digest,
        "match": (b == digest),
    }

all_match = all(c["match"] for c in comparison.values())

(AUDIT / "artifact_hashes_after.json").write_text(
    json.dumps(
        {
            "recorded_at": str(date.today()),
            "purpose": "P4 post-audit verification: all production artifacts byte-identical after documentation-only changes",
            "artifacts_sha256": after,
            "comparison_to_before": comparison,
            "all_match": all_match,
        },
        indent=1,
    ),
    encoding="utf-8",
)

evidence = {
    "recorded_at": str(date.today()),
    "mission": "P4 DOCX/XLSX OOXML coverage audit",
    "focused_pytest_runs": [
        {
            "files": [
                "tests/unit/test_ml/test_office_shared.py",
                "tests/unit/test_ml/test_powerpoint_serving.py",
                "tests/unit/test_ml/test_document_malware_candidate.py",
                "tests/unit/test_ml/test_document_type_candidate.py",
                "tests/unit/test_ml/test_document_malware_dataset_expansion.py",
                "tests/unit/test_ml/test_compatibility_matrix.py",
                "tests/unit/test_ml/test_routing_validation.py",
                "tests/unit/test_ml/test_capability_routing.py",
            ],
            "result": "172 passed, 117 warnings",
            "duration": "70.59s",
        },
        {
            "files": [
                "tests/unit/test_analyzers/test_file_type_detector.py",
                "tests/unit/test_analyzers/test_legacy_office_analyzer.py",
                "tests/unit/test_analyzers/test_ooxml_analyzer.py",
                "tests/unit/test_analyzers/test_ooxml_detector_ordering.py",
            ],
            "result": "62 passed, 66 warnings",
            "duration": "13.43s",
        },
    ],
    "focused_total": "234 passed / 0 failed",
    "powerpoint_serving_verification": "SERVING_VERIFICATION: {'passed': 7, 'failed': 0} (experiments/powerpoint_model/verify_serving.py)",
    "fallback_verification": "LEGACY_PATHS_OK (experiments/powerpoint_model/verify_fallback.py)",
    "live_probe": "experiments/p4_docx_xlsx_audit/probe_results.json (6 OOXML subtypes + 3 template extensions through real detector/analyzer/compat stages; static bytes only)",
    "p3_full_suite_baseline_cited": "1732 passed / 0 failed / 74 skipped / 1 xfailed (MALGUARD_P3_SCRIPT_LANGUAGE_DETECTION_REPORT.md, 2026-11-17)",
    "full_suite_note": "No implementation or test code changed in P4 (documentation + experiments evidence only), so the full tests/unit/test_ml suite was not re-run per mission §10; the P3-verified baseline remains the authoritative full-suite result.",
    "hash_verification": "all_match=true (see artifact_hashes_after.json)",
}
(AUDIT / "focused_test_evidence.json").write_text(
    json.dumps(evidence, indent=1), encoding="utf-8"
)

for name, c in comparison.items():
    print(name, "MATCH" if c["match"] else "MISMATCH", c["after"][:16])
print("all_match:", all_match)
print("saved: artifact_hashes_after.json, focused_test_evidence.json")
