"""P2 prep: preserve the pre-cleanup failure baseline and artifact hashes."""
import hashlib
import json
import subprocess
from pathlib import Path

OUT = Path(r"D:\MalGuard\experiments\p2_test_baseline_cleanup")
OUT.mkdir(parents=True, exist_ok=True)

baseline = {
    "captured": "2026-11-17",
    "source": "full tests/unit/test_ml run after P1 (see MALGUARD_PE_DOTNET_ROUTING_FIX_REPORT.md §6)",
    "summary": {"passed": 1708, "failed": 10, "skipped": 74},
    "failures": [
        "tests/unit/test_ml/test_pdf_malware_schema.py::test_report_matches_json_and_no_raw_pdfs_tracked",
        "tests/unit/test_ml/test_pe_sprint3.py::TestStaticAnalysisIsSeparate::test_production_models_are_not_routed_through_this_path",
        "tests/unit/test_ml/test_pe_sprint5.py::TestSidecarDeclaresPeAndWin32::test_declared_fields_agree_with_the_one_the_reader_uses",
        "tests/unit/test_ml/test_script_language_quality.py::TestAIRouting::test_powershell_eligible",
        "tests/unit/test_ml/test_script_language_quality.py::TestModelNotCalled::test_model_is_called_for_powershell",
        "tests/unit/test_ml/test_script_language_routing.py::TestLanguageEligibility::test_javascript_in_ps1_name_is_blocked",
        "tests/unit/test_ml/test_script_language_routing.py::TestLanguageEligibility::test_batch_in_ps1_name_is_blocked",
        "tests/unit/test_ml/test_script_language_routing.py::TestLanguageDetectorAccuracy::test_detector_identifies_batch_content",
        "tests/unit/test_ml/test_subtype_candidates.py::TestActivationState::test_the_production_models_are_unchanged_by_this_sprint",
        "tests/unit/test_ml/test_win64_candidate.py::TestCandidateArtifact::test_sidecar_is_inactive_and_experimental",
    ],
    "p3_reserved": [
        "test_script_language_quality.py::TestAIRouting::test_powershell_eligible",
        "test_script_language_quality.py::TestModelNotCalled::test_model_is_called_for_powershell",
        "test_script_language_routing.py::TestLanguageEligibility::test_javascript_in_ps1_name_is_blocked",
        "test_script_language_routing.py::TestLanguageEligibility::test_batch_in_ps1_name_is_blocked",
        "test_script_language_routing.py::TestLanguageDetectorAccuracy::test_detector_identifies_batch_content",
    ],
}
(OUT / "pre_cleanup_baseline.json").write_text(json.dumps(baseline, indent=1))

models = Path(r"D:\MalGuard\models")
hashes = {}
for n in ("win32_candidate_v0.3.0", "win64_candidate_v0.3.0",
          "dotnet_candidate_v0.1.0", "ppt_candidate_v0.1.0",
          "pptx_candidate_v0.6.0", "office_shared_candidate_v0.3.0"):
    hashes[n] = hashlib.sha256((models / f"{n}.joblib").read_bytes()).hexdigest()
(OUT / "artifact_hashes_before.json").write_text(json.dumps(hashes, indent=1))
print("baseline + hashes recorded")
for n, h in hashes.items():
    print(f"  {n}: {h[:16]}")
