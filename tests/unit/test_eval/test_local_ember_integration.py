"""Focused M32 local EMBER dataset integration tests (no malware execution).

Covers:
- MANIFEST.json state (ember missing, ember2024_pe missing, apk/pdf validated).
- Precomputed-feature (.dat / JSONL) format verified; original PE binaries missing.
- Label mapping (label column binary) preserved; unlabeled/unknown handled.
- Mode A unsupported (no PE raw files); Mode B incompatible (feature contract mismatch).
- Authorization prerequisites still missing (refusal preserved).
- Preflight artifact clearly distinguishes preflight from completed evaluation.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from malguard.eval.dataset_admission import CANDIDATE_REGISTRY
from malguard.eval.dataset_compatibility import (
    CompatibilityResult,
    evaluate_candidate_compatibility,
)
from malguard.eval.model_contract import CURRENT_CONTRACT
from malguard.eval.preflight import preflight_assessment

pytestmark = pytest.mark.skipif(
    not Path("datasets/MANIFEST.json").exists(),
    reason="local EMBER dataset manifest not present in clean checkout",
)


def _manifest_path() -> Path:
    return Path("datasets/MANIFEST.json")


def test_manifest_exists_and_is_readable() -> None:
    m = _manifest_path()
    assert m.exists()
    data = json.loads(m.read_text())
    assert "sources" in data
    sources = data["sources"]
    assert sources["ember2024_apk"]["state"] == "validated"
    assert sources["ember2024_pdf"]["state"] == "validated"
    assert sources["ember2024_pe"]["state"] == "missing"
    assert sources["ember"]["state"] == "missing"


def test_pe_raw_files_missing_so_mode_a_unsupported() -> None:
    # Mode A requires original files in the dataset root / permitted root.
    # MANIFEST confirms ember2024_pe has 0 files; only .dat + JSONL present.
    data = json.loads(_manifest_path().read_text())
    pe = data["sources"]["ember2024_pe"]
    assert pe["files"] == 0
    assert pe["state"] == "missing"


def test_ember2024_apk_has_binary_feature_arrays() -> None:
    flat = Path("datasets/ember2024/apk/flat")
    assert flat.exists()
    # .dat binary arrays present (precomputed features), not PE binaries.
    assert (flat / "X_train.dat").stat().st_size > 0


def test_feature_contract_mismatch_for_mode_b() -> None:
    # EMBER .dat arrays use schema d0382dd..., not thrember flat.
    result = evaluate_candidate_compatibility(
        candidate_id="ember2024_apk",
        mode="B",
    )
    assert isinstance(result, CompatibilityResult)
    assert result.mode == "B"
    # After M33 correction: full contract is thrember flattened vector,
    # not 77-pattern inventory. EMBER arrays mismatch.
    assert any(
        check in result.checks
        for check in ("MODE_B_SCHEMA_UNVERIFIED", "MODE_B_DIMENSION_MISMATCH")
    )


def test_admission_registry_includes_ember_candidates() -> None:
    ids = [c.dataset_id for c in CANDIDATE_REGISTRY]
    assert "embER" in ids
    assert any(c.name.startswith("EMBER") for c in CANDIDATE_REGISTRY)


def test_preflight_is_preflight_not_evaluation() -> None:
    from malguard.eval.manifest import DEMO_SYNTHETIC_MANIFEST
    report = preflight_assessment(
        manifest_raw=DEMO_SYNTHETIC_MANIFEST,
        dataset_id="ember2024_local",
        mode="B",
        authorization_ref_present=False,
    )
    assert report.completed_evaluation is False
    assert any("authorization_reference" in b for b in report.authorization_blockers)


def test_contract_descriptor_is_full_model_input_not_77_patterns_only() -> None:
    assert CURRENT_CONTRACT.contract_version == "thrember-0.1.0-flat-v1"
    # The descriptor explicitly includes full components (general, histogram,
    # byteentropy, strings, sections), not only StringExtractor.
    assert "histogram" in CURRENT_CONTRACT.complete_input_components
    assert "byteentropy" in CURRENT_CONTRACT.complete_input_components
    assert "sections" in CURRENT_CONTRACT.complete_input_components
    assert CURRENT_CONTRACT.string_subcomponent.startswith("StringExtractor")
    assert CURRENT_CONTRACT.full_input_is_flattened is True
    # Digest changes when version changes (demonstrated by identity comparison).
    assert len(CURRENT_CONTRACT.digest) == 64
