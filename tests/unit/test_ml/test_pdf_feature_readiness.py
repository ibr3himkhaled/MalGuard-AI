"""Focused verification for the PDF feature-readiness sprint.

Ten offline checks: manifest baseline, schema identity, extraction coverage,
finite-value handling, per-feature coverage arithmetic, determinism,
malformed-input safety, report/JSON consistency, no raw PDFs in Git and the
unchanged v0.1.0 candidate.  No network, no training, no model invocation.
"""

from __future__ import annotations

import json
import pathlib
import subprocess
import shutil
import sys

import numpy as np
import pytest

ROOT = pathlib.Path(__file__).resolve().parents[3]


def _git_available() -> bool:
    return shutil.which('git') is not None and (ROOT / '.git').exists()
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from malguard.ml.document_malware_features import (  # noqa: E402
    extract_document_malware_features,
)
from malguard.ml.document_malware_schema import (  # noqa: E402
    FEATURE_COUNT,
    FEATURE_GROUPS,
    FEATURE_NAMES,
    PDF_MALWARE,
    PDF_STRUCTURE,
    SCHEMA_ID,
    SCHEMA_VERSION,
)
from scripts.ml.pdf_feature_readiness import (  # noqa: E402
    EXPECTED_MEASUREMENT_COUNT,
    MEASUREMENT_FEATURES,
    malformed_input_check,
)

MANIFEST = ROOT / "experiments" / "document_pdf_acquisition_manifest.json"
READINESS = ROOT / "experiments" / "document_pdf_feature_readiness.json"
REPORT = ROOT / "docs" / "ml" / "DOCUMENT_PDF_FEATURE_READINESS_REPORT.md"
PROVENANCE = ROOT / "experiments" / "exp-011-document-malware" / "provenance.json"
MATRIX = pathlib.Path("E:/MalGuard-data/pdf_feature_readiness/pdf_feature_matrix.npy")


@pytest.fixture(scope="module")
def readiness() -> dict:
    return json.loads(READINESS.read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def manifest() -> dict:
    return json.loads(MANIFEST.read_text(encoding="utf-8"))


def test_manifest_baseline_consistent(manifest: dict, readiness: dict) -> None:
    """The committed baseline is 10,485 malicious / 0 benign, digest unchanged."""
    counts = manifest["accepted_counts"]
    assert counts == {"benign": 0, "malicious": 10485, "total": 10485}
    assert manifest["dataset_digest"] == (
        "1d0d5537dc7fde438aaa629081975a59afee267f52013e833892f2043b16b479"
    )
    base = readiness["manifest_baseline"]
    assert base["manifest_sample_count"] == 10485
    assert base["accepted_benign"] == 0
    assert base["manifest_dataset_digest"] == manifest["dataset_digest"]


def test_feature_schema_identity(readiness: dict) -> None:
    """Schema version/id/counts are read from the code, not assumed."""
    schema = readiness["feature_schema"]
    assert schema["schema_version"] == SCHEMA_VERSION == "0.1.0"
    assert schema["schema_id"] == SCHEMA_ID == "21ea8c11811f05a1"
    assert schema["feature_count"] == FEATURE_COUNT == len(FEATURE_NAMES) == 89
    assert len(FEATURE_NAMES) == len(set(FEATURE_NAMES)), "duplicate feature names"
    assert schema["feature_groups"] == FEATURE_GROUPS
    assert schema["pdf_specific_feature_count"] == len(PDF_STRUCTURE) + len(PDF_MALWARE) == 17
    assert schema["measurement_feature_count"] == EXPECTED_MEASUREMENT_COUNT == 88
    assert FEATURE_COUNT == EXPECTED_MEASUREMENT_COUNT + 1


def test_full_corpus_extraction_completed(readiness: dict) -> None:
    """Every manifest sample resolved, hashed, typed and extracted."""
    full = readiness["full_corpus_extraction"]
    assert full["manifest_sample_count"] == 10485
    assert full["resolved_sample_count"] == 10485
    assert full["missing_sample_count"] == 0
    assert full["raw_sha256_verification_count"] == 10485
    assert full["valid_pdf_count"] == 10485
    assert full["successful_extraction_count"] == 10485
    assert full["failed_extraction_count"] == 0
    assert full["failure_rate"] == 0.0
    assert full["zero_length_feature_vectors"] == 0
    assert full["nonfinite_value_count"] == 0
    assert full["schema_mismatches"] == 0
    assert full["matrix_shape"] == [10485, 88]
    assert full["status"] == "COMPLETE"
    assert full["matrix_committed_to_git"] is False


def test_smoke_test_recorded(readiness: dict) -> None:
    """The deterministic 100-file smoke rehearsal passed."""
    smoke = readiness["smoke_test"]
    assert smoke["subset_size"] == 100
    assert smoke["successful"] == 100
    assert smoke["failed"] == 0
    assert smoke["raw_sha256_verified"] == 100
    assert smoke["vector_dimension"] == EXPECTED_MEASUREMENT_COUNT
    assert smoke["passed"] is True


@pytest.mark.skipif(not MATRIX.is_file(), reason="derived matrix outside repo")
def test_matrix_is_finite_and_correctly_shaped() -> None:
    """The derived matrix is 10,485 x 88 with no NaN/Inf and no empty rows."""
    matrix = np.load(MATRIX)
    assert matrix.shape == (10485, EXPECTED_MEASUREMENT_COUNT)
    assert np.isfinite(matrix).all()
    assert not (np.abs(matrix).sum(axis=1) == 0).any()


def test_per_feature_coverage_arithmetic(readiness: dict) -> None:
    """Coverage rows are complete and their counts add up."""
    coverage = readiness["per_feature_coverage"]
    assert len(coverage) == EXPECTED_MEASUREMENT_COUNT
    assert [f["feature_name"] for f in coverage] == list(MEASUREMENT_FEATURES)
    for row in coverage:
        total = row["nonzero_count"] + row["zero_count"]
        assert total == 10485, row["feature_name"]
        if row["nonzero_rate"] is not None:
            assert abs(row["nonzero_rate"] - row["nonzero_count"] / 10485) < 1e-6
        if row["finite_rate"] is not None:
            assert row["finite_rate"] == 1.0
        # extraction_failure_association is honestly NOT MEASURED with 0 failures
        assert row["extraction_failure_association"] == "NOT MEASURED"


def test_pdf_structural_coverage(readiness: dict) -> None:
    """All 17 implemented PDF indicators are present and non-constant."""
    pdf = readiness["pdf_structural_coverage"]
    assert pdf["pdf_feature_total"] == 17
    assert pdf["implemented_only"] is True
    names = {f["feature_name"] for f in pdf["non_zero_pdf_features"]}
    expected = set(PDF_STRUCTURE) | set(PDF_MALWARE)
    assert names == expected, names ^ expected
    assert pdf["constant_or_all_zero_pdf_features"] == []
    assert len(pdf["non_zero_pdf_features"]) == 17


def test_group_summary_matches_coverage(readiness: dict) -> None:
    """The group rollup is a faithful partition of the 88 measurement features."""
    summary = readiness["feature_group_summary"]
    assert sum(v["feature_count"] for v in summary.values()) == EXPECTED_MEASUREMENT_COUNT
    assert sum(len(v["all_zero_features"]) for v in summary.values()) == 41
    by_group: dict[str, list[str]] = {}
    for row in readiness["per_feature_coverage"]:
        by_group.setdefault(row["feature_group"], []).append(row["feature_name"])
    for group, values in summary.items():
        assert sorted(by_group[group]) == sorted(
            f["feature_name"] for f in readiness["per_feature_coverage"]
            if f["feature_group"] == group
        )
        assert values["feature_count"] == len(by_group[group])


def test_determinism_and_malformed_input(readiness: dict) -> None:
    """Re-extraction is bit-identical and malformed bytes fail safe."""
    determinism = readiness["determinism"]
    assert determinism["repeat_check"]["checked"] is True
    assert determinism["repeat_check"]["identical"] is True
    assert determinism["repeat_check"]["max_abs_diff"] == 0.0
    for fixture in determinism["malformed_input"]:
        assert fixture["status"] == "ok", fixture
        assert fixture["dimension"] == EXPECTED_MEASUREMENT_COUNT
        assert fixture["all_finite"] is True
    isolation = determinism["isolate_bad_file"]
    assert isolation["batch_completed"] is True
    assert isolation["good_files_ok"] is True
    assert isolation["missing_file_failed_safely"] is True
    # the helper is a pure function of bytes; run it again independently
    assert all(f["status"] == "ok" for f in malformed_input_check())
    values = extract_document_malware_features(b"")
    assert len(values) == EXPECTED_MEASUREMENT_COUNT
    assert all(np.isfinite(v) for v in values.values())


def test_candidate_v010_unchanged_and_has_no_pdf(readiness: dict) -> None:
    """v0.1.0 is untouched and has no PDF training evidence."""
    provenance = json.loads(PROVENANCE.read_text(encoding="utf-8"))
    assert provenance["schema_id"] == SCHEMA_ID
    assert provenance["schema_version"] == SCHEMA_VERSION
    assert provenance["n_features"] == FEATURE_COUNT
    assert provenance["rows_total"] == 1971
    assert provenance["activated"] is False
    mapping = provenance["document_type_mapping"]
    assert "pdf" not in mapping
    assert "pdf" not in provenance["dataset_identity"].lower()
    # the readiness report agrees there is no PDF training support
    assert readiness["conclusion"]["pdf_extraction_functioning"] is True
    assert readiness["conclusion"]["schema_revision_recommended"] is True


def test_report_matches_json_and_no_raw_pdfs_tracked(readiness: dict) -> None:
    """The report quotes the JSON numbers and no raw PDF is in Git."""
    text = REPORT.read_text(encoding="utf-8")
    full = readiness["full_corpus_extraction"]
    assert readiness["feature_schema"]["schema_id"] in text
    # the report renders large counts with thousands separators
    assert f"{full['successful_extraction_count']:,}" in text
    assert f"{full['raw_sha256_verification_count']:,}" in text
    assert readiness["manifest_baseline"]["manifest_dataset_digest"] in text
    for section in range(1, 17):
        assert f"## {section}." in text, section

    if not _git_available():
        pytest.skip("git metadata unavailable in clean mirror")
    tracked = subprocess.run(
        ["git", "ls-files", "-z"], cwd=ROOT, capture_output=True, text=True, check=True,
    ).stdout.split("\0")
    leaked = [
        p for p in tracked
        if p.startswith(("experiments/", "docs/", "scripts/", "tests/"))
        and pathlib.PurePosixPath(p).suffix.lower() == ".pdf"
        and p != "tests/fixtures/macho/macho_named.pdf"
    ]
    assert leaked == [], leaked
    # the derived feature matrix lives outside the repository tree
    from scripts.ml.pdf_feature_readiness import WORK_ROOT  # noqa: PLC0415

    assert not WORK_ROOT.is_relative_to(ROOT)
    assert not (ROOT / "experiments" / "pdf_feature_matrix.npy").exists()

    status = subprocess.run(
        ["git", "status", "--porcelain", "--untracked-files=no"],
        cwd=ROOT, capture_output=True, text=True, check=True,
    ).stdout.splitlines()
    modified = [pathlib.PurePosixPath(line[3:]) for line in status if len(line) >= 4]
    for protected in ("exp-011-document-malware", "document_malware_schema.py",
                      "document_malware_features.py", "document_features.py",
                      "document_malware_candidate.sidecar.json"):
        offenders = [
            str(p) for p in modified
            if p.name == protected or protected in p.parts
        ]
        assert not offenders, f"{protected} was modified: {offenders}"
