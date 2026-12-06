"""Focused verification for the benign raw-PDF acquisition sprint.

Ten offline checks over the produced manifest, the acquisition module's static
helpers and the report: manifest schema, exhaustive source evaluation, decision
value, the empty-set digest, digest determinism, PDF-signature handling, the
no-raw-samples-in-repo guarantee, the untouched malicious manifest and
report/manifest consistency.  No network, no downloads, no model training.
"""

from __future__ import annotations

import hashlib
import json
import pathlib
import subprocess
def _tracked(cwd, *args):
    try:
        r = subprocess.run(["git","ls-files",*args], cwd=cwd, capture_output=True, text=True, check=True)
    except Exception as e:
        pytest.skip(f"git metadata unavailable: {e}")
    return r.stdout.split("\0") if args == ("-z",) else r.stdout.splitlines()

import sys

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[3]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.datasets import acquire_benign_pdfs as acq  # noqa: E402

MANIFEST = ROOT / "experiments" / "document_benign_pdf_manifest.json"
MALICIOUS_MANIFEST = ROOT / "experiments" / "document_pdf_acquisition_manifest.json"
REPORT = ROOT / "docs" / "ml" / "DOCUMENT_BENIGN_PDF_ACQUISITION_REPORT.md"

REQUIRED_DATASET_FIELDS = (
    "dataset_name",
    "dataset_version_or_commit",
    "source_name",
    "source_url",
    "source_license",
    "retrieval_date",
    "label_definition",
    "raw_sample_count",
    "accepted_sample_count",
    "rejected_sample_count",
    "duplicate_count",
    "conflict_count",
    "dataset_digest",
    "license_review_status",
    "samples",
)

REQUIRED_SOURCE_FIELDS = (
    "source_name",
    "source_url",
    "dataset_version_or_commit",
    "raw_file_access_status",
    "documented_label_definition",
    "source_license",
    "source_file_inventory",
    "known_limitations",
    "acceptance_status",
    "acceptance_or_rejection_reason",
)


@pytest.fixture(scope="module")
def manifest() -> dict:
    return json.loads(MANIFEST.read_text(encoding="utf-8"))


def test_manifest_is_deterministic_json_with_required_fields(manifest: dict) -> None:
    """The manifest is stable, machine-readable and carries every required field."""
    for field in REQUIRED_DATASET_FIELDS:
        assert field in manifest, field
    # Unavailable metadata uses explicit nulls, not empty strings.
    assert manifest["source_name"] is None
    assert manifest["source_url"] is None
    assert manifest["source_license"] is None
    # Two rebuilds with the same timestamp are byte-identical.
    a = acq.build_manifest(retrieval_date=manifest["retrieval_date"])
    b = acq.build_manifest(retrieval_date=manifest["retrieval_date"])
    assert json.dumps(a, sort_keys=True) == json.dumps(b, sort_keys=True)


def test_source_records_cover_three_primary_candidates(manifest: dict) -> None:
    """All three bounded primary candidates are recorded with a full evaluation."""
    records = manifest["source_records"]
    assert len(records) == 3
    assert [r["candidate_id"] for r in records] == ["A", "B", "C"]
    for record in records:
        for field in REQUIRED_SOURCE_FIELDS:
            assert field in record, (record["source_name"], field)
        assert record["acceptance_status"] == "rejected"
        assert record["acceptance_or_rejection_reason"]


def test_no_candidate_satisfies_both_acceptance_gates(manifest: dict) -> None:
    """A source needs both a documented benign label and accessible raw bytes."""
    for record in manifest["source_records"]:
        both = record["acceptable_label_methodology"] and record["raw_bytes_accessible"]
        assert both is False, record["source_name"]


def test_decision_is_a_blocked_stop_condition(manifest: dict) -> None:
    """The sprint stops with exactly one documented stop condition."""
    assert manifest["final_decision"] in {
        acq.DECISION_ACQUIRED,
        acq.DECISION_PARTIAL,
        acq.DECISION_BLOCKED,
        acq.DECISION_NOT_FOUND,
    }
    assert manifest["final_decision"] == acq.DECISION_BLOCKED


def test_no_benign_samples_accepted_and_empty_digest(manifest: dict) -> None:
    """No benign bytes were accepted; the digest is the documented empty-set hash."""
    assert manifest["samples"] == []
    assert manifest["accepted_sample_count"] == 0
    assert manifest["raw_sample_count"] == 0
    assert manifest["duplicate_count"] == 0
    assert manifest["conflict_count"] == 0
    assert manifest["dataset_digest"] == (
        "01ba4719c80b6fe911b091a7c05124b64eeece964e09c058ef8f9805daca546b"
    )
    recomputed = hashlib.sha256(("\n".join(sorted([])) + "\n").encode()).hexdigest()
    assert manifest["dataset_digest"] == recomputed


def test_dataset_digest_is_order_independent() -> None:
    """Label:sha256 digest ignores sample ordering (append-only set semantics)."""
    a = [
        {"label": "benign", "sha256": "b" * 64},
        {"label": "benign", "sha256": "a" * 64},
    ]
    b = list(reversed(a))
    assert acq.compute_dataset_digest(a) == acq.compute_dataset_digest(b)
    assert acq.compute_dataset_digest([]) == (
        "01ba4719c80b6fe911b091a7c05124b64eeece964e09c058ef8f9805daca546b"
    )


def test_pdf_signature_helper_is_exact_at_byte_zero() -> None:
    """Only an exact b'%PDF-' prefix is accepted; offsets/other magic are not."""
    assert acq.is_pdf_bytes(b"%PDF-1.7\n") is True
    assert acq.is_pdf_bytes(b"%PDF-") is True
    assert acq.is_pdf_bytes(b" %PDF-1.7") is False
    assert acq.is_pdf_bytes(b"PK\x03\x04") is False
    assert acq.is_pdf_bytes(b"") is False
    assert acq.sha256_of_bytes(b"abc") == (
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    )


def test_report_matches_manifest(manifest: dict) -> None:
    """The report quotes the manifest's headline numbers and all 19 sections."""
    text = REPORT.read_text(encoding="utf-8")
    assert manifest["dataset_digest"] in text
    assert manifest["final_decision"] in text
    assert "0" in text
    for section in range(1, 20):
        assert f"## {section}." in text, section


def test_malicious_manifest_unchanged(manifest: dict) -> None:
    """The existing malicious manifest/digest was not modified by this sprint."""
    malicious = json.loads(MALICIOUS_MANIFEST.read_text(encoding="utf-8"))
    assert malicious["dataset_digest"] == (
        "1d0d5537dc7fde438aaa629081975a59afee267f52013e833892f2043b16b479"
    )
    assert malicious["accepted_counts"]["malicious"] == 10485
    assert malicious["accepted_counts"]["benign"] == 0
    coverage = manifest["coverage_against_existing_corpus"]["existing_source"]
    assert coverage["malicious_count"] == 10485
    assert coverage["dataset_digest"] == malicious["dataset_digest"]


def test_no_raw_samples_tracked_in_repo() -> None:
    """No raw PDF/archive bytes are tracked by Git."""
    tracked = _tracked(ROOT, "-z")
    leaked = []
    for entry in tracked:
        if not entry.startswith(("experiments/", "docs/", "scripts/", "tests/")):
            continue
        if pathlib.PurePosixPath(entry).suffix.lower() not in (".pdf", ".zip", ".7z"):
            continue
        # The capa binary and rules zips are pinned infrastructure, not samples.
        parts = pathlib.PurePosixPath(entry).parts
        if "security_intelligence" in parts and "operational_verification" in parts:
            continue
        # Synthetic Mach-O fixture with a misleading .pdf suffix for detector tests.
        if entry == "tests/fixtures/macho/macho_named.pdf":
            continue
        leaked.append(entry)
    assert leaked == []
