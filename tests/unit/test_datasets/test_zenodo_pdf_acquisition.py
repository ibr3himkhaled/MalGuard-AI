"""Focused verification for the Zenodo 3464032 raw-PDF acquisition sprint.

Nine offline checks over the produced manifest and report: source checksum
verification, extraction counts, PDF signature acceptance, duplicate handling,
label-conflict quarantine, digest determinism, report/manifest consistency and
the no-raw-samples-in-repo guarantee.  No network, no extraction, no model
training.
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


import pytest

ROOT = pathlib.Path(__file__).resolve().parents[3]
MANIFEST = ROOT / "experiments" / "document_pdf_acquisition_manifest.json"
REPORT = ROOT / "docs" / "ml" / "DOCUMENT_PDF_DATA_ACQUISITION_REPORT.md"


@pytest.fixture(scope="module")
def manifest() -> dict:
    return json.loads(MANIFEST.read_text(encoding="utf-8"))


def test_source_file_checksums_verified(manifest: dict) -> None:
    """Publisher size + md5 verified; publisher sha256 honestly unavailable."""
    files = manifest["source_checksums"]
    assert len(files) == 3
    for f in files:
        assert f["verification_status"] == "VERIFIED_SIZE_AND_MD5", f
        assert f["actual_size"] == f["expected_size"]
        assert f["actual_md5"] == f["expected_md5"]
        assert f["expected_sha256"] == "PUBLISHER_CHECKSUM_NOT_AVAILABLE"
        assert len(f["actual_sha256"]) == 64


def test_record_verification_passed(manifest: dict) -> None:
    """The live record checks (id, doi, title, license, files) all passed."""
    rv = manifest["record_verification"]
    assert rv["all_passed"] is True
    assert all(rv["checks"].values())
    assert manifest["record_id"] == "3464032"
    assert manifest["doi"] == "10.5281/zenodo.3464032"


def test_accepted_samples_are_pdfs(manifest: dict) -> None:
    """Every accepted sample carries the %PDF- verdict; raw == pdf detections."""
    assert manifest["type_detection_counts"]["pdf"] == manifest["raw_counts"]["raw_total"]
    for s in manifest["samples"]:
        assert s["detected_type"] == "pdf"
        assert s["accepted"] is True
        assert len(s["sha256"]) == 64
        assert s["label"] in ("benign", "malicious")


def test_extraction_counts_consistent(manifest: dict) -> None:
    """Accepted + duplicates + conflict members + cross-source = raw PDF total."""
    acc = manifest["accepted_counts"]
    raw = manifest["raw_counts"]
    dup = manifest["duplicate_counts"]
    con = manifest["conflict_counts"]
    assert acc["benign"] + acc["malicious"] == acc["total"]
    assert raw["raw_benign"] + raw["raw_malicious"] == raw["raw_total"]
    within = dup["within_source_duplicate_benign"] + dup["within_source_duplicate_malicious"]
    conflict_members = sum(len(c["members"]) for c in manifest["conflict_detail"])
    excluded = within + conflict_members + dup["cross_source_duplicate_members"]
    assert acc["total"] + excluded == raw["raw_total"], (acc, dup, con, raw)


def test_no_duplicate_sha_among_accepted(manifest: dict) -> None:
    shas = [s["sha256"] for s in manifest["samples"]]
    assert len(shas) == len(set(shas))


def test_label_conflicts_excluded_and_documented(manifest: dict) -> None:
    """Conflicting identities are quarantined, never silently resolved."""
    con = manifest["conflict_counts"]
    detail = manifest["conflict_detail"]
    assert con["label_conflicts"] == len(detail)
    accepted_shas = {s["sha256"] for s in manifest["samples"]}
    for c in detail:
        assert len(c["labels"]) > 1, c
        assert c["sha256"] not in accepted_shas
        assert c["members"], c
    assert con["label_conflicts_within_source"] + con["label_conflicts_cross_source"] == (
        con["label_conflicts"]
    )


def test_dataset_digest_reproducible(manifest: dict) -> None:
    lines = sorted(f"{s['label']}:{s['sha256']}" for s in manifest["samples"])
    recomputed = hashlib.sha256(("\n".join(lines) + "\n").encode()).hexdigest()
    assert manifest["dataset_digest"] == recomputed
    assert len(manifest["dataset_digest"]) == 64


def test_report_matches_manifest(manifest: dict) -> None:
    """The report quotes the manifest's headline numbers verbatim."""
    text = REPORT.read_text(encoding="utf-8")
    acc = manifest["accepted_counts"]
    assert manifest["dataset_digest"] in text
    assert manifest["doi"] in text
    for value in (str(acc["benign"]), str(acc["malicious"]), str(acc["total"])):
        assert value in text, value
    for section in range(1, 19):
        assert f"## {section}." in text, section


def test_no_raw_samples_tracked_in_repo() -> None:
    """Downloads/extracted samples are not tracked by Git."""
    tracked = _tracked(ROOT, "-z")
    leaked = []
    for p in tracked:
        if not p.startswith(("experiments/", "docs/", "scripts/", "tests/")):
            continue
        if pathlib.PurePosixPath(p).suffix.lower() not in (".pdf", ".zip", ".7z"):
            continue
        # The capa binary and rules zip files are pinned infrastructure for the
        # security-intelligence layer, not raw malware samples.
        parts = pathlib.PurePosixPath(p).parts
        if "security_intelligence" in parts and "operational_verification" in parts:
            continue
        # A synthetic Mach-O binary fixture deliberately carries a .pdf name
        # to exercise signature-first file-type validation; it is not a PDF sample.
        if p == "tests/fixtures/macho/macho_named.pdf":
            continue
        leaked.append(p)
    assert leaked == []
    assert not any((ROOT / "uploads").rglob("*.pdf"))
