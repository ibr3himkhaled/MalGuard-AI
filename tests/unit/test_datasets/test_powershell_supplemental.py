"""Focused checks for the PowerShell supplemental-source sprint (no training).

SECURITY: samples are opened as raw bytes only. Nothing is executed, imported
or passed to PowerShell; SHA-256 is recomputed over static file bytes.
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
MANIFEST = ROOT / "experiments" / "powershell_supplemental_manifest.json"
RECORD = ROOT / "experiments" / "powershell_data_source_diversity.json"
REPORT = ROOT / "docs" / "ml" / "POWERSHELL_DATA_SOURCE_DIVERSITY_REPORT.md"

EXTRACT_ROOT = pathlib.Path("E:/MalGuard-data/powershell/mpsd/extracted")

SAMPLE_REQUIRED = {
    "sha256",
    "source_name",
    "source_url",
    "original_filename",
    "declared_type",
    "detected_type",
    "declared_label",
    "label_provenance",
    "acceptance_status",
    "rejection_reason",
}

DATASET_REQUIRED = {
    "dataset_name",
    "source_name",
    "source_url",
    "source_version",
    "retrieval_date",
    "license_status",
    "label_methodology",
    "raw_sample_count",
    "accepted_sample_count",
    "duplicate_count",
    "cross_source_duplicate_count",
    "label_conflict_count",
    "dataset_digest",
}


@pytest.fixture(scope="module")
def manifest() -> dict:
    assert MANIFEST.is_file(), f"missing manifest: {MANIFEST}"
    return json.loads(MANIFEST.read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def record() -> dict:
    assert RECORD.is_file(), f"missing record: {RECORD}"
    return json.loads(RECORD.read_text(encoding="utf-8"))


def test_manifest_dataset_level_fields(manifest: dict) -> None:
    missing = DATASET_REQUIRED - set(manifest)
    assert not missing, f"manifest missing dataset fields: {sorted(missing)}"


def test_manifest_sample_entries_have_required_fields(manifest: dict) -> None:
    samples = manifest["samples"]
    assert samples, "manifest contains no sample entries"
    for s in samples:
        missing = SAMPLE_REQUIRED - set(s)
        assert not missing, f"{s.get('sha256')}: missing {sorted(missing)}"
        assert s["acceptance_status"] == "accepted"
        assert s["rejection_reason"] is None
        assert s["declared_type"] == "powershell"
        assert s["sha256"] and len(s["sha256"]) == 64
        # no raw script content may leak into the manifest
        assert "content" not in s and "source_name" in s


def test_license_status_is_recorded_not_invented(manifest: dict, record: dict) -> None:
    assert manifest["license_status"] == "LICENSE_REVIEW_REQUIRED"
    assert "no LICENSE file" in manifest["license_finding"]
    accepted = [c for c in record["candidates"] if c["acceptance_status"].startswith("accepted")]
    assert accepted, "no accepted candidate in the record"
    for c in accepted:
        assert c["license_review_status"] == "LICENSE_REVIEW_REQUIRED"
        # an absent license is recorded as null + evidence, never as permission
        assert c["source_license"] is None
        assert c["source_license_evidence"]
        assert "404" in c["source_license_evidence"] or "null" in c["source_license_evidence"]
    # every candidate carries an explicit license status
    for c in record["candidates"]:
        assert c["license_review_status"] in {
            "LICENSE_REVIEW_REQUIRED",
            "LICENSE_REVIEW_COMPLETED",
        }
        assert c["source_license_evidence"]


def test_label_definitions_recorded_verbatim(manifest: dict, record: dict) -> None:
    # the manifest must preserve the source's own terminology + its limitation
    assert "source-defined directory categories" in manifest["label_methodology"]
    assert "NOT upgraded to ground truth" in manifest["label_methodology"]
    mpsd = next(
        (c for c in record["candidates"] if c["source_name"].startswith("MPSD")), None
    )
    assert mpsd is not None, "MPSD candidate missing from record"
    assert "The samples in it are benign." in mpsd["label_definition_benign"]
    assert "The samples are malicious." in mpsd["label_definition_malicious"]
    assert mpsd["benign_count"] and mpsd["malicious_count"]


def test_sha256_reproducibility_static_recompute(manifest: dict) -> None:
    """Recompute SHA-256 from raw bytes for a bounded sample of entries."""
    if not EXTRACT_ROOT.is_dir():
        pytest.skip("external PowerShell sample corpus is not mounted")
    checked = 0
    for s in manifest["samples"][:25]:
        base = EXTRACT_ROOT / (
            "benign" if s["declared_label"] == "benign" else "malicious"
        )
        path = base / s["original_filename"]
        if not path.is_file():
            continue
        data = path.read_bytes()  # raw bytes, never executed
        assert data, f"empty raw sample: {path}"
        assert hashlib.sha256(data).hexdigest() == s["sha256"], path
        checked += 1
    assert checked >= 5, f"only {checked} samples could be re-verified"


def test_manifest_digest_is_deterministic(manifest: dict) -> None:
    lines = sorted(f"{s['declared_label']}:{s['sha256']}" for s in manifest["samples"])
    recomputed = hashlib.sha256(("\n".join(lines) + "\n").encode()).hexdigest()
    assert recomputed == manifest["dataset_digest"]
    hashes = [s["sha256"] for s in manifest["samples"]]
    assert hashes == sorted(hashes), "manifest sample ordering is not deterministic"
    labels = [s["sha256"] for s in manifest["samples"]]
    assert len(labels) == len(set(labels)), "duplicate sha256 retained as accepted"


def test_accounting_is_exact_partition(manifest: dict) -> None:
    """The disposition buckets must sum exactly to the raw sample count."""
    part = manifest["partition"]
    buckets = {
        k: v for k, v in part.items() if k != "total"
    }
    assert sum(buckets.values()) == part["total"] == manifest["raw_sample_count"]
    assert part["accepted"] == manifest["accepted_sample_count"]
    assert manifest["benign_count"] + manifest["malicious_count"] == part["accepted"]
    # precedence order recorded, not implicit
    assert list(buckets) == [
        "invalid_sample",
        "cross_source_duplicate",
        "cross_source_label_conflict",
        "label_conflict",
        "duplicate_within_source",
        "type_mismatch",
        "accepted",
    ]
    # the manifest must not claim to be a balanced two-class set
    assert manifest["malicious_count"] < manifest["benign_count"]
    assert "must not be read as a balanced dataset" in manifest["class_note"]


def test_report_and_json_agree(record: dict) -> None:
    import re

    assert REPORT.is_file(), f"missing report: {REPORT}"
    text = REPORT.read_text(encoding="utf-8")

    def shown(n: int) -> bool:
        """Accept either plain or thousands-separated rendering."""
        return str(n) in text or f"{n:,}" in text

    acc = record["acquisition"]
    dedup = record["deduplication"]
    val = record["validation"]
    assert shown(acc["raw_sample_count"])
    assert shown(dedup["accepted_sample_count"])
    assert shown(dedup["raw_overlap_count"])
    assert shown(val["powershell_confirmed_count"])
    assert record["benign_count"] is not None and shown(record["benign_count"])
    assert record["malicious_count"] is not None and shown(record["malicious_count"])
    assert record["final_decision"] in text
    assert "LICENSE_REVIEW_REQUIRED" in text
    assert record["independence_assessment"]["result"] in text
    assert record["deduplication"]["dataset_digest"] in text
    assert acc["locally_calculated_sha256"] in text
    # no fabricated model-performance claim
    banned = [
        r"accuracy\s*(of|:|=)\s*\d",
        r"\bF1\s*(of|:|=)\s*\d",
        r"\bAUC\s*(of|:|=)\s*\d",
        r"improved\s+accuracy",
    ]
    for pat in banned:
        assert re.search(pat, text, re.I) is None, f"report overclaims: {pat}"


def test_existing_candidate_unchanged() -> None:
    if not (ROOT / "experiments" / "exp-009-script-model" / "powershell_candidate_v0.1.0.sidecar.json").is_file():
        pytest.skip("experiment artifacts not present in clean checkout")
    prov = json.loads(
        (ROOT / "experiments" / "exp-009-script-model" / "provenance.json").read_text(
            encoding="utf-8"
        )
    )
    assert prov["schema_id"] == "26869606c400d673"
    assert prov["n_features"] == 55
    assert prov["activated"] is False

    sidecar = json.loads(
        (
            ROOT / "experiments" / "exp-009-script-model" / "powershell_candidate_v0.1.0.sidecar.json"
        ).read_text(encoding="utf-8")
    )
    assert sidecar["version"] == "0.1.0"
    assert sidecar["is_active"] is True
    assert sidecar["schema_id"] == "26869606c400d673"
    assert sidecar["feature_count"] == 55
    assert sidecar["supported_script_types"] == ["powershell"]

    # the baseline license gap must still be recorded, not assumed away
    foundation = json.loads(
        (ROOT / "experiments" / "script_ml_foundation.json").read_text(encoding="utf-8")
    )
    license_text = foundation["dataset"]["license"]
    assert "no license file is declared" in license_text
    assert "all rights reserved" in license_text
    assert foundation["dataset"]["digest"] == (
        "1faaea0e93851f98f74a27e9d64430e1db1da80bd6c56b58c5ffbe7ae12f9fa0"
    )
    # exp-009 provenance must still carry no license key (unchanged baseline)
    assert "dataset_license" not in prov


def test_no_raw_scripts_tracked_in_git() -> None:
    out_lines = _tracked(ROOT, "experiments", "docs", "datasets", "scripts")
    tracked = [ln for ln in out_lines if ln.lower().endswith(".ps1")]
    # These four PowerShell files are collection/verification tooling, not
    # downloaded dataset samples. Keep the allowlist exact so any newly tracked
    # raw script still fails this licensing/privacy guard.
    allowed_tools = {
        "experiments/msi_candidate/real_world_dataset/collect_benign_authenticode.ps1",
        "experiments/msi_candidate/real_world_dataset/collect_external_authenticode.ps1",
        "experiments/msi_candidate/real_world_dataset/collect_malicious_authenticode.ps1",
        "experiments/msi_candidate/v0.3.0/scripts/collect_local_benign_authenticode.ps1",
    }
    assert set(tracked) == allowed_tools, (
        f"unexpected raw PowerShell scripts tracked in git: {sorted(set(tracked) - allowed_tools)}"
    )
    # the supplemental manifest must exist as a repo-side JSON record, and the
    # raw samples themselves must live outside the repository
    assert MANIFEST.is_file(), "supplemental manifest was not created"
    assert MANIFEST.suffix == ".json"
    assert not any(
        ln.lower().endswith((".parquet", ".tar", ".gz", ".zip"))
        for ln in out_lines
    ), "a raw/binary dataset artifact is tracked in git"
