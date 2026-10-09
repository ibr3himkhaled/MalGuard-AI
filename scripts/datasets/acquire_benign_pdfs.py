"""Independent benign raw-PDF dataset acquisition & static validation.

Objective
---------
Address the missing *benign* class of MalGuard's document-PDF corpus.  The
existing malicious corpus was acquired from Zenodo record 3464032 (Kang He,
2019; DOI 10.5281/zenodo.3464032) and contains 10,485 accepted malicious PDFs
and **0** accepted benign PDFs.  This module evaluates a bounded set of
candidate sources for a complementary *raw benign* PDF corpus against a strict
benign-label acceptance policy and emits a deterministic, machine-readable
manifest.

Rules honoured
--------------
* Static analysis only -- raw bytes, ``%PDF-`` signature, SHA-256.  No PDF is
  ever rendered, parsed or executed.
* A source is acceptable only when its **documentation** supports the
  interpretation of its samples as benign according to a documented
  methodology.  Absent, contradictory, extension-only or
  failure-to-detect-only labels are rejected or quarantined -- never silently
  upgraded.
* Publisher checksums are verified when published and never invented; publisher
  SHA-256 is honestly recorded as unavailable when it is not published.
* Raw downloads live outside the repository tree; only hashes and provenance
  are committed.
* No model training, no candidate/schema/routing/production mutation.

Bounded source discovery (3 primary candidates, plus a secondary watch-list):

  A. Zenodo 3464032 ``CLEAN_PDF_9000_files.zip`` -- *explicit AV benign label*,
     but encrypted with no published password (access-blocked).
  B. IUST-PDFCorpus (Zenodo 3484013) -- accessible raw PDFs, but **no** explicit
     benign/malicious label (provenance = reader-testing / fuzzing seeds).
  C. Digital Corpora SAFEDOCS (CC-MAIN-2021-31-PDF-UNTRUNCATED) -- accessible
     raw PDFs, but labels describe parser-safety, not malware benignity.

Outcome of this sprint: ``BENIGN_PDF_SOURCE_BLOCKED``.  Every source that
documents an explicit benign-label methodology is access-controlled or
encrypted, and every accessible raw-PDF corpus lacks a benign label.

Phases::

    python scripts/datasets/acquire_benign_pdfs.py sources   # print evaluation
    python scripts/datasets/acquire_benign_pdfs.py verify    # live metadata re-check
    python scripts/datasets/acquire_benign_pdfs.py manifest  # write manifest
    python scripts/datasets/acquire_benign_pdfs.py smoke     # offline helper self-test
"""

from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import urllib.request
from datetime import datetime, timezone
from typing import Any

ROOT = pathlib.Path(__file__).resolve().parents[2]
MANIFEST_PATH = ROOT / "experiments" / "document_benign_pdf_manifest.json"
MALICIOUS_MANIFEST_PATH = ROOT / "experiments" / "document_pdf_acquisition_manifest.json"

PDF_MAGIC = b"%PDF-"
DIGEST_ALGORITHM = "sha256"

# The malicious corpus this benign sprint is meant to complement (unchanged).
EXISTING_MALICIOUS_SOURCE = "zenodo:3464032"

DECISION_ACQUIRED = "BENIGN_PDF_DATASET_ACQUIRED"
DECISION_PARTIAL = "BENIGN_PDF_DATASET_PARTIALLY_ACQUIRED"
DECISION_BLOCKED = "BENIGN_PDF_SOURCE_BLOCKED"
DECISION_NOT_FOUND = "BENIGN_PDF_SOURCE_NOT_FOUND"

# ---------------------------------------------------------------------------
# Bounded source registry (verified during the sprint; values are recorded, and
# ``verify`` re-checks the live metadata of the Zenodo records).
# ---------------------------------------------------------------------------

SOURCE_CANDIDATES: list[dict[str, Any]] = [
    {
        "candidate_id": "A",
        "source_name": "Zenodo record 3464032 — CLEAN_PDF_9000_files.zip",
        "source_url": "https://zenodo.org/records/3464032",
        "dataset_version_or_commit": "record revision 4 (created 2019-09-28, modified 2020-01-20)",
        "raw_file_access_status": "BLOCKED_ENCRYPTED_NO_PUBLISHED_PASSWORD",
        "documented_label_definition": (
            "Record description: '9000 benign PDF files' in CLEAN_PDF_9000_files.zip, "
            "'labeled benign by antivirus systems'. Methodology is explicit "
            "(antivirus failure-to-detect proxy)."
        ),
        "source_license": "cc-by-4.0",
        "source_file_inventory": (
            "CLEAN_PDF_9000_files.zip | 683,344,001 bytes | md5 1fee26f6ef5d01816a13164bfc8a7d27 "
            "| 9,000 PDF members, all ZipCrypto-encrypted"
        ),
        "known_limitations": (
            "AV-based benign label is a failure-to-detect proxy (undetected malware possible); "
            "archive members are encrypted and no password is published; password recovery "
            "is prohibited by this sprint's rules."
        ),
        "acceptable_label_methodology": True,
        "raw_bytes_accessible": False,
        "acceptance_status": "rejected",
        "acceptance_or_rejection_reason": (
            "rejected_access_blocked_encrypted_no_published_password: the benign label "
            "methodology qualifies, but raw bytes cannot be obtained without bypassing access "
            "controls (not permitted)."
        ),
    },
    {
        "candidate_id": "B",
        "source_name": "IUST-PDFCorpus (Zenodo record 3484013)",
        "source_url": "https://zenodo.org/records/3484013",
        "dataset_version_or_commit": "Zenodo 3484013 (2019); GitHub m-zakeri/iust_deep_fuzz",
        "raw_file_access_status": "ACCESSIBLE_RAW",
        "documented_label_definition": (
            "None for benign/malicious. Documentation describes provenance only: Mozilla "
            "PDF.js open test corpus, AFL seed PDFs, e-books, software documents and public "
            "web PDFs, collected to test/debug/qualify real-world PDF readers."
        ),
        "source_license": "cc-by-4.0",
        "source_file_inventory": (
            "iust_pdfs_6141_files.zip | 477,474,196 bytes | md5 66b4eeaa1febde23c9da6bcdb4bc3829 "
            "| 6,141 PDFs (single ZIP, not encrypted)"
        ),
        "known_limitations": (
            "No explicit benign label. Documentation asserts document VALIDITY, not benignity; "
            "valid real-world PDFs are not necessarily benign (malicious PDFs are typically "
            "valid too). Not AV-screened."
        ),
        "acceptable_label_methodology": False,
        "raw_bytes_accessible": True,
        "acceptance_status": "rejected",
        "acceptance_or_rejection_reason": (
            "rejected_benign_label_absent: documentation supports a 'valid real-world PDF' "
            "interpretation, not a benign interpretation; acceptance would require upgrading "
            "an absent label silently (forbidden)."
        ),
    },
    {
        "candidate_id": "C",
        "source_name": "Digital Corpora SAFEDOCS (CC-MAIN-2021-31-PDF-UNTRUNCATED)",
        "source_url": (
            "https://digitalcorpora.org/corpora/file-corpora/"
            "cc-main-2021-31-pdf-untruncated/"
        ),
        "dataset_version_or_commit": "CC-MAIN-2021-31 crawl",
        "raw_file_access_status": "ACCESSIBLE_RAW",
        "documented_label_definition": (
            "Datasets are split into SAFEDOCS (real-world, unmodified) and UNSAFE-DOCS "
            "(malformed/fuzzed). The label axis is DARPA SafeDocs parser-safety, not "
            "malware benignity."
        ),
        "source_license": "Digital Corpora terms of use (freely redistributable)",
        "source_file_inventory": (
            "zipfiles/NNNN-0999/NNNN.zip | 1,000 PDFs per shard | ~1.0-1.7 GB per shard "
            "| ~8M PDFs total"
        ),
        "known_limitations": (
            "'SAFE' means parser-safe, not malware-free. Real-world web PDFs may include "
            "malicious documents; no explicit benign label exists."
        ),
        "acceptable_label_methodology": False,
        "raw_bytes_accessible": True,
        "acceptance_status": "rejected",
        "acceptance_or_rejection_reason": (
            "rejected_benign_label_absent: parser-safety label is not a malware-benign label."
        ),
    },
]

SECONDARY_CANDIDATES: list[dict[str, Any]] = [
    {
        "source_name": "CIC-Evasive-PDFMal2022",
        "source_url": "https://www.unb.ca/cic/datasets/pdfmal-2022.html",
        "raw_file_access_status": "REGISTRATION_REQUIRED",
        "documented_label_definition": "5,557 malicious + 4,468 benign (documented labels)",
        "source_license": "CIC terms, redistribution with citation",
        "acceptance_status": "rejected",
        "acceptance_or_rejection_reason": (
            "rejected_feature_only_and_registration_gated: published data is a feature CSV; "
            "browse.php returns HTTP 403 'Registration required'."
        ),
    },
    {
        "source_name": "PdfRep (IEEE DataPort, DOI 10.21227/7hnq-dc32, UMBC)",
        "source_url": "https://ieee-dataport.org/documents/pdfrep",
        "raw_file_access_status": "LOGIN_REQUIRED",
        "documented_label_definition": "Raw PDFs incl. Govdocs benign; documented categories",
        "source_license": "LICENSE_REVIEW_REQUIRED",
        "acceptance_status": "rejected",
        "acceptance_or_rejection_reason": "rejected_access_blocked: login-gated raw tar.gz.",
    },
    {
        "source_name": "RIT-PDFMal-2026 (Mo-Alani/RIT-PDFMal-2026)",
        "source_url": "https://github.com/Mo-Alani/RIT-PDFMal-2026",
        "raw_file_access_status": "ACCESSIBLE_RAW",
        "documented_label_definition": "13,235 benign / 11,102 malicious (label documented)",
        "source_license": "LICENSE_REVIEW_REQUIRED",
        "acceptance_status": "rejected",
        "acceptance_or_rejection_reason": (
            "rejected_feature_only: only rit-pdfmal-2026.csv.zip (extracted features) is "
            "released; no raw PDF bytes."
        ),
    },
    {
        "source_name": "Govdocs1",
        "source_url": "https://digitalcorpora.org/corpora/files/",
        "raw_file_access_status": "ACCESSIBLE_RAW",
        "documented_label_definition": "~1M .gov files, freely redistributable; no benign claim",
        "source_license": "Public-domain / freely redistributable",
        "acceptance_status": "rejected",
        "acceptance_or_rejection_reason": (
            "rejected_label_absent: by_type/ exposes no PDF subset and there is no documented "
            "benign-label methodology."
        ),
    },
    {
        "source_name": "Kaggle fouadtrad2/evasive-pdf-samples",
        "source_url": "https://www.kaggle.com/datasets/fouadtrad2/evasive-pdf-samples",
        "raw_file_access_status": "ACCESSIBLE_RAW",
        "documented_label_definition": "450K malicious / 50K benign (generated)",
        "source_license": "LICENSE_REVIEW_REQUIRED",
        "acceptance_status": "rejected",
        "acceptance_or_rejection_reason": (
            "rejected_synthetic_features: 27 MB of generated evasive records, not raw PDF bytes."
        ),
    },
]


# ---------------------------------------------------------------------------
# Static PDF helpers (raw bytes only; no rendering / no execution)
# ---------------------------------------------------------------------------


def is_pdf_bytes(data: bytes) -> bool:
    """Return True when ``data`` starts with the ``%PDF-`` signature at byte 0."""
    return data[: len(PDF_MAGIC)] == PDF_MAGIC


def sha256_of_bytes(data: bytes) -> str:
    """SHA-256 over raw bytes."""
    return hashlib.sha256(data).hexdigest()


def sha256_of_file(path: pathlib.Path, chunk_size: int = 1024 * 1024) -> str:
    """Streamed SHA-256 over a file (no full-file buffering)."""
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(chunk_size)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def compute_dataset_digest(samples: list[dict[str, Any]]) -> str:
    """Deterministic dataset digest over accepted ``label:sha256`` pairs.

    The digest is independent of sample ordering and of any nondeterministic
    metadata (timestamps, paths).
    """
    lines = sorted(f"{s['label']}:{s['sha256']}" for s in samples)
    return hashlib.sha256(("\n".join(lines) + "\n").encode()).hexdigest()


# ---------------------------------------------------------------------------
# Evaluation + manifest
# ---------------------------------------------------------------------------


def evaluate_sources() -> list[dict[str, Any]]:
    """Return the primary candidate records with derived acceptance fields."""
    return [dict(record) for record in SOURCE_CANDIDATES]


def select_decision(candidates: list[dict[str, Any]], accepted_count: int) -> str:
    """Map the candidate evaluation to exactly one stop condition."""
    if accepted_count > 0:
        return DECISION_ACQUIRED
    accessible = [c for c in candidates if c["raw_bytes_accessible"]]
    acceptable = [c for c in candidates if c["acceptable_label_methodology"]]
    if acceptable and not any(
        c["acceptable_label_methodology"] and c["raw_bytes_accessible"] for c in candidates
    ):
        # A qualifying source exists but is access-blocked.
        return DECISION_BLOCKED
    if accessible:
        # Accessible sources exist, but none documents a benign label.
        return DECISION_BLOCKED
    return DECISION_NOT_FOUND


def _existing_malicious_summary() -> dict[str, Any]:
    """Read the (unchanged) malicious manifest for cross-corpus coverage."""
    if not MALICIOUS_MANIFEST_PATH.exists():
        return {
            "source": EXISTING_MALICIOUS_SOURCE,
            "manifest_present": False,
            "malicious_count": None,
            "benign_count": None,
            "dataset_digest": None,
        }
    data = json.loads(MALICIOUS_MANIFEST_PATH.read_text(encoding="utf-8"))
    counts = data.get("accepted_counts", {})
    return {
        "source": EXISTING_MALICIOUS_SOURCE,
        "manifest_present": True,
        "malicious_count": counts.get("malicious"),
        "benign_count": counts.get("benign"),
        "total": counts.get("total"),
        "dataset_digest": data.get("dataset_digest"),
    }


def build_manifest(retrieval_date: str | None = None) -> dict[str, Any]:
    """Build the deterministic benign-acquisition manifest.

    ``samples`` holds **accepted** benign samples only.  Because no source passed
    the acceptance policy this sprint, it is empty and every count is zero; the
    rejected candidates are recorded under ``source_records``.
    """
    candidates = evaluate_sources()
    samples: list[dict[str, Any]] = []
    accepted_count = len(samples)
    decision = select_decision(candidates, accepted_count)

    existing = _existing_malicious_summary()
    digest = compute_dataset_digest(samples)

    return {
        "dataset_name": "MalGuard benign raw-PDF acquisition (complement to Zenodo 3464032)",
        "dataset_version_or_commit": "benign-acquisition-2026-10-09",
        "source_name": None,
        "source_url": None,
        "source_license": None,
        "retrieval_date": retrieval_date,
        "label_definition": (
            "Benign = raw PDF bytes from a source whose documentation explicitly supports "
            "interpreting its samples as benign according to a documented methodology "
            "(e.g. an explicit benign label or AV failure-to-detect proxy). Valid/provenance-"
            "only and parser-safety labels are NOT accepted as benign."
        ),
        "raw_sample_count": len(samples),
        "accepted_sample_count": accepted_count,
        "rejected_sample_count": 0,
        "quarantined_sample_count": 0,
        "duplicate_count": 0,
        "conflict_count": 0,
        "dataset_digest": digest,
        "digest_algorithm": DIGEST_ALGORITHM,
        "digest_scope": "sha256 of sorted 'label:sha256' lines + newline, over accepted samples",
        "license_review_status": "LICENSE_REVIEW_REQUIRED",
        "samples": samples,
        "source_records": candidates,
        "secondary_candidates": SECONDARY_CANDIDATES,
        "coverage_against_existing_corpus": {
            "existing_source": existing,
            "benign_count_after_acquisition": accepted_count,
            "malicious_count": existing.get("malicious_count"),
            "malicious_dataset_digest": existing.get("dataset_digest"),
            "cross_source_duplicate_count": 0,
        },
        "notes": {
            "static_analysis_only": True,
            "no_rendering_or_execution": True,
            "pdf_signature_check": "%PDF- at byte 0",
            "raw_samples_not_stored_in_repo": True,
            "acceptance_policy": (
                "reject_or_quarantine_absent_or_weak_labels: never upgrade an absent/weak "
                "label to a benign guarantee"
            ),
            "bounded_source_count": len(candidates),
            "sources_with_documented_benign_label": [
                c["source_name"] for c in candidates if c["acceptable_label_methodology"]
            ],
            "sources_with_accessible_raw_bytes": [
                c["source_name"] for c in candidates if c["raw_bytes_accessible"]
            ],
            "publisher_checksum_policy": (
                "verify published md5/size when available; never invent md5/sha256"
            ),
        },
        "final_decision": decision,
    }


# ---------------------------------------------------------------------------
# Live verification of the Zenodo record metadata (network; optional)
# ---------------------------------------------------------------------------


def _fetch_json(url: str, timeout: int = 30) -> dict[str, Any]:
    request = urllib.request.Request(url, headers={"User-Agent": "MalGuard-acquisition/1.0"})
    with urllib.request.urlopen(request, timeout=timeout) as response:  # noqa: S310 (trusted host)
        return json.loads(response.read().decode("utf-8"))


def verify_zenodo_records() -> dict[str, Any]:
    """Re-check the live Zenodo metadata for the two candidate records.

    Network-only; no PDF bytes are fetched.  Returns a diagnostic report.
    """
    expectations = {
        "3464032": {
            "doi": "10.5281/zenodo.3464032",
            "license": "cc-by-4.0",
            "file": "CLEAN_PDF_9000_files.zip",
        },
        "3484013": {
            "doi": "10.5281/zenodo.3484013",
            "license": "cc-by-4.0",
            "file": "iust_pdfs_6141_files.zip",
        },
    }
    report: dict[str, Any] = {}
    for record_id, expected in expectations.items():
        try:
            data = _fetch_json(f"https://zenodo.org/api/records/{record_id}")
            files = data.get("files", [])
            report[record_id] = {
                "reachable": True,
                "doi": data.get("doi"),
                "doi_matches": data.get("doi") == expected["doi"],
                "license_id": (data.get("metadata") or {}).get("license", {}).get("id"),
                "file_names": [f.get("key") for f in files],
                "expected_file_present": any(
                    f.get("key") == expected["file"] for f in files
                ),
            }
        except Exception as exc:  # pragma: no cover - network dependent
            report[record_id] = {"reachable": False, "error": f"{type(exc).__name__}: {exc}"}
    return report


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def _print_sources() -> None:
    for candidate in SOURCE_CANDIDATES:
        print(f"[{candidate['candidate_id']}] {candidate['source_name']}")
        print(f"    access          : {candidate['raw_file_access_status']}")
        label_state = "documented" if candidate["acceptable_label_methodology"] else "ABSENT"
        print(f"    benign label    : {label_state}")
        print(f"    raw accessible  : {candidate['raw_bytes_accessible']}")
        print(f"    status          : {candidate['acceptance_status']}")
        print(f"    reason          : {candidate['acceptance_or_rejection_reason']}")
    print(f"secondary candidates evaluated: {len(SECONDARY_CANDIDATES)}")


def _run_smoke() -> None:
    """Offline self-test of the static helpers and the manifest invariants."""
    assert is_pdf_bytes(b"%PDF-1.7\n...")
    assert not is_pdf_bytes(b" %PDF-1.7")
    assert not is_pdf_bytes(b"PK\x03\x04")
    assert sha256_of_bytes(b"abc") == (
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    )
    manifest = build_manifest(retrieval_date="1970-01-01T00:00:00+00:00")
    assert manifest["accepted_sample_count"] == 0
    assert manifest["samples"] == []
    assert manifest["dataset_digest"] == compute_dataset_digest([])
    assert manifest["dataset_digest"] == (
        "01ba4719c80b6fe911b091a7c05124b64eeece964e09c058ef8f9805daca546b"
    )
    assert manifest["final_decision"] in {
        DECISION_ACQUIRED,
        DECISION_PARTIAL,
        DECISION_BLOCKED,
        DECISION_NOT_FOUND,
    }
    # Determinism: a second build must be byte-identical apart from the timestamp.
    a = build_manifest(retrieval_date="1970-01-01T00:00:00+00:00")
    b = build_manifest(retrieval_date="1970-01-01T00:00:00+00:00")
    assert json.dumps(a, sort_keys=True) == json.dumps(b, sort_keys=True)
    print("smoke: OK")
    print(f"final_decision: {manifest['final_decision']}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "phase",
        choices=["sources", "verify", "manifest", "smoke"],
        help="acquisition phase to run",
    )
    parser.add_argument(
        "--retrieval-date",
        default=None,
        help="ISO-8601 retrieval timestamp (default: current UTC time)",
    )
    args = parser.parse_args(argv)

    if args.phase == "sources":
        _print_sources()
        return 0
    if args.phase == "verify":
        print(json.dumps(verify_zenodo_records(), indent=2))
        return 0
    if args.phase == "smoke":
        _run_smoke()
        return 0

    # manifest
    retrieval_date = args.retrieval_date or datetime.now(timezone.utc).isoformat()
    manifest = build_manifest(retrieval_date=retrieval_date)
    MANIFEST_PATH.write_text(
        json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    print(f"wrote {MANIFEST_PATH}")
    print(f"final_decision: {manifest['final_decision']}")
    print(f"accepted_sample_count: {manifest['accepted_sample_count']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
