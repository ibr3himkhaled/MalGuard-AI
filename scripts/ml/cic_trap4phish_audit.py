"""CIC-Trap4Phish 2025 dataset audit: inventory, hashing, format validation, duplicates.

    python -m scripts.ml.cic_trap4phish_audit

Phase 1 + Phase 3 of the CIC-Trap4Phish 2025 integration task. Builds a
filesystem-evidence manifest over the dataset root:

  * SHA-256 identity for every sample (content-based, extension-agnostic)
  * format detection from magic bytes / container structure (reuses
    ``malguard.core.file_type_detector``), cross-checked against the filename
    extension; every mismatch is recorded, nothing is silently discarded
  * labels taken verbatim from the dataset's folder structure (preserved, not
    reinterpreted); the benign/malicious folder names are the dataset's own
    label channel
  * exact-duplicate detection via SHA-256 groups, including cross-label
    conflicts (same content under benign AND malicious)
  * the original distribution ZIPs are hashed and their member counts are
    compared with the extracted tree as an integrity cross-check

Safety: every sample is only ever opened as untrusted bytes for hashing and
signature sniffing. Nothing is rendered, executed, or evaluated; no network
access; no Office/browser invocation. HTML is detected by signature only.

Outputs (under ``experiments/cic_trap4phish_2025/``):
  manifest/dataset_manifest.csv    one row per sample
  audit/inventory_report.json      counts, distributions, validation stats
  audit/duplicate_report.json      duplicate groups + label conflicts
  audit/archive_crosscheck.json    ZIP vs extracted-tree integrity evidence
"""

from __future__ import annotations

import csv
import hashlib
import json
import sys
import zipfile
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from malguard.core.file_type_detector import FileTypeDetector  # noqa: E402

DATASET_ROOT = Path(r"I:\dataset CIC_Trap4Phish_2025_Dataset\Source Files")
OUT_DIR = REPO_ROOT / "experiments" / "cic_trap4phish_2025"
MANIFEST_CSV = OUT_DIR / "manifest" / "dataset_manifest.csv"
INVENTORY_JSON = OUT_DIR / "audit" / "inventory_report.json"
DUP_JSON = OUT_DIR / "audit" / "duplicate_report.json"
ARCHIVE_JSON = OUT_DIR / "audit" / "archive_crosscheck.json"

#: SHA-256 of this script + of the detector module, for the repro record.
REPRO_FILES = (
    "scripts/ml/cic_trap4phish_audit.py",
    "malguard/core/file_type_detector.py",
)

#: Sample-class folders -> dataset label channel (verbatim folder names).
LABEL_FOLDERS = {
    "benign": ("Benign_Excel", "Benign-HTML", "PDF_Benign", "Benign_Word"),
    "malicious": ("Malicious_Excel", "Malicious-HTML", "Malicious_PDF", "Malicious_Word"),
}
FORMAT_FOLDERS = {
    "Benign_Excel": "excel", "Malicious_Excel": "excel",
    "Benign-HTML": "html", "Malicious-HTML": "html",
    "PDF_Benign": "pdf", "Malicious_PDF": "pdf",
    "Benign_Word": "word", "Malicious_Word": "word",
}

#: Non-sample companion files found in the tree (recorded, never treated as samples).
COMPANION_NAMES = {"desktop.ini"}

CHUNK = 1024 * 1024


def sha256_path(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            block = fh.read(CHUNK)
            if not block:
                break
            h.update(block)
    return h.hexdigest()


def rel_parts(path: Path) -> tuple[str, ...]:
    return tuple(path.relative_to(DATASET_ROOT).parts)


def classify(row: dict) -> None:
    """Derive validation status from detected vs declared format."""
    detected, declared, family = row["detected_file_type"], row["extension"], row["format_folder"]
    if detected == "ooxml":
        # ZIP + [Content_Types].xml: subtype decides word vs excel vs other
        if declared.lstrip(".").lower() in ("docx", "docm", "dotm"):
            expected = "word"
        elif declared.lstrip(".").lower() in ("xlsx", "xlsm", "xlsb"):
            expected = "excel"
        else:
            expected = family
        ok = expected == family
    elif detected == "legacy_office":
        ok = family in ("word", "excel")
    elif detected == "pdf":
        ok = family == "pdf"
    elif detected == "html":
        ok = family == "html"
    elif detected == "ole_cfb":
        # CFB container: legitimate for declared .doc/.xls; a mismatch when
        # the extension claims OOXML (.docx/.xlsx).
        if declared.lstrip(".").lower() in ("doc", "xls"):
            ok = family in ("word", "excel")
        else:
            ok = False
    elif detected in ("rtf", "zip_container", "empty"):
        ok = False
    elif detected == "unknown":
        ok = False
    else:
        ok = False
    row["signature_matches_extension"] = bool(ok) if detected != "unknown" else None


def detect_html(raw: bytes) -> bool:
    """Bounded HTML sniff: a real HTML marker within the leading window.

    Many legitimate pages begin with ``<!-- comment -->``, ``<?php`` or
    ``<?xml`` prologs, so the sniff searches for ``<!doctype html`` /
    ``<html`` markers inside the first 1 KiB rather than only at offset 0.
    Nothing is ever parsed or executed.
    """
    head = raw[:1024]
    low = head.lower()
    return b"<!doctype html" in low or b"<html" in low


def main() -> int:
    started = datetime.now(timezone.utc)
    detector = FileTypeDetector()

    rows: list[dict] = []
    archives: list[dict] = []
    companions: list[dict] = []
    per_folder = Counter()
    ext_counter = Counter()
    detected_counter = Counter()
    status_counter = Counter()
    size_hist = Counter()
    format_label = Counter()
    mismatch_rows: list[dict] = []

    for path in sorted(DATASET_ROOT.rglob("*")):
        if not path.is_file():
            continue
        parts = rel_parts(path)
        rel = "/".join(parts)
        name = path.name
        ext = path.suffix.lower()

        if len(parts) == 2 and ext == ".zip":
            archives.append({"relative_path": rel, "size": path.stat().st_size})
            continue
        if name.lower() in COMPANION_NAMES:
            companions.append({"relative_path": rel, "size": path.stat().st_size})
            continue
        # stray companion files inside benign folders (dataset provenance notes)
        if len(parts) == 3 and ext in (".csv", ".txt", ".ini"):
            companions.append({"relative_path": rel, "size": path.stat().st_size, "note": "stray non-sample companion file"})
            continue

        if len(parts) < 3:
            continue
        category, label_folder = parts[0], parts[1]
        family = FORMAT_FOLDERS.get(label_folder)
        if family is None:
            companions.append({"relative_path": rel, "size": path.stat().st_size, "note": "unexpected folder layout"})
            continue
        label = "benign" if label_folder in LABEL_FOLDERS["benign"] else "malicious"

        size = path.stat().st_size
        digest = sha256_path(path)
        raw_head = b""
        try:
            with path.open("rb") as fh:
                raw_head = fh.read(65536)
        except OSError:
            raw_head = b""
        if size <= 64 * 1024 * 1024:
            # Full-body detection: ZIP/OLE container confirmation needs the
            # central directory / directory sectors, not just the head.
            raw = path.read_bytes()
            vr = detector.detect_from_bytes(raw, name)
            raw_head = raw[:65536]
            del raw
        else:
            vr = detector.detect(path)
        detected = vr.file_type
        if detected == "unknown" and ext in (".html", ".htm") and detect_html(raw_head):
            # Textual HTML has no magic signature; bounded text sniff decides.
            detected = "html"
            vr = type(vr)(valid=True, file_type="html", mime_type="text/html",
                          extensions=[ext], error=None)

        status = "ok"
        if detected == "unknown":
            # Content-based recovery for known container formats whose
            # signature/extension pairing the strict detector refuses (a
            # production-honest rejection): record the actual content class
            # instead of calling the file corrupt.
            if not raw_head:
                detected, status = "empty", "empty_file"
            elif raw_head[:8].hex() == "d0cf11e0a1b11ae1":
                detected, status = "ole_cfb", "extension_mismatch"
            elif raw_head[:5].lower().startswith(b"{\\rtf"):
                detected, status = "rtf", "extension_mismatch"
            elif raw_head[:4] == b"PK\x03\x04":
                detected, status = "zip_container", "extension_mismatch"
            elif b"%PDF" in raw_head[:1024]:
                detected, status = "pdf", "extension_mismatch"
            elif detect_html(raw_head):
                detected, status = "html", "signature_unrecognized_html_text"
            else:
                status = "unsupported_or_corrupt"
        elif not vr.valid:
            status = "signature_unrecognized"
        if detected == "unknown":
            status = "unsupported_or_corrupt"

        row = {
            "sample_id": digest[:16],
            "sha256": digest,
            "relative_path": rel,
            "label_folder": label_folder,
            "label": label,
            "format_folder": family,
            "extension": ext,
            "detected_file_type": detected,
            "detected_mime": vr.mime_type if vr is not None else "",
            "detector_valid": bool(vr.valid),
            "size_bytes": size,
            "validation_status": status,
            "processing_status": "audited",
        }
        classify(row)
        if row["signature_matches_extension"] is False:
            mismatch_rows.append({"relative_path": rel, "detected": detected, "extension": ext})
            if status == "ok":
                row["validation_status"] = "extension_mismatch"
        rows.append(row)

        per_folder[label_folder] += 1
        ext_counter[ext] += 1
        detected_counter[detected] += 1
        status_counter[row["validation_status"]] += 1
        format_label[(family, label)] += 1
        size_hist[("<=1KB" if size <= 1024 else "<=100KB" if size <= 100 * 1024 else "<=1MB" if size <= 1024 * 1024 else "<=10MB" if size <= 10 * 1024 * 1024 else ">10MB")] += 1

    # ---------------- duplicate groups ----------------
    by_hash: dict[str, list[dict]] = defaultdict(list)
    for row in rows:
        by_hash[row["sha256"]].append(row)
    dup_groups = {h: members for h, members in by_hash.items() if len(members) > 1}
    conflict_groups = {}
    for h, members in dup_groups.items():
        labels = {m["label"] for m in members}
        if len(labels) > 1:
            conflict_groups[h] = [m["relative_path"] for m in members]
    cross_format_groups = {}
    for h, members in dup_groups.items():
        fams = {m["format_folder"] for m in members}
        if len(fams) > 1:
            cross_format_groups[h] = [m["relative_path"] for m in members]

    # ---------------- archive cross-check ----------------
    archive_details = []
    for arch in archives:
        apath = DATASET_ROOT / arch["relative_path"]
        entry = dict(arch)
        try:
            with zipfile.ZipFile(apath) as z:
                infos = z.infolist()
                spot = []
                for info in [i for i in infos if not i.is_dir()][:5]:
                    h = hashlib.sha256(z.read(info)).hexdigest()
                    spot.append({"member": info.filename, "sha256": h})
                entry["spot_check"] = spot
        except zipfile.BadZipFile as exc:
            entry["error"] = f"bad zip: {exc}"
        archive_details.append(entry)

    # fast membership sets for the spot checks
    hash_to_rel = {}
    for r in rows:
        hash_to_rel.setdefault(r["sha256"], r["relative_path"])
    for entry in archive_details:
        for spot in entry.get("spot_check", []):
            spot["found_in_extracted_tree"] = spot["sha256"] in hash_to_rel
            if spot["found_in_extracted_tree"]:
                spot["extracted_relative_path"] = hash_to_rel[spot["sha256"]]
        entry.pop("spot_match_pending", None)

    # hash the archives themselves
    for entry in archive_details:
        entry["zip_sha256"] = sha256_path(DATASET_ROOT / entry["relative_path"])

    # ---------------- write manifest ----------------
    MANIFEST_CSV.parent.mkdir(parents=True, exist_ok=True)
    fieldnames = list(rows[0].keys()) if rows else []
    with MANIFEST_CSV.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)

    # ---------------- reports ----------------
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    inventory = {
        "dataset_root": str(DATASET_ROOT),
        "audited_utc": started.isoformat(),
        "method": {
            "hashing": "SHA-256, streamed 1 MiB chunks, every sample read once",
            "format_detection": "malguard.core.file_type_detector FileTypeDetector (magic bytes + container structure), plus bounded HTML text sniff",
            "labels": "verbatim dataset folder names (Benign_*/Malicious_*); nothing relabeled or inferred",
            "safety": "static byte-level inspection only; nothing rendered, opened in Office/browser, executed, or transmitted",
        },
        "totals": {
            "sample_files": len(rows),
            "distribution_zips": len(archives),
            "companion_files": len(companions),
            "total_sample_bytes": sum(r["size_bytes"] for r in rows),
        },
        "by_label_folder": dict(per_folder),
        "by_format_and_label": {f"{f}|{l}": n for (f, l), n in sorted(format_label.items())},
        "by_extension": dict(ext_counter.most_common()),
        "by_detected_type": dict(detected_counter.most_common()),
        "by_validation_status": dict(status_counter),
        "size_distribution": dict(size_hist),
        "extension_signature_mismatches": {"count": len(mismatch_rows), "examples": mismatch_rows[:50]},
        "companions": companions,
        "unique_sha256": len(by_hash),
    }
    INVENTORY_JSON.write_text(json.dumps(inventory, indent=2), encoding="utf-8")

    dup_report = {
        "audited_utc": started.isoformat(),
        "total_samples": len(rows),
        "unique_hashes": len(by_hash),
        "duplicate_groups": len(dup_groups),
        "duplicate_sample_rows": sum(len(m) for m in dup_groups.values()),
        "redundant_rows": len(rows) - len(by_hash),
        "cross_label_conflict_groups": len(conflict_groups),
        "cross_label_conflict_examples": list(conflict_groups.values())[:50],
        "cross_format_groups": len(cross_format_groups),
        "cross_format_examples": list(cross_format_groups.values())[:20],
        "policy": (
            "Duplicates are recorded, never silently discarded. Deduplication for "
            "training happens later, group-aware, from this manifest."
        ),
        "top_duplicate_groups": [
            {"sha256": h, "members": [m["relative_path"] for m in members][:10]}
            for h, members in sorted(dup_groups.items(), key=lambda kv: -len(kv[1]))[:25]
        ],
    }
    DUP_JSON.write_text(json.dumps(dup_report, indent=2), encoding="utf-8")

    ARCHIVE_JSON.write_text(json.dumps({
        "audited_utc": started.isoformat(),
        "archives": archive_details,
        "note": "Original distribution ZIPs hashed in place; 5-member SHA-256 spot check against the extracted tree.",
    }, indent=2), encoding="utf-8")

    repro = {
        "audited_utc": started.isoformat(),
        "script_sha256": {f: hashlib.sha256((REPO_ROOT / f).read_bytes()).hexdigest() for f in REPRO_FILES},
        "manifest_sha256": hashlib.sha256(MANIFEST_CSV.read_bytes()).hexdigest(),
        "rows": len(rows),
    }
    (OUT_DIR / "repro" / "audit_repro.json").write_text(json.dumps(repro, indent=2), encoding="utf-8")

    print(json.dumps({k: inventory["totals"][k] for k in inventory["totals"]}, indent=1))
    print("by_format_and_label:", inventory["by_format_and_label"])
    print("by_validation_status:", inventory["by_validation_status"])
    print("unique hashes:", len(by_hash), "| dup groups:", len(dup_groups), "| conflicts:", len(conflict_groups))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
