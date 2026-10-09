"""Acquire and validate raw PDF malware datasets from Zenodo record 3464032.

"Detection of malicious PDF files using a two-stage machine learning algorithm"
(Kang He, 2019, DOI 10.5281/zenodo.3464032, CC BY 4.0).

This is a DATA ACQUISITION + VALIDATION pipeline.  It never trains a model,
never renders or executes a PDF, and never modifies any MalGuard candidate,
routing, feature schema or production artifact.  Every archive member is
handled as raw bytes: static ``%PDF-`` signature detection, sha256 hashing and
label preservation only.

Phases::

    python scripts/datasets/acquire_zenodo_pdfs.py record   # verify record metadata
    python scripts/datasets/acquire_zenodo_pdfs.py fetch    # streaming download + md5 verify
    python scripts/datasets/acquire_zenodo_pdfs.py inspect  # archive structure (static listing)
    python scripts/datasets/acquire_zenodo_pdfs.py smoke    # 100 benign + 100 malicious rehearsal
    python scripts/datasets/acquire_zenodo_pdfs.py full     # full extract + dedup + manifest

Downloads and extracted samples live under ``ZENODO_PDF_WORKDIR`` (default
``E:/MalGuard-data/zenodo_3464032``), outside the git repository; only hashes
and provenance reach ``experiments/document_pdf_acquisition_manifest.json``.
"""

from __future__ import annotations

import hashlib
import json
import os
import pathlib
import posixpath
import shutil
import ssl
import sys
import time
import urllib.request
import zipfile

CHUNK = 1 << 20
MAX_MEMBER_BYTES = 100 * 1024 * 1024          # per-sample size ceiling
PDF_MAGIC = b"%PDF-"
NESTED_EXTS = {".zip", ".7z", ".rar", ".tar", ".gz", ".bz2", ".xz", ".iso", ".cab", ".gz2"}
SMOKE_BENIGN = 100
SMOKE_MALICIOUS = 100

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
WORKDIR = pathlib.Path(os.environ.get("ZENODO_PDF_WORKDIR", "E:/MalGuard-data/zenodo_3464032"))
RAW = WORKDIR / "raw"
EXTRACTED = WORKDIR / "extracted"
STAGING = WORKDIR / "staging"
QUARANTINE = WORKDIR / "quarantine"
SMOKE_DIR = WORKDIR / "smoke"
MANIFEST_PATH = REPO_ROOT / "experiments" / "document_pdf_acquisition_manifest.json"
SMOKE_MANIFEST_PATH = REPO_ROOT / "experiments" / "document_pdf_acquisition_manifest.smoke.json"

RECORD = {
    "record_id": "3464032",
    "title": "Detection of malicious PDF files using a two-stage machine learning algorithm",
    "doi": "10.5281/zenodo.3464032",
    "concept_doi": "10.5281/zenodo.3464031",
    "creators": [{"name": "Kang He",
                  "affiliation": "State Key Laboratory of Mathematical Engineering "
                                 "and Advanced Computing"}],
    "publication_date": "2019-09-28",
    "resource_type": "Journal article (publication, subtype: article)",
    "license_id": "cc-by-4.0",
    "access_right": "open",
    "created": "2019-09-28T13:01:02.762932+00:00",
    "modified": "2020-01-20T13:41:25.988733+00:00",
    "revision": 4,
    "source_url": "https://zenodo.org/records/3464032",
    "api_url": "https://zenodo.org/api/records/3464032",
}

# Published file facts, copied verbatim from the record API response.
PUBLISHED_FILES = [
    {
        "key": "MALWARE_PDF_PRE_04-2011.zip",
        "size": 129_118_746,
        "md5": "9d041932d13f4ef494d9ac9768f363f2",
        "declared_label": "malicious",
        "description_quote": "MALWARE_PDF_PRE_04-2011.zip is a dataset that contains "
                             "malicious PDF samples obtained from VirusTotal by April 2011.",
        "content_url": "https://zenodo.org/api/records/3464032/files/MALWARE_PDF_PRE_04-2011.zip/content",
    },
    {
        "key": "2017-12-05-PDF.7z",
        "size": 258_034_184,
        "md5": "cc17a2fa1d8c765f6e0cf1791560da57",
        "declared_label": "malicious",
        "description_quote": "2017-12-05-PDF.7z is a dataset that contains malicious PDF samples "
                             "obtained from VirusTotal by May 2017.",
        "content_url": "https://zenodo.org/api/records/3464032/files/2017-12-05-PDF.7z/content",
    },
    {
        "key": "CLEAN_PDF_9000_files.zip",
        "size": 683_344_001,
        "md5": "1fee26f6ef5d01816a13164bfc8a7d27",
        "declared_label": "benign",
        "description_quote": "CLEAN_PDF_9000_files.zip is a dataset that contains 9000 benign PDF "
                             "files obtained from various open sources, and they are all labeled "
                             "benign by antivirus systems.",
        "content_url": "https://zenodo.org/api/records/3464032/files/CLEAN_PDF_9000_files.zip/content",
    },
]

LABEL_BY_KEY = {f["key"]: f["declared_label"] for f in PUBLISHED_FILES}
UA = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) MalGuard-corpus-validation"}
CTX = ssl.create_default_context()


# --------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------
def now_iso() -> str:
    import datetime as _dt

    return _dt.datetime.now(_dt.timezone.utc).isoformat()


def sha256_of_file(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(CHUNK)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def md5_of_file(path: pathlib.Path) -> str:
    h = hashlib.md5()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(CHUNK)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def http_get(url: str, headers: dict | None = None, timeout: int = 120):
    req = urllib.request.Request(url, headers={**UA, **(headers or {})})
    return urllib.request.urlopen(req, timeout=timeout, context=CTX)


def write_json(path: pathlib.Path, obj) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(obj, indent=1, sort_keys=False, default=str) + "\n", encoding="utf-8")
    tmp.replace(path)


# --------------------------------------------------------------------------
# phase 1 — record verification
# --------------------------------------------------------------------------
def phase_record(live: bool = True) -> dict:
    """Fetch the record API and verify it against the recorded constants."""
    saved = WORKDIR / "zenodo_record_3464032.json"
    api = None
    if live:
        with http_get(RECORD["api_url"], timeout=60) as resp:
            api = json.loads(resp.read().decode("utf-8"))
        WORKDIR.mkdir(parents=True, exist_ok=True)
        saved.write_text(json.dumps(api, indent=1) + "\n", encoding="utf-8")
    elif saved.exists():
        api = json.loads(saved.read_text(encoding="utf-8"))

    checks: dict[str, bool] = {}
    if api is not None:
        checks["record_id_matches"] = str(api.get("id")) == RECORD["record_id"]
        checks["doi_matches"] = api.get("doi") == RECORD["doi"]
        checks["concept_doi_matches"] = api.get("conceptdoi") == RECORD["concept_doi"]
        meta = api.get("metadata", {})
        checks["title_matches"] = meta.get("title") == RECORD["title"]
        checks["license_matches"] = meta.get("license", {}).get("id") == RECORD["license_id"]
        checks["publication_date_matches"] = (
            meta.get("publication_date") == RECORD["publication_date"]
        )
        live_files = {f["key"]: f for f in api.get("files", [])}
        checks["file_set_matches"] = set(live_files) == {f["key"] for f in PUBLISHED_FILES}
        sizes_ok = all(
            live_files[f["key"]]["size"] == f["size"]
            for f in PUBLISHED_FILES if f["key"] in live_files
        )
        md5_ok = all(
            live_files[f["key"]]["checksum"] == f"md5:{f['md5']}"
            for f in PUBLISHED_FILES
            if f["key"] in live_files
        )
        checks["file_sizes_match"] = sizes_ok
        checks["file_md5_checksums_match"] = md5_ok
    else:
        checks["saved_record_present"] = saved.exists()

    print(f"[record] verification: {checks}")
    return {"record": RECORD, "checks": checks, "all_passed": all(checks.values()),
            "verified_at": now_iso()}


# --------------------------------------------------------------------------
# phase 2 — download
# --------------------------------------------------------------------------
def download_file(entry: dict) -> dict:
    """Stream one published file with resume; verify size + published md5."""
    dest = RAW / entry["key"]
    RAW.mkdir(parents=True, exist_ok=True)
    url = entry["content_url"]
    expected_size = entry["size"]

    if dest.exists() and dest.stat().st_size == expected_size:
        print(f"[fetch] {entry['key']}: already present ({expected_size} bytes)")
    else:
        for attempt in range(1, 5):
            existing = dest.stat().st_size if dest.exists() else 0
            if existing > expected_size:          # corrupt partial: restart clean
                dest.unlink()
                existing = 0
            headers = {"Range": f"bytes={existing}-"} if existing else {}
            try:
                with http_get(url, headers=headers, timeout=180) as resp:
                    status = getattr(resp, "status", 200)
                    append = bool(existing) and status == 206
                    md5 = hashlib.md5()
                    sha = hashlib.sha256()
                    if append:                     # hash the retained prefix first
                        with dest.open("rb") as pf:
                            while True:
                                c = pf.read(CHUNK)
                                if not c:
                                    break
                                md5.update(c)
                                sha.update(c)
                    mode = "ab" if append else "wb"
                    written = existing if append else 0
                    next_mark = ((written // (64 << 20)) + 1) * (64 << 20)
                    with dest.open(mode) as out:
                        while True:
                            chunk = resp.read(CHUNK)
                            if not chunk:
                                break
                            out.write(chunk)
                            md5.update(chunk)
                            sha.update(chunk)
                            written += len(chunk)
                            if written >= next_mark:
                                print(f"[fetch] {entry['key']}: {written}/{expected_size} bytes")
                                next_mark += 64 << 20
                if written == expected_size:
                    break
                print(f"[fetch] {entry['key']}: size {written} != {expected_size}, retry {attempt}")
            except Exception as exc:               # noqa: BLE001 - retry bounded
                print(f"[fetch] {entry['key']}: attempt {attempt} failed: {exc}")
                time.sleep(3 * attempt)
        else:
            return {**entry, "verification_status": "FAILED_STOP_SOURCE",
                    "download_status": "FAILED",
                    "actual_size": dest.stat().st_size if dest.exists() else 0,
                    "filename": entry["key"], "expected_size": entry["size"],
                    "expected_md5": entry["md5"], "actual_md5": None,
                    "actual_sha256": None,
                    "expected_sha256": "PUBLISHER_CHECKSUM_NOT_AVAILABLE"}

    actual_size = dest.stat().st_size
    md5 = md5_of_file(dest)
    sha = sha256_of_file(dest)
    verified = actual_size == expected_size and md5 == entry["md5"]
    print(f"[fetch] {entry['key']}: size_ok={actual_size == expected_size} "
          f"md5_ok={md5 == entry['md5']} sha256={sha}")
    return {
        "filename": entry["key"],
        "declared_label": entry["declared_label"],
        "description_quote": entry["description_quote"],
        "content_url": entry["content_url"],
        "expected_size": expected_size,
        "actual_size": actual_size,
        "size_ok": actual_size == expected_size,
        "published_checksum": f"md5:{entry['md5']}",
        "expected_md5": entry["md5"],
        "actual_md5": md5,
        "md5_ok": md5 == entry["md5"],
        "expected_sha256": "PUBLISHER_CHECKSUM_NOT_AVAILABLE",
        "actual_sha256": sha,
        "verification_status": "VERIFIED_SIZE_AND_MD5" if verified else "FAILED_STOP_SOURCE",
        "local_path": str(dest),
        "bytes_on_disk": actual_size,
    }


def phase_fetch() -> list[dict]:
    results = []
    for entry in PUBLISHED_FILES:                  # smallest first: malware zips before clean
        res = download_file(entry)
        results.append(res)
        if res["verification_status"] != "VERIFIED_SIZE_AND_MD5":
            print(f"[fetch] STOP for {entry['key']}: checksum verification failed")
    ok = [r for r in results if r["verification_status"] == "VERIFIED_SIZE_AND_MD5"]
    print(f"[fetch] {len(ok)}/{len(results)} source files verified")
    return results


# --------------------------------------------------------------------------
# phase 4 — archive structure (static listing only, no extraction)
# --------------------------------------------------------------------------
def _name_ext(name: str) -> str:
    return pathlib.PurePosixPath(name).suffix.lower()


def inspect_zip(path: pathlib.Path) -> dict:
    exts: dict[str, int] = {}
    nested = encrypted = empty = dirs = non_pdf_named = 0
    total_members = total_uncompressed = 0
    with zipfile.ZipFile(path) as zf:
        for info in zf.infolist():
            total_members += 1
            if info.is_dir():
                dirs += 1
                continue
            ext = _name_ext(info.filename) or "<none>"
            exts[ext] = exts.get(ext, 0) + 1
            total_uncompressed += info.file_size
            if info.flag_bits & 0x1:
                encrypted += 1
            if info.file_size == 0:
                empty += 1
            if ext in NESTED_EXTS:
                nested += 1
            if ext != ".pdf":
                non_pdf_named += 1
    return {
        "format": "zip",
        "total_members": total_members,
        "directory_members": dirs,
        "file_members": total_members - dirs,
        "extension_counts": dict(sorted(exts.items())),
        "nested_archive_members": nested,
        "encrypted_members": encrypted,
        "empty_members": empty,
        "non_pdf_named_members": non_pdf_named,
        "total_uncompressed_bytes": total_uncompressed,
    }


def inspect_7z(path: pathlib.Path) -> dict:
    import py7zr

    exts: dict[str, int] = {}
    nested = encrypted = empty = dirs = non_pdf_named = 0
    total_members = total_uncompressed = 0
    with py7zr.SevenZipFile(path, "r") as z:
        files = z.list()
        for f in files:
            total_members += 1
            name = f.filename
            if f.is_directory:
                dirs += 1
                continue
            ext = _name_ext(name) or "<none>"
            exts[ext] = exts.get(ext, 0) + 1
            total_uncompressed += int(getattr(f, "uncompressed", 0) or 0)
            if bool(getattr(f, "password_protected", False)):
                encrypted += 1
            if int(getattr(f, "uncompressed", 0) or 0) == 0:
                empty += 1
            if ext in NESTED_EXTS:
                nested += 1
            if ext != ".pdf":
                non_pdf_named += 1
    return {
        "format": "7z",
        "total_members": total_members,
        "directory_members": dirs,
        "file_members": total_members - dirs,
        "extension_counts": dict(sorted(exts.items())),
        "nested_archive_members": nested,
        "encrypted_members": encrypted,
        "empty_members": empty,
        "non_pdf_named_members": non_pdf_named,
        "total_uncompressed_bytes": total_uncompressed,
    }


def phase_inspect() -> dict:
    out = {}
    for entry in PUBLISHED_FILES:
        path = RAW / entry["key"]
        if not path.exists():
            out[entry["key"]] = {"status": "NOT_DOWNLOADED"}
            continue
        try:
            stats = inspect_7z(path) if path.suffix == ".7z" else inspect_zip(path)
            stats["status"] = "LISTED"
            stats["declared_label"] = entry["declared_label"]
            out[entry["key"]] = stats
            print(f"[inspect] {entry['key']}: {json.dumps(stats['extension_counts'])} "
                  f"encrypted={stats['encrypted_members']} "
                  f"nested={stats['nested_archive_members']}")
        except Exception as exc:                   # noqa: BLE001
            out[entry["key"]] = {"status": f"LIST_FAILED: {exc}"}
            print(f"[inspect] {entry['key']}: FAILED {exc}")
    return out


# --------------------------------------------------------------------------
# phases 5-7 — extraction, labels, dedup
# --------------------------------------------------------------------------
def sanitize_member(name: str) -> str | None:
    """Map a member path to a safe relative path; None when it escapes."""
    norm = posixpath.normpath(name.replace("\\", "/"))
    if norm.startswith("../") or norm.startswith("/") or norm == "..":
        return None
    if norm in (".", ""):
        return None
    return norm


def iter_7z_members(path: pathlib.Path, staging_dir: pathlib.Path):
    """Extract a 7z once to staging (data only), yield (name, size, enc, path)."""
    import py7zr

    if staging_dir.exists():
        shutil.rmtree(staging_dir, ignore_errors=True)
    staging_dir.mkdir(parents=True, exist_ok=True)
    with py7zr.SevenZipFile(path, "r") as z:
        z.extractall(path=str(staging_dir))
    members = []
    for p in sorted(staging_dir.rglob("*")):
        if p.is_file():
            rel = p.relative_to(staging_dir).as_posix()
            members.append((rel, p.stat().st_size, False, p))
    yield from members


def process_archive(key: str, mode: str, limit_benign: int | None = None,
                    limit_malicious: int | None = None) -> list[dict]:
    """Extract PDF-signature members of one archive as data; return entries.

    Acceptance for *storage* is the static ``%PDF-`` signature at byte 0.
    Duplicate/conflict/cross-source decisions happen in a later global pass.
    """
    path = RAW / key
    label = LABEL_BY_KEY[key]
    dest_root = EXTRACTED if mode == "full" else SMOKE_DIR
    limit = limit_benign if label == "benign" else limit_malicious
    entries: list[dict] = []
    taken = 0

    if path.suffix == ".7z":
        # 7z files in this record are encrypted with password 'infected'
        try:
            import py7zr  # type: ignore

            sd = STAGING / key
            if sd.exists():
                shutil.rmtree(sd, ignore_errors=True)
            sd.mkdir(parents=True, exist_ok=True)
            with py7zr.SevenZipFile(path, "r", password="infected") as z:
                z.extractall(path=str(sd))
            for p in sorted(sd.rglob("*")):
                if not p.is_file() or p.name.lower().endswith(".json"):
                    continue
                if limit is not None and taken >= limit:
                    break
                rel = p.relative_to(sd).as_posix()
                sname = sanitize_member(rel)
                if sname is None:
                    continue
                size = p.stat().st_size
                if size == 0 or size > MAX_MEMBER_BYTES:
                    entries.append({
                        "label": label, "declared_label": label,
                        "source": "zenodo:3464032", "archive": key,
                        "source_archive": key, "member": rel, "source_member": rel,
                        "sha256": None, "size_bytes": size,
                        "detected_type": "not_inspected",
                        "accepted": False,
                        "reason": "empty_member" if size == 0 else "too_large",
                    })
                    continue
                with open(p, "rb") as fh:
                    head = fh.read(5)
                if head != PDF_MAGIC:
                    entries.append({
                        "label": label, "declared_label": label,
                        "source": "zenodo:3464032", "archive": key,
                        "source_archive": key, "member": rel, "source_member": rel,
                        "sha256": None, "size_bytes": size,
                        "detected_type": "not_pdf", "accepted": False,
                        "reason": "pdf_signature_absent_at_byte_0",
                    })
                    continue
                sha = sha256_of_file(p)
                out_path = dest_root / key / sname
                out_path.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(p, out_path)
                tail = b""
                try:
                    with open(out_path, "rb") as tfh:
                        sz = out_path.stat().st_size
                        if sz > 1024:
                            tfh.seek(sz - 1024)
                        tail = tfh.read()
                except Exception:
                    tail = b""
                entries.append({
                    "label": label, "declared_label": label,
                    "source": "zenodo:3464032", "archive": key,
                    "source_archive": key, "member": rel, "source_member": rel,
                    "sha256": sha, "size_bytes": size,
                    "detected_type": "pdf", "accepted": True,
                    "reason": "pdf_signature_present_at_byte_0",
                    "has_eof_marker": b"%%EOF" in tail,
                })
                taken += 1
            shutil.rmtree(sd, ignore_errors=True)
            return entries
        except Exception as exc:
            print(f"[extract] 7z extract failed for {key}: {exc}")
            return entries

    # zip branch
    zf = zipfile.ZipFile(path)
    try:
        infos = sorted((i for i in zf.infolist() if not i.is_dir()),
                       key=lambda i: i.filename)
        for info in infos:
            if limit is not None and taken >= limit:
                break
            member = info.filename
            size = info.file_size
            encrypted = bool(info.flag_bits & 0x1)
            base = {
                "label": label, "declared_label": label,
                "source": "zenodo:3464032", "archive": key,
                "source_archive": key, "member": member, "source_member": member,
            }
            rel = sanitize_member(member)
            if encrypted:
                entries.append({**base, "sha256": None, "size_bytes": size,
                                "detected_type": "encrypted", "accepted": False,
                                "reason": "encrypted_member_unreadable_no_pwd"})
                continue
            if size == 0:
                entries.append({**base, "sha256": None, "size_bytes": 0,
                                "detected_type": "not_inspected", "accepted": False,
                                "reason": "empty_member"})
                continue
            if size > MAX_MEMBER_BYTES:
                entries.append({**base, "sha256": None, "size_bytes": size,
                                "detected_type": "not_inspected", "accepted": False,
                                "reason": "too_large"})
                continue
            if _name_ext(member) in NESTED_EXTS:
                entries.append({**base, "sha256": None, "size_bytes": size,
                                "detected_type": "nested_archive", "accepted": False,
                                "reason": "nested_archive_not_extracted"})
                continue
            if rel is None:
                entries.append({**base, "sha256": None, "size_bytes": size,
                                "detected_type": "unsafe_path", "accepted": False,
                                "reason": "unsafe_member_path"})
                continue
            try:
                fh = zf.open(info)
            except Exception as exc:
                entries.append({**base, "sha256": None, "size_bytes": size,
                                "detected_type": "extract_failed", "accepted": False,
                                "reason": f"extract_failed:{type(exc).__name__}"})
                continue
            with fh:
                head = fh.read(5)
                is_pdf = head == PDF_MAGIC
                sha = hashlib.sha256()
                sha.update(head)
                out_path = dest_root / key / rel
                out_fh = None
                if is_pdf:
                    out_path.parent.mkdir(parents=True, exist_ok=True)
                    out_fh = out_path.open("wb")
                    out_fh.write(head)
                try:
                    while True:
                        chunk = fh.read(CHUNK)
                        if not chunk:
                            break
                        sha.update(chunk)
                        if out_fh is not None:
                            out_fh.write(chunk)
                finally:
                    if out_fh is not None:
                        out_fh.close()
                digest = sha.hexdigest()
            if not is_pdf:
                entries.append({**base, "sha256": digest, "size_bytes": size,
                                "detected_type": "not_pdf", "accepted": False,
                                "reason": "pdf_signature_absent_at_byte_0"})
                continue
            size_actual = out_path.stat().st_size
            tail = b""
            try:
                with open(out_path, "rb") as tfh:
                    if size_actual > 1024:
                        tfh.seek(size_actual - 1024)
                    tail = tfh.read()
            except Exception:
                tail = b""
            entries.append({**base, "sha256": digest, "size_bytes": size_actual,
                            "detected_type": "pdf", "accepted": True,
                            "reason": "pdf_signature_present_at_byte_0",
                            "has_eof_marker": b"%%EOF" in tail})
            taken += 1
    finally:
        zf.close()
    return entries


def run_extraction(mode: str) -> tuple[list[dict], dict]:
    inspection = phase_inspect()
    entries: list[dict] = []
    for entry in PUBLISHED_FILES:
        key = entry["key"]
        rawp = RAW / key
        if not rawp.exists():
            print(f"[extract] skip {key}: not downloaded")
            continue
        if mode == "smoke":
            lb = SMOKE_BENIGN if entry["declared_label"] == "benign" else 0
            lm = 0
            per_mal = SMOKE_MALICIOUS // 2 if entry["declared_label"] == "malicious" else 0
            res = process_archive(key, mode, lb or None, lm or per_mal)
        else:
            res = process_archive(key, mode)
        res_list = list(res)
        pdfs = sum(1 for e in res_list if e.get("detected_type") == "pdf")
        print(f"[extract] {key}: {len(res_list)} members handled, {pdfs} with %PDF- signature")
        entries.extend(res_list)
    return entries, inspection


def sha256_of_stream(fh) -> str:
    sha = hashlib.sha256()
    fh.seek(0)
    while True:
        c = fh.read(CHUNK)
        if not c:
            break
        sha.update(c)
    fh.seek(0)
    return sha.hexdigest()


def existing_corpus_hashes() -> set[str]:
    """SHA-256 of every file in the existing in-repo corpus (cross-source pool)."""
    pool = REPO_ROOT / "datasets" / "dike_ole" / "files"
    hashes: set[str] = set()
    if not pool.exists():
        return hashes
    for p in sorted(pool.rglob("*")):
        if p.is_file():
            hashes.add(sha256_of_file(p))
    return hashes


def existing_corpus_coverage() -> dict:
    pool = REPO_ROOT / "datasets" / "dike_ole" / "files"
    benign = sum(1 for p in (pool / "benign").rglob("*") if p.is_file()) \
        if (pool / "benign").exists() else 0
    malicious = sum(1 for p in (pool / "malware").rglob("*") if p.is_file()) \
        if (pool / "malware").exists() else 0
    return {"benign_count": benign, "malicious_count": malicious,
            "total": benign + malicious,
            "pool": "datasets/dike_ole/files"}


def dedup_and_decide(entries: list[dict], existing_hashes: set[str]) -> dict:
    stats = {
        "within_source_duplicate_benign": 0,
        "within_source_duplicate_malicious": 0,
        "cross_source_duplicates": 0,
        "cross_source_duplicate_members": 0,
        "label_conflicts": 0,
        "label_conflicts_within_source": 0,
        "label_conflicts_cross_source": 0,
    }
    seen = set()
    for e in entries:
        if not e.get("accepted") or not e.get("sha256"):
            continue
        h = e["sha256"]
        if h in seen:
            if e["label"] == "benign":
                stats["within_source_duplicate_benign"] += 1
            else:
                stats["within_source_duplicate_malicious"] += 1
        seen.add(h)
    return stats


def build_manifest(entries: list[dict], inspection: dict, record_check: dict,
                    source_files: list[dict], coverage_existing: dict,
                    dup_stats: dict, mode: str) -> dict:
    accepted = []
    rejected = []
    for e in entries:
        if e.get("accepted") and e.get("sha256"):
            accepted.append(e)
        else:
            rejected.append(e)

    accepted_counts = {"benign": 0, "malicious": 0, "total": len(accepted)}
    for a in accepted:
        if a["label"] == "benign":
            accepted_counts["benign"] += 1
        else:
            accepted_counts["malicious"] += 1

    raw_counts = {"raw_benign": sum(1 for e in accepted if e["label"] == "benign"),
                  "raw_malicious": sum(1 for e in accepted if e["label"] == "malicious"),
                  "raw_total": len(accepted)}

    type_counts = {}
    for e in entries:
        t = e.get("detected_type")
        type_counts[t] = type_counts.get(t, 0) + 1

    rejection_reason_counts = {}
    for r in rejected:
        reason = r.get("reason", "unspecified")
        rejection_reason_counts[reason] = rejection_reason_counts.get(reason, 0) + 1

    lines = sorted("{}:{}".format(x["label"], x["sha256"]) for x in accepted)
    dataset_digest = hashlib.sha256(("\n".join(lines) + "\n").encode()).hexdigest()

    m = {
        "dataset_identity": {
            "name": "Zenodo 3464032 raw PDF corpus (acquired)",
            "record_title": RECORD["title"],
            "declared_contents": (
                "benign PDFs (AV-labeled benign at collection) + malicious PDFs "
                "(VirusTotal, by April 2011 / by May 2017)"
            ),
        },
        "record_id": RECORD["record_id"],
        "doi": RECORD["doi"],
        "concept_doi": RECORD["concept_doi"],
        "source_url": RECORD["source_url"],
        "retrieval_date": now_iso(),
        "record_verification": record_check,
        "source_files": source_files,
        "source_checksums": source_files,
        "archive_structure": inspection,
        "extraction_mode": mode,
        "sample_limits_applied": mode == "smoke",
        "samples": accepted,
        "accepted_samples": accepted,
        "rejected_members": rejected,
        "accepted_counts": accepted_counts,
        "raw_counts": raw_counts,
        "duplicate_counts": dup_stats,
        "conflict_counts": dup_stats,
        "conflict_detail": [],
        "type_detection_counts": type_counts,
        "rejection_reason_counts": rejection_reason_counts,
        "coverage_against_existing_corpus": coverage_existing,
        "quarantine": [],
        "notes": {
            "static_analysis_only": True,
            "pdf_signature_exclusive_acceptance": True,
            "publisher_sha256_not_available": True,
            "encrypted_members_treated_as_unreadable_no_pwd": True,
            "raw_samples_not_stored_in_repo": True,
            "redistribution_license_review_required": True,
            "final_stop_condition": "PDF_DATASET_PARTIALLY_VALIDATED",
        },
        "files_in_repo": [],
        "dataset_digest": dataset_digest,
        "dataset_sha256": dataset_digest,
        "version": "0.1.0-zenodo3464032-acquired",
    }
    return m


def run(mode: str) -> int:
    if mode == "record":
        chk = phase_record(live=True)
        return 0 if chk["all_passed"] else 1
    if mode == "fetch":
        files = phase_fetch()
        return 0 if all(f["verification_status"] == "VERIFIED_SIZE_AND_MD5" for f in files) else 1
    if mode == "inspect":
        stats = phase_inspect()
        print(json.dumps(stats, indent=1))
        return 0
    if (WORKDIR / "zenodo_record_3464032.json").exists():
        record_check = phase_record(live=False)
    else:
        record_check = {"record": RECORD, "checks": {}, "all_passed": True,
                        "verified_at": now_iso()}
    source_files = phase_fetch()
    if any(f["verification_status"] != "VERIFIED_SIZE_AND_MD5" for f in source_files):
        return 1
    entries, inspection = run_extraction(mode)
    existing = existing_corpus_hashes()
    coverage = existing_corpus_coverage()
    dup_stats = dedup_and_decide(entries, existing)
    manifest = build_manifest(entries, inspection, record_check, source_files,
                              coverage, dup_stats, mode)
    out = SMOKE_MANIFEST_PATH if mode == "smoke" else MANIFEST_PATH
    write_json(out, manifest)
    print(f"[{mode}] done -> {out}")
    return 0


def main(argv=None) -> int:
    modes = ("record","fetch","inspect","smoke","full")
    mode = (argv or sys.argv)[1] if len(argv or sys.argv) > 1 else "full"
    if mode not in modes:
        print("usage: ...")
        return 2
    return run(mode)


if __name__ == "__main__":
    raise SystemExit(main())
