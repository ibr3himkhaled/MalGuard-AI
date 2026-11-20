"""Phase 1 — Dataset Acquisition for Archive AI/ML routes.

Attempts real dataset acquisition from all named sources:
  * StaticMalFiles (Mendeley DOI 10.17632/42yh2dg8s2.1)
  * MalwareBazaar API (requires MALWAREBAZAAR_AUTH_KEY env var)
  * GitHub official source archives (benign ZIP / TAR.GZ)
  * Official 7-Zip releases (benign 7Z)
  * Local dataset inventory (existing archive binaries)
  * C-Prot (metadata only)

All downloads are static-only. No execution. SHA-256 verification.
Outputs per-format JSONL manifests under E:\MalGuard_Datasets\Archive_Research.
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
import time
import zipfile
import tarfile
import gzip
import urllib.request
from pathlib import Path
from typing import Any

REPO = Path("D:/MalGuard").resolve()
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

ROOT = Path("E:/MalGuard_Datasets/Archive_Research").resolve()
ROOT.mkdir(parents=True, exist_ok=True)

FORMATS = ["zip", "rar", "7z", "tar", "gzip"]
MANIFEST_FIELDS = [
    "sha256", "original_filename", "file_size", "actual_structural_format",
    "source_url", "source_name", "collection_timestamp", "package_identity",
    "release_version_or_commit", "malware_family", "label", "label_confidence",
    "evidence", "structural_validation_result", "parent_container_relationship",
    "duplicate_status",
]


def now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def identify_format(path: Path) -> str:
    """Structural format identification via magic bytes. Never extension alone."""
    try:
        with open(path, "rb") as f:
            header = f.read(262)
    except OSError:
        return "unreadable"
    if len(header) < 4:
        return "unknown"
    if header[:4] in (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"):
        return "zip"
    if header[:7] == b"Rar!\x1a\x07":
        return "rar"
    if header[:6] == b"7z\xBC\xAF\x27\x1C":
        return "7z"
    if header[:2] == b"\x1f\x8b":
        return "gzip"
    if header[257:262] == b"ustar":
        return "tar"
    return "unknown"


def validate_structure(path: Path, fmt: str) -> dict[str, Any]:
    """Bounded structural validation. No extraction of contents."""
    result: dict[str, Any] = {"valid": False, "checks": {}, "error": None}
    try:
        if fmt == "zip":
            with zipfile.ZipFile(path, "r") as zf:
                info = zf.infolist()
                result["checks"]["num_entries"] = len(info)
                result["checks"]["encrypted"] = any(i.flag_bits & 0x1 for i in info)
                result["checks"]["has_exe"] = any(
                    i.filename.lower().endswith((".exe", ".dll", ".scr", ".msi")) for i in info
                )
                result["checks"]["max_entry_size"] = max((i.file_size for i in info), default=0)
                result["valid"] = True
        elif fmt == "rar":
            try:
                import rarfile  # type: ignore
                with rarfile.RarFile(path) as rf:
                    info = rf.infolist()
                    result["checks"]["num_entries"] = len(info)
                    result["valid"] = True
            except ImportError:
                result["error"] = "rarfile not installed"
        elif fmt == "7z":
            try:
                import py7zr  # type: ignore
                with py7zr.SevenZipFile(path, "r") as szf:
                    names = szf.getnames()
                    result["checks"]["num_entries"] = len(names)
                    result["valid"] = True
            except ImportError:
                result["error"] = "py7zr not installed"
        elif fmt == "tar":
            with tarfile.open(path, "r:") as tf:
                members = tf.getmembers()
                result["checks"]["num_entries"] = len(members)
                result["valid"] = True
        elif fmt == "gzip":
            with gzip.open(path, "rb") as f:
                f.read(1)
                result["checks"]["decompresses"] = True
                f.seek(0)
                inner = f.read(262)
                result["checks"]["inner_is_tar"] = inner[257:262] == b"ustar"
                result["valid"] = True
    except Exception as e:
        result["error"] = str(e)
    return result


def write_manifest(format_name: str, rows: list[dict[str, Any]]) -> None:
    d = ROOT / format_name
    d.mkdir(parents=True, exist_ok=True)
    for sub in ("benign", "malicious_high_confidence", "malicious_medium_confidence",
                "uncertain", "test_fixtures"):
        (d / sub).mkdir(exist_ok=True)
    manifest_path = d / (format_name + "_manifest.jsonl")
    with open(manifest_path, "w", encoding="utf-8", newline="\n") as fh:
        for row in rows:
            fh.write(json.dumps(row, sort_keys=True) + "\n")
    print("  Wrote manifest: " + str(manifest_path) + " (" + str(len(rows)) + " rows)")


def record(format_name: str, label: str, confidence: str, path: Path, source: dict[str, Any],
           structural: dict[str, Any] | None = None, duplicate: bool = False) -> dict[str, Any]:
    try:
        sha = sha256_file(path)
        fsize = path.stat().st_size
    except (OSError, PermissionError):
        return None
    fmt = identify_format(path)
    validation = structural if structural is not None else validate_structure(path, fmt)
    row = {k: None for k in MANIFEST_FIELDS}
    row["sha256"] = sha
    row["original_filename"] = path.name
    row["file_size"] = fsize
    row["actual_structural_format"] = fmt
    row["source_url"] = source.get("url")
    row["source_name"] = source.get("name")
    row["collection_timestamp"] = now()
    row["package_identity"] = source.get("package")
    row["release_version_or_commit"] = source.get("version")
    row["malware_family"] = source.get("family")
    row["label"] = label
    row["label_confidence"] = confidence
    row["evidence"] = source.get("evidence")
    row["structural_validation_result"] = validation
    row["parent_container_relationship"] = source.get("parent")
    row["duplicate_status"] = "duplicate" if duplicate else "unique"
    return row


def download(url: str, dest: Path) -> None:
    req = urllib.request.Request(url, headers={"User-Agent": "MalGuard-Research/1.0"})
    with urllib.request.urlopen(req, timeout=120) as resp, open(dest, "wb") as out:
        while True:
            chunk = resp.read(1 << 20)
            if not chunk:
                break
            out.write(chunk)


def main() -> int:
    all_rows: dict[str, list[dict[str, Any]]] = {f: [] for f in FORMATS}

    # ----------------------------------------------------------- Source C: GitHub source archives (benign)
    print("[Source C] GitHub official source archives (benign)")
    github_sources = [
        {
            "name": "apache-subversion",
            "package": "Apache Subversion",
            "version": "1.14.4",
            "url": "https://github.com/apache/subversion/archive/refs/tags/1.14.4.tar.gz",
            "format": "gzip",
        },
        {
            "name": "apache-maven",
            "package": "Apache Maven",
            "version": "maven-3.9.9",
            "url": "https://github.com/apache/maven/archive/refs/tags/maven-3.9.9.zip",
            "format": "zip",
        },
        {
            "name": "apache-ant",
            "package": "Apache Ant",
            "version": "rel1_10_15",
            "url": "https://github.com/apache/ant/archive/refs/tags/rel1_10_15.tar.gz",
            "format": "gzip",
        },
    ]
    for src in github_sources:
        dest_dir = ROOT / src["format"] / "benign"
        dest_dir.mkdir(parents=True, exist_ok=True)
        dest = dest_dir / Path(src["url"]).name
        try:
            download(src["url"], dest)
            row = record(src["format"], "benign", "high", dest, {
                "url": src["url"], "name": "GitHub", "package": src["package"],
                "version": src["version"], "evidence": "Official GitHub release tag, structural validation",
            }, duplicate=False)
            if row is None:
                print("  " + src["name"] + ": SKIPPED (unreadable)")
                continue
            all_rows[src["format"]].append(row)
            print("  " + src["name"] + ": " + dest.name + " " + str(dest.stat().st_size) + " bytes -> " + row["actual_structural_format"])
        except Exception as e:
            print("  " + src["name"] + ": DOWNLOAD FAILED: " + str(e))

    # ----------------------------------------------------------- Source D: Official 7-Zip releases (benign 7Z)
    print("[Source D] Official 7-Zip releases (benign 7Z)")
    sevenzip_sources = [
        {"name": "7z2606-extra", "package": "7-Zip Extra", "version": "26.06",
         "url": "https://github.com/ip7z/7zip/releases/download/26.06/7z2606-extra.7z"},
        {"name": "7z2606-src", "package": "7-Zip Source", "version": "26.06",
         "url": "https://github.com/ip7z/7zip/releases/download/26.06/7z2606-src.7z"},
        {"name": "lzma2606", "package": "7-Zip LZMA", "version": "26.06",
         "url": "https://github.com/ip7z/7zip/releases/download/26.06/lzma2606.7z"},
    ]
    for src in sevenzip_sources:
        dest_dir = ROOT / "7z" / "benign"
        dest_dir.mkdir(parents=True, exist_ok=True)
        dest = dest_dir / Path(src["url"]).name
        try:
            download(src["url"], dest)
            row = record("7z", "benign", "high", dest, {
                "url": src["url"], "name": "7-Zip.org", "package": src["package"],
                "version": src["version"], "evidence": "Official 7-Zip release asset, structural validation",
            }, duplicate=False)
            if row is None:
                print("  " + src["name"] + ": SKIPPED (unreadable)")
                continue
            all_rows["7z"].append(row)
            print("  " + src["name"] + ": " + dest.name + " " + str(dest.stat().st_size) + " bytes -> " + row["actual_structural_format"])
        except Exception as e:
            print("  " + src["name"] + ": DOWNLOAD FAILED: " + str(e))

    # ----------------------------------------------------------- Local dataset inventory
    print("[Local] Existing dataset archive inventory")
    local_roots = [
        Path("D:/MalGuard/datasets"),
        Path("D:/MalGuard/real_world_dataset"),
        Path("E:/MalGuard_Datasets/MSI_Research"),
        Path("E:/MalGuard_Datasets/Govdocs1_Pilot_10GiB/archives"),
    ]
    seen_sha: set[str] = set()
    for root in local_roots:
        if not root.exists():
            continue
        for path in sorted(root.rglob("*")):
            if not path.is_file():
                continue
            ext = path.suffix.lower()
            if ext not in (".zip", ".rar", ".7z", ".tar", ".gz", ".tgz"):
                continue
            try:
                fsize = path.stat().st_size
                sha = sha256_file(path)
            except (OSError, PermissionError) as e:
                print("  SKIP (unreadable): " + str(path) + " -> " + str(e))
                continue
            if sha in seen_sha:
                continue
            seen_sha.add(sha)
            try:
                fmt = identify_format(path)
            except (OSError, PermissionError) as e:
                print("  SKIP (unreadable): " + str(path) + " -> " + str(e))
                continue
            label = "benign"
            confidence = "medium"
            evidence = "Local dataset inventory; structural validation; extension may not match structure"
            name_lower = path.name.lower()
            if name_lower.endswith(".tar.gz") or name_lower.endswith(".tgz"):
                fmt_target = "gzip"
            elif ext == ".zip":
                fmt_target = "zip"
            elif ext == ".tar":
                fmt_target = "tar"
            elif ext == ".gz":
                fmt_target = "gzip"
            elif ext == ".7z":
                fmt_target = "7z"
            else:
                fmt_target = fmt
            structural = None
            try:
                structural = validate_structure(path, fmt_target)
            except (OSError, PermissionError) as e:
                print("  SKIP (validation failed): " + str(path) + " -> " + str(e))
                continue
            row = record(fmt_target, label, confidence, path, {
                "url": str(root), "name": "Local dataset", "package": root.name,
                "version": None, "evidence": evidence,
            }, structural, duplicate=False)
            if row is None:
                continue
            all_rows[fmt_target].append(row)
            print("  " + path.name + " (" + fmt_target + "): " + str(fsize) + " bytes -> " + fmt)

    # ----------------------------------------------------------- Source B: MalwareBazaar API
    print("[Source B] MalwareBazaar API")
    api_key = os.environ.get("MALWAREBAZAAR_AUTH_KEY")
    if not api_key:
        print("  MALWAREBAZAAR_AUTH_KEY not set - CANNOT query MalwareBazaar (recorded as limitation)")
    else:
        print("  API key present - querying file types...")
        for ftype in ("zip", "rar", "7z", "tar", "gz", "gzip"):
            try:
                data = "query=get_file_type&file_type=" + ftype + "&limit=10"
                req = urllib.request.Request(
                    "https://mb-api.abuse.ch/api/v1/",
                    data=data.encode("utf-8"),
                    headers={
                        "User-Agent": "MalGuard-Research/1.0",
                        "Auth-Key": api_key,
                        "Content-Type": "application/x-www-form-urlencoded",
                    },
                )
                with urllib.request.urlopen(req, timeout=30) as resp:
                    body = resp.read().decode("utf-8", errors="replace")
                print("  " + ftype + ": " + body[:200].replace("\n", " "))
            except Exception as e:
                print("  " + ftype + ": QUERY FAILED: " + str(e))

    # ----------------------------------------------------------- Source A: StaticMalFiles Mendeley
    print("[Source A] StaticMalFiles (Mendeley DOI 10.17632/42yh2dg8s2.1)")
    try:
        req = urllib.request.Request(
            "https://data.mendeley.com/api/datasets/v1/datasets/42yh2dg8s2/1",
            headers={"User-Agent": "MalGuard-Research/1.0"},
        )
        with urllib.request.urlopen(req, timeout=30) as resp:
            import json as _json
            j = _json.loads(resp.read().decode("utf-8", errors="replace"))
        print("  Mendeley API OK. results=" + str(len(j.get("data", {}).get("results", []))))
    except Exception as e:
        print("  Mendeley API FAILED: " + str(e))

    # ----------------------------------------------------------- Source F: C-Prot metadata only
    print("[Source F] C-Prot (metadata only)")
    try:
        req = urllib.request.Request(
            "https://c-prot.com/en/research",
            headers={"User-Agent": "MalGuard-Research/1.0"},
        )
        with urllib.request.urlopen(req, timeout=30) as resp:
            body = resp.read().decode("utf-8", errors="replace")
        print("  C-Prot page OK, length=" + str(len(body)) + " (metadata only, no binaries)")
    except Exception as e:
        print("  C-Prot FAILED: " + str(e))

    # ----------------------------------------------------------- Write manifests
    print("\n=== Writing manifests ===")
    for fmt in FORMATS:
        rows = all_rows[fmt]
        print("  " + fmt + ": " + str(len(rows)) + " samples")
        write_manifest(fmt, rows)

    # Summary
    print("\n=== ACQUISITION SUMMARY ===")
    total = 0
    for fmt in FORMATS:
        rows = all_rows[fmt]
        n = len(rows)
        total += n
        benign = sum(1 for r in rows if r["label"] == "benign")
        mal = sum(1 for r in rows if r["label"] != "benign")
        print("  " + fmt + ": " + str(n) + " total (" + str(benign) + " benign, " + str(mal) + " malicious)")
    print("  GRAND TOTAL: " + str(total) + " samples")
    print("  Storage: " + str(ROOT))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
