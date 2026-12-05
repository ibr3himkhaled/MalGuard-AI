"""Acquire the seven Matanbuchus MSI samples published for SANS ISC diary 28752.

Source page:
https://www.malware-traffic-analysis.net/2022/06/16/index.html

The archive is a public, password-protected research bundle.  The password
scheme is published on the site's about page.  This script extracts *only*
members whose names end in .msi and whose SHA-256 matches the hashes listed in
the SANS diary.  No executable, DLL, script, pcap, or other member is extracted,
opened, or run.
"""
from __future__ import annotations

import hashlib
import json
import sys
import urllib.request
import zipfile
from datetime import datetime, timezone
from pathlib import Path

URL = (
    "https://www.malware-traffic-analysis.net/2022/06/16/"
    "2022-06-16-Matanbuchus-and-Cobalt-Strike-malware-and-artifacts.zip"
)
PASSWORD = b"infected_20220616"
EXPECTED_SIZE = 10_623_534
EXPECTED_SHA256 = {
    "face46e6593206867da39e47001f134a00385898a36b8142a21ad54954682666": "SCAN-016063.pdf.msi",
    "e22ec74cd833a85882d5a8e76fa3b35daff0b7390bfbcd6b1ab270fd3741ceea": "SCAN-026764.pdf.msi",
    "2d8740ea16e9457a358ebea73ad377ff75f7aa9bdf748f0d801f5a261977eda4": "SCAN-068589.pdf.msi",
    "5dcbffef867b44bbb828cfb4a21c9fb1fa3404b4d8b6f4e8118c62addbf859da": "SCAN-231112.pdf.msi",
    "c6e9477fd41ac9822269486c77d0f5d560ee2f558148ca95cf1de39dea034186": "SCAN-287004.pdf.msi",
    "4fd90cf681ad260f13d3eb9e38b0f05365d3984e38cfba28f160b0f810ffd4d3": "SCAN-446993.pdf.msi",
    "7e37d028789ab2b47bcab159da6458da2e8198617b0e7760174e4a0eea07d9c9": "SCAN-511007.pdf.msi",
}

REPO = Path(__file__).resolve().parents[3]
OUT = Path(__file__).resolve().parent
DATASET = Path("D:/MalGuard_Datasets/MSI_Research")
DOWNLOAD_DIR = DATASET / "external_sources"
STAGING = DATASET / "external_matanbuchus_staging"
ARCHIVE = DOWNLOAD_DIR / "2022-06-16-Matanbuchus-malware-and-artifacts.zip"
RECORDS = OUT / "external_matanbuchus_acquisition.jsonl"


def safe_print(message: str) -> None:
    sys.stdout.buffer.write(
        str(message).encode("utf-8", errors="replace") + b"\n"
    )
    sys.stdout.buffer.flush()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def download() -> str:
    DOWNLOAD_DIR.mkdir(parents=True, exist_ok=True)
    if ARCHIVE.exists() and ARCHIVE.stat().st_size == EXPECTED_SIZE:
        return sha256_file(ARCHIVE)
    request = urllib.request.Request(
        URL, headers={"User-Agent": "MalGuard-MSI-Research/1.0"}
    )
    temp = ARCHIVE.with_suffix(".part")
    with urllib.request.urlopen(request, timeout=120) as response, open(
        temp, "wb"
    ) as handle:
        for chunk in iter(lambda: response.read(1 << 20), b""):
            handle.write(chunk)
    if temp.stat().st_size != EXPECTED_SIZE:
        raise SystemExit(
            f"archive size mismatch: {temp.stat().st_size} != {EXPECTED_SIZE}"
        )
    temp.replace(ARCHIVE)
    return sha256_file(ARCHIVE)


def extract_msi_members() -> list[dict]:
    STAGING.mkdir(parents=True, exist_ok=True)
    records = []
    with zipfile.ZipFile(ARCHIVE) as archive:
        members = [
            info
            for info in archive.infolist()
            if info.filename.lower().endswith(".msi")
        ]
        safe_print(f"MSI members in archive: {len(members)}")
        for info in members:
            safe_print(f"  {info.filename} ({info.file_size} bytes)")
            try:
                with archive.open(info, pwd=PASSWORD) as source:
                    data = source.read()
            except RuntimeError as exc:
                records.append(
                    {
                        "member": info.filename,
                        "status": "extract_failed",
                        "error": str(exc),
                    }
                )
                continue
            digest = hashlib.sha256(data).hexdigest()
            expected = EXPECTED_SHA256.get(digest)
            record = {
                "sha256": digest,
                "archive_member": info.filename,
                "file_size_bytes": len(data),
                "source": "malware-traffic-analysis.net",
                "source_url": URL,
                "source_page": "https://www.malware-traffic-analysis.net/2022/06/16/index.html",
                "evidence": "SANS ISC diary 28752 lists this MSI SHA-256 for the Matanbuchus campaign",
                "family": "Matanbuchus",
                "expected_member_name": expected,
                "sha256_matches_sans": expected is not None,
                "status": "extracted_hash_verified" if expected else "hash_not_in_sans_list",
                "collected_at": datetime.now(timezone.utc).isoformat(),
            }
            if expected:
                destination = STAGING / f"{digest}.msi"
                destination.write_bytes(data)
                record["local_path"] = str(destination)
            records.append(record)
    return records


def main() -> int:
    archive_hash = download()
    safe_print(f"Archive: {ARCHIVE}")
    safe_print(f"Archive SHA-256: {archive_hash}")
    records = extract_msi_members()
    with open(RECORDS, "w", encoding="utf-8") as handle:
        for record in records:
            handle.write(json.dumps(record, ensure_ascii=False) + "\n")
    verified = [r for r in records if r["status"] == "extracted_hash_verified"]
    safe_print("")
    safe_print(f"Verified MSI extracted: {len(verified)}/{len(EXPECTED_SHA256)}")
    safe_print(f"Records: {RECORDS}")
    return 0 if len(verified) == len(EXPECTED_SHA256) else 1


if __name__ == "__main__":
    raise SystemExit(main())
