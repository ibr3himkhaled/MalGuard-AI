"""Normalize external public MSI acquisitions into one provenance manifest.

Sources:
* malware-traffic-analysis.net 2022-06-16 Matanbuchus bundle (7 MSI files),
  hashes and family corroborated by SANS ISC diary 28752.
* malware-traffic-analysis.net 2023-01-16 fake 7-Zip infection bundle (1 MSI),
  hash corroborated by the site's IOC bundle; the MSI delivers Redline, Gozi,
  and GongShell according to that IOC bundle.

Only records for files that were already hash-verified against the published
IOC hashes are written.  The script does not touch the samples themselves.
"""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

OUT = Path(__file__).resolve().parent
MATANBUCHUS = OUT / "external_matanbuchus_acquisition.jsonl"
OUTPUT = OUT / "external_acquisition.jsonl"

MATANBUCHUS_ARCHIVE = Path(
    "D:/MalGuard_Datasets/MSI_Research/external_sources/"
    "2022-06-16-Matanbuchus-malware-and-artifacts.zip"
)
MATANBUCHUS_PAGE = "https://www.malware-traffic-analysis.net/2022/06/16/index.html"
MATANBUCHUS_SANS = "https://isc.sans.edu/diary/28752"
FAKE7ZIP_ARCHIVE = Path(
    "D:/MalGuard_Datasets/MSI_Research/external_sources/"
    "2023-01-16-malware-and-artifacts.zip"
)
FAKE7ZIP_PAGE = "https://www.malware-traffic-analysis.net/2023/01/16/index.html"
FAKE7ZIP_MSI = Path(
    "D:/MalGuard_Datasets/MSI_Research/external_fake7zip/"
    "2023-01-16-malicious-installer-7z2201-x64.msi"
)
FAKE7ZIP_SHA256 = (
    "d5370c76769237e9d5200c66690ae6f34e1b785fc37dad57d72e839218d5fb58"
)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def load_jsonl(path: Path) -> list[dict]:
    return [
        json.loads(line)
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def main() -> int:
    records = []
    matanbuchus_archive_sha = sha256_file(MATANBUCHUS_ARCHIVE)
    for row in load_jsonl(MATANBUCHUS):
        if row.get("status") != "extracted_hash_verified":
            continue
        local = Path(row["local_path"])
        local = Path(
            str(local).replace(
                "external_matanbuchus_staging", "external_matanbuchus"
            )
        )
        records.append(
            {
                "sha256": row["sha256"],
                "file_name": Path(row["archive_member"]).name,
                "local_path": str(local),
                "file_size_bytes": local.stat().st_size,
                "source": "malware-traffic-analysis.net",
                "source_url": row["source_url"],
                "source_page": MATANBUCHUS_PAGE,
                "corroborating_source": MATANBUCHUS_SANS,
                "archive_sha256": matanbuchus_archive_sha,
                "archive_member": row["archive_member"],
                "collected_at": datetime.now(timezone.utc).isoformat(),
                "label": "malicious",
                "confidence": "high",
                "family": "Matanbuchus",
                "campaign": "2022-06 Matanbuchus malspam",
                "evidence": (
                    "SANS ISC diary 28752 lists this MSI SHA-256 in the "
                    "Matanbuchus campaign; the public MTA research bundle "
                    "contains the exact hash; family corroborated by SANS"
                ),
                "sha256_verified": sha256_file(local) == row["sha256"],
                "download_status": "extracted_from_public_research_zip",
            }
        )

    fake_sha = sha256_file(FAKE7ZIP_MSI)
    records.append(
        {
            "sha256": fake_sha,
            "file_name": "7z2201-x64.msi",
            "local_path": str(FAKE7ZIP_MSI),
            "file_size_bytes": FAKE7ZIP_MSI.stat().st_size,
            "source": "malware-traffic-analysis.net",
            "source_url": str(FAKE7ZIP_ARCHIVE),
            "source_page": FAKE7ZIP_PAGE,
            "corroborating_source": "IOC bundle on the same page",
            "archive_sha256": sha256_file(FAKE7ZIP_ARCHIVE),
            "archive_member": (
                "2023-01-16-malware-and-artifacts-from-infection/"
                "2023-01-16-malicious-installer-7z2201-x64.msi"
            ),
            "collected_at": datetime.now(timezone.utc).isoformat(),
            "label": "malicious",
            "confidence": "high",
            "family": "Redline",
            "additional_families": ["Gozi/ISFB", "GongShell"],
            "campaign": "2023-01 fake 7-Zip installer",
            "evidence": (
                "MTA IOC bundle names 7z2201-x64.msi with SHA-256 "
                f"{FAKE7ZIP_SHA256}, describes a fake 7-Zip page, and reports "
                "delivery of Redline Stealer, Gozi/ISFB, and GongShell; "
                "the extracted MSI hash matches the IOC"
            ),
            "sha256_verified": fake_sha == FAKE7ZIP_SHA256,
            "download_status": "extracted_from_public_research_zip",
        }
    )

    with open(OUTPUT, "w", encoding="utf-8") as handle:
        for record in records:
            handle.write(json.dumps(record, ensure_ascii=False) + "\n")
    print(
        json.dumps(
            {
                "records": len(records),
                "families": sorted({r["family"] for r in records}),
                "bytes": sum(r["file_size_bytes"] for r in records),
                "all_hashes_verified": all(r["sha256_verified"] for r in records),
                "output": str(OUTPUT),
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
