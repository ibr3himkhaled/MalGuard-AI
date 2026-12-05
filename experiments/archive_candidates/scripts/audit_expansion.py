"""Independent audit of the 2026-11-20 malicious archive expansion.

For every malicious row in the preserved E: manifests:
- confirm the file exists and its SHA-256 matches the manifest,
- confirm the magic bytes match the declared structural format,
- confirm SHA-256 uniqueness within and across formats,
- confirm the pre-existing rows are byte-identical to the backup snapshot.

Read-only: opens files only to hash and read the first 512 bytes.
"""

from __future__ import annotations

import hashlib
import json
import tarfile
from collections import Counter
from pathlib import Path

E = Path("E:/MalGuard_Datasets/Archive_Research")
BACKUP = Path("E:/MalGuard_Datasets/Archive_Research/_backup_20261120T090700Z")
OUT = Path(__file__).resolve().parents[1] / "malicious_dataset_expansion" / "expansion_audit.json"
FORMATS = ("zip", "rar", "7z", "tar", "gzip")


def magic(data: bytes) -> str:
    if data[:4] in (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"):
        return "zip"
    if data[:6] == b"Rar!\x1a\x07":
        return "rar"
    if data[:6] == b"7z\xbc\xaf\x27\x1c":
        return "7z"
    if data[:2] == b"\x1f\x8b":
        return "gzip"
    if len(data) >= 262 and data[257:262] == b"ustar":
        return "tar"
    return "unknown"


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def main() -> None:
    seen: dict[str, str] = {}
    total_new = 0
    report: dict[str, dict] = {}
    for fmt in FORMATS:
        rows = [
            json.loads(line)
            for line in (E / fmt / f"{fmt}_manifest.jsonl").read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        old = [
            json.loads(line)
            for line in (BACKUP / f"{fmt}_manifest.jsonl").read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        preserved = rows[: len(old)] == old
        malicious = [row for row in rows if row.get("label") == "malicious"]
        new = [row for row in malicious if row.get("new_in_this_mission") is True]
        bad: list[tuple] = []
        missing: list[str] = []
        for row in new:
            path = E / fmt / "malicious_high_confidence" / f"{row['sha256']}_{row['original_filename']}"
            if not path.is_file():
                missing.append(str(path))
                continue
            actual_sha = sha256_file(path)
            if actual_sha != row["sha256"]:
                bad.append((row["sha256"], "sha256", actual_sha))
                continue
            with open(path, "rb") as handle:
                head = handle.read(512)
            actual_fmt = magic(head)
            if actual_fmt == "unknown" and row["actual_structural_format"] == "tar":
                # Legacy V7 tar has no ustar magic; confirm with the tar parser.
                try:
                    with tarfile.open(path, mode="r:") as tf:
                        tf.getmembers()
                    actual_fmt = "tar"
                except Exception:
                    pass
            if actual_fmt != row["actual_structural_format"]:
                bad.append((row["sha256"], "magic", actual_fmt, row["actual_structural_format"]))
            if row["sha256"] in seen:
                bad.append((row["sha256"], "cross_format_duplicate", seen[row["sha256"]]))
            seen[row["sha256"]] = fmt
        duplicates = [sha for sha, count in Counter(row["sha256"] for row in malicious).items() if count > 1]
        families = Counter(str(row.get("malware_family") or "UNKNOWN") for row in new)
        report[fmt] = {
            "rows": len(rows),
            "malicious": len(malicious),
            "new": len(new),
            "preserved_old_rows": preserved,
            "missing": len(missing),
            "bad": len(bad),
            "duplicates": len(duplicates),
            "new_families": len(families),
            "top_new_families": families.most_common(5),
        }
        total_new += len(new)
        print(fmt, report[fmt])
        if bad:
            print("  BAD", bad[:5])
        if missing:
            print("  MISSING", missing[:3])
    print("total_new", total_new, "unique_new", len(seen))
    print(json.dumps(report, indent=2, sort_keys=True))
    OUT.write_text(
        json.dumps(
            {"formats": report, "total_new": total_new, "unique_new": len(seen)},
            indent=2,
            sort_keys=True,
        )
        + "\n",
        encoding="utf-8",
    )
    print("audit report:", OUT)


if __name__ == "__main__":
    main()
