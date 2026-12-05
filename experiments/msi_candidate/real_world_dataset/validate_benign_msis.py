"""Validate downloaded WinGet MSI files with MalGuard's structural analyzer.

Each file is validated in a child process with a hard timeout so a malformed or
locked file can never wedge the whole batch. Outputs a JSONL validation record
per file under experiments/msi_candidate/real_world_dataset/.
"""
import hashlib
import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
BENIGN_DIR = Path("D:/MalGuard_Datasets/MSI_Research/benign")
OUT_DIR = Path(__file__).resolve().parent
OUT_PATH = OUT_DIR / "benign_msi_validation.jsonl"
PER_FILE_TIMEOUT_SECONDS = 30

CHILD = r"""
import json, sys
from pathlib import Path
sys.path.insert(0, r'{repo}')
from malguard.analyzers.msi.package import inspect_msi_file
p = Path(sys.argv[1])
s = inspect_msi_file(p)
print(json.dumps({{
    "inventory_readable": bool(s.inventory_readable),
    "confirmed": bool(s.confirmed),
    "summary_information_stream": getattr(s, "summary_information_stream", None),
    "system_stream_names": list(getattr(s, "system_stream_names", []) or []),
    "recognized_tables": list(getattr(s, "recognized_tables", []) or []),
    "mangled_string_pool_present": bool(getattr(s, "mangled_string_pool_present", False)),
    "mangled_table_streams_present": bool(getattr(s, "mangled_table_streams_present", False)),
    "stream_count": getattr(s, "stream_count", None),
    "file_size": getattr(s, "file_size", None),
    "window_truncated": bool(getattr(s, "window_truncated", False)),
    "structural_warnings": list(getattr(s, "structural_warnings", []) or []),
}}))
""".format(repo=str(REPO).replace("\\", "\\\\"))


def safe_print(message):
    sys.stdout.buffer.write(str(message).encode("utf-8", errors="replace") + b"\n")
    sys.stdout.buffer.flush()


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def validate(path):
    try:
        proc = subprocess.run(
            [sys.executable, "-c", CHILD, str(path)],
            capture_output=True,
            timeout=PER_FILE_TIMEOUT_SECONDS,
        )
    except subprocess.TimeoutExpired:
        return {"status": "timeout", "confirmed": False, "inventory_readable": False}
    if proc.returncode != 0:
        return {
            "status": "error",
            "confirmed": False,
            "inventory_readable": False,
            "error": proc.stderr.decode("utf-8", errors="replace")[-800:],
        }
    try:
        result = json.loads(proc.stdout.decode("utf-8", errors="replace").strip().splitlines()[-1])
    except Exception as exc:
        return {"status": "parse_error", "confirmed": False, "inventory_readable": False, "error": str(exc)}
    result["status"] = "confirmed_msi" if result.get("confirmed") else "not_confirmed_msi"
    return result


def main():
    files = sorted(BENIGN_DIR.glob("*.msi"))
    safe_print(f"Scanning {len(files)} files in {BENIGN_DIR}")

    records = []
    seen = {}
    confirmed_unique = 0

    for index, path in enumerate(files, 1):
        try:
            digest = sha256_file(path)
        except OSError as exc:
            safe_print(f"[{index}/{len(files)}] {path.name}: unreadable ({exc})")
            continue

        duplicate_of = seen.get(digest)
        result = validate(path)
        if result.get("confirmed") and duplicate_of is None:
            confirmed_unique += 1

        record = {
            "sha256": digest,
            "file_name": path.name,
            "file_size_bytes": path.stat().st_size,
            "local_path": str(path),
            "structure": result,
            "duplicate": duplicate_of is not None,
            "duplicate_of": duplicate_of,
            "validated_at": datetime.now(timezone.utc).isoformat(),
        }
        records.append(record)
        seen[digest] = path.name
        safe_print(
            f"[{index}/{len(files)}] {path.name[:52]:52} "
            f"status={result.get('status')} dup={record['duplicate']}"
        )

    with open(OUT_PATH, "w", encoding="utf-8") as f:
        for record in records:
            f.write(json.dumps(record, ensure_ascii=False) + "\n")

    total_size = sum(r["file_size_bytes"] for r in records)
    safe_print("")
    safe_print(f"Files scanned: {len(records)}")
    safe_print(f"Unique files: {len(seen)}")
    safe_print(f"Unique confirmed MSI: {confirmed_unique}")
    safe_print(f"Total bytes: {total_size}")
    safe_print(f"Output: {OUT_PATH}")


if __name__ == "__main__":
    main()
