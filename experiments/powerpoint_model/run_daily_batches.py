"""Sequentially harvest several MalwareBazaar daily batches for pptx yield."""
import subprocess
import sys

DAYS = ["2026-11-13", "2026-11-12", "2026-11-11", "2026-11-10",
        "2026-11-07", "2026-11-06", "2026-11-05"]
PY = r"D:\MalGuard\.venv\Scripts\python.exe"
SCRIPT = r"D:\MalGuard\experiments\powerpoint_model\harvest_mb_daily.py"

for day in DAYS:
    print(f"=== daily batch {day} ===", flush=True)
    proc = subprocess.run(
        [PY, "-X", "utf8", "-u", SCRIPT, day],
        capture_output=True, text=True, encoding="utf-8", errors="replace",
    )
    tail = (proc.stdout or "").strip().splitlines()[-4:]
    print("\n".join(tail), flush=True)
    if proc.returncode != 0:
        print("stderr:", (proc.stderr or "")[-400:], flush=True)
print("ALL DAYS DONE", flush=True)
