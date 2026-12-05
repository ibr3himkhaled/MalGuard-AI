"""MOD2SAD MB metadata sweep v2 — threaded, resumable.

Skips every hash already recorded in mod2sad_mb_lookup.jsonl, then queries the
remaining benign+malicious hashes with a small worker pool (5 threads, ~1-2
requests/second aggregate, metadata-only get_info). Appends results; collects
PowerPoint-family candidates.
"""
import io
import json
import sys
import threading
import time
import urllib.parse
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, r"D:\MalGuard\experiments\powerpoint_model")
import mb_client  # noqa: E402

MOD = Path(r"E:\MalGuard-Data\powerpoint\manifests\mod2sad")
OUT = Path(r"E:\MalGuard-Data\powerpoint\manifests\mod2sad_mb_lookup.jsonl")
PPT_OUT = Path(r"E:\MalGuard-Data\powerpoint\manifests\mod2sad_ppt_candidates.json")
PPT_TYPES = {"ppt", "pptx", "pptm", "ppam", "pps"}

write_lock = threading.Lock()
done_count = 0
ppt_found: list[dict] = []


def read_list(p: Path) -> list[str]:
    return [l.strip().lower() for l in p.read_text(
        encoding="utf-8").splitlines() if l.strip()]


def lookup(args) -> None:
    global done_count
    h, label = args
    try:
        r = mb_client.post({"query": "get_info", "hash": h})
        rows = r.get("data") or []
    except Exception as e:  # noqa: BLE001
        rows = [{"error": f"{type(e).__name__}: {e}"}]
    if rows:
        d = rows[0]
        rec = {
            "sha256": h, "mod2sad_label": label,
            "mb_file_type": (d.get("file_type") or "").lower(),
            "mime": d.get("file_type_mime"),
            "name": d.get("file_name"),
            "tags": d.get("tags"),
            "sig": d.get("signature"),
            "size": d.get("file_size"),
        }
        if rec["mb_file_type"] in PPT_TYPES:
            with write_lock:
                ppt_found.append(rec)
    else:
        rec = {"sha256": h, "mod2sad_label": label, "on_mb": False}
    with write_lock:
        with open(OUT, "a", encoding="utf-8") as f:
            f.write(json.dumps(rec) + "\n")
        done_count += 1
        if done_count % 500 == 0:
            print(f"{done_count} new lookups, ppt candidates this run: "
                  f"{len(ppt_found)}", flush=True)
            PPT_OUT.write_text(
                json.dumps(ppt_found + existing_ppt, indent=1), encoding="utf-8")
    time.sleep(0.05)


if OUT.exists():
    done_shas = set()
    existing_ppt = []
    for line in OUT.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        r = json.loads(line)
        done_shas.add(r["sha256"])
        if r.get("mb_file_type") in PPT_TYPES:
            existing_ppt.append(r)
else:
    done_shas, existing_ppt = set(), []

tasks: list[tuple[str, str]] = []
for p in sorted(MOD.glob("*.txt")):
    if p.name in ("requirements.txt",):
        continue
    label = "benign" if "benign" in p.name.lower() else "malicious"
    for h in read_list(p):
        if h not in done_shas:
            tasks.append((h, label))
print(f"already recorded: {len(done_shas)}; remaining tasks: {len(tasks)}")

with ThreadPoolExecutor(max_workers=5) as pool:
    for _ in pool.map(lookup, tasks):
        pass

# merge and write the final ppt candidate list
final_ppt = list(existing_ppt)
seen = {r["sha256"] for r in final_ppt}
final_ppt += [r for r in ppt_found if r["sha256"] not in seen]
PPT_OUT.write_text(json.dumps(final_ppt, indent=1), encoding="utf-8")
print(f"SWEEP COMPLETE: {done_count} new lookups; ppt candidates total: "
      f"{len(final_ppt)}")
