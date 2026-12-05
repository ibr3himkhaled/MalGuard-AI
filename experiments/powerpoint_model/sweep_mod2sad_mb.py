"""MOD2SAD Phase 3: metadata-only recovery sweep.

For every MOD2SAD A-1 hash, query MalwareBazaar get_info (single hash, metadata
only) and record the declared file type/MIME/tags. Collect all PowerPoint-family
candidates for selective targeted download. No binaries downloaded here.

Runs benign list first (small), then the malicious list. Skips nothing; local
matches are joined later by hash.
"""
import json
import sys
import time
from pathlib import Path

sys.path.insert(0, r"D:\MalGuard\experiments\powerpoint_model")
from mb_client import post  # noqa: E402

MOD = Path(r"E:\MalGuard-Data\powerpoint\manifests\mod2sad")
OUT = Path(r"E:\MalGuard-Data\powerpoint\manifests\mod2sad_mb_lookup.jsonl")
PPT_TYPES = {"ppt", "pptx", "pptm", "ppam", "pps"}
PPT_OUT = Path(r"E:\MalGuard-Data\powerpoint\manifests\mod2sad_ppt_candidates.json")

benign = MOD / "benign.txt"
malicious_files = sorted(p for p in MOD.glob("*.txt")
                         if p.name != "benign.txt" and p.name != "requirements.txt")

ppt_candidates: list[dict] = []
done = 0

state_p = MOD / "_sweep_state.json"
state = json.loads(state_p.read_text(encoding="utf-8")) if state_p.exists() else {
    "mode": "benign", "next_list": 0, "done": 0}


def process(hashes: list[str], label: str) -> None:
    global done
    for h in hashes:
        try:
            r = post({"query": "get_info", "hash": h})
            rows = r.get("data") or []
        except Exception as e:  # noqa: BLE001
            rows = [{"error": f"{type(e).__name__}: {e}"}]
        if rows:
            d = rows[0]
            ft = (d.get("file_type") or "").lower()
            rec = {
                "sha256": h, "mod2sad_label": label,
                "mb_file_type": ft,
                "mime": d.get("file_type_mime"),
                "name": d.get("file_name"),
                "tags": d.get("tags"),
                "sig": d.get("signature"),
                "size": d.get("file_size"),
            }
            if ft in PPT_TYPES:
                ppt_candidates.append(rec)
            OUT.write_text(json.dumps(rec) + "\n", encoding="utf-8") if False else None
            with open(OUT, "a", encoding="utf-8") as f:
                f.write(json.dumps(rec) + "\n")
        else:
            with open(OUT, "a", encoding="utf-8") as f:
                f.write(json.dumps({"sha256": h, "mod2sad_label": label,
                                    "on_mb": False}) + "\n")
        done += 1
        if done % 500 == 0:
            print(f"{done} lookups, ppt candidates so far: {len(ppt_candidates)}",
                  flush=True)
            state.update({"mode": mode, "done": done})
            state_p.write_text(json.dumps(state), encoding="utf-8")
            PPT_OUT.write_text(json.dumps(ppt_candidates, indent=1), encoding="utf-8")
        time.sleep(0.22)


def read_list(p: Path) -> list[str]:
    return [l.strip().lower() for l in p.read_text(
        encoding="utf-8").splitlines() if l.strip()]


if state["mode"] == "benign":
    mode = "benign"
    print("sweep: MOD2SAD benign list")
    process(read_list(benign), "benign")
    state = {"mode": "malicious", "next_list": 0, "done": 0}
    state_p.write_text(json.dumps(state), encoding="utf-8")

for i, p in enumerate(malicious_files):
    if i < state.get("next_list", 0):
        continue
    print(f"sweep: malicious list {p.name}")
    process(read_list(p), "malicious")
    state = {"mode": "malicious", "next_list": i + 1, "done": 0}
    state_p.write_text(json.dumps(state), encoding="utf-8")

PPT_OUT.write_text(json.dumps(ppt_candidates, indent=1), encoding="utf-8")
print(f"SWEEP COMPLETE: {done} lookups in final run; ppt candidates: "
      f"{len(ppt_candidates)}")
