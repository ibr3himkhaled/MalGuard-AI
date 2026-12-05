"""Candidate C Source A acquisition: MuharremAsln/Benign-Dataset.

Downloads all 8,900 .train blobs (3.94 GiB) to
D:/MalGuard-ResearchData/dotnet_candidate_c/source_a_muharrem/ with
SHA-256 hashing and a per-file manifest. Raw files stay outside Git.
Nothing is executed. Retries with backoff; resumable (skips existing
files whose size matches the API-reported size).
"""
from __future__ import annotations

import hashlib
import json
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

import requests

OUT = Path("D:/MalGuard-ResearchData/dotnet_candidate_c/source_a_muharrem")
OUT.mkdir(parents=True, exist_ok=True)
MANIFEST = Path("D:/MalGuard/experiments/dotnet_model_improvement_2026-11-14/candidate_c/dataset/source_a_manifest.jsonl")

BASE = "https://raw.githubusercontent.com/MuharremAsln/Benign-Dataset/main/"
REPO = "MuharremAsln/Benign-Dataset"


def list_files():
    r = requests.get(f"https://api.github.com/repos/{REPO}/git/trees/main?recursive=1",
                     timeout=30, headers={"Accept": "application/vnd.github+json"})
    r.raise_for_status()
    return [e for e in r.json()["tree"]
            if e["type"] == "blob" and e["path"].endswith(".train")]


def fetch(entry):
    name = Path(entry["path"]).name
    dest = OUT / name
    want = entry["size"]
    data = None
    if dest.exists() and dest.stat().st_size == want:
        data = dest.read_bytes()
    for attempt in range(4):
        try:
            if data is None:
                url = BASE + requests.utils.quote(entry["path"])
                r = requests.get(url, timeout=300)
                r.raise_for_status()
                if len(r.content) != want:
                    raise IOError(f"size mismatch {len(r.content)} != {want}")
                data = r.content
            break
        except Exception:
            if attempt == 3:
                return {"path": entry["path"], "error": "download_failed"}
            time.sleep(2 ** attempt)
    dest.write_bytes(data)
    return {"path": entry["path"], "file": name, "size": want,
            "sha256": hashlib.sha256(data).hexdigest()}


def main():
    files = list_files()
    print("files to acquire:", len(files))
    done = 0
    errs = 0
    t0 = time.perf_counter()
    with open(MANIFEST, "w", encoding="utf-8") as mf:
        with ThreadPoolExecutor(max_workers=12) as ex:
            futs = {ex.submit(fetch, e): e for e in files}
            for fut in as_completed(futs):
                rec = fut.result()
                mf.write(json.dumps(rec) + "\n")
                if "error" in rec:
                    errs += 1
                done += 1
                if done % 500 == 0:
                    print(f"  {done}/{len(files)} errs={errs} {done/(time.perf_counter()-t0):.1f}/s")
    print(f"DONE {done} errs={errs} in {time.perf_counter()-t0:.0f}s -> {MANIFEST}")


if __name__ == "__main__":
    main()
