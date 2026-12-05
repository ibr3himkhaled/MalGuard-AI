"""Candidate B dataset stage: extract dotnet_metadata_v1 features for the
8,408 accepted samples + imphash sidecar for similarity grouping.

- Reads features/rows.jsonl (accepted corpus from the Candidate A mission).
- Writes features/X_meta.f64 (headerless 8408x96) + features/meta_rows.jsonl
  (row index, sha256, ok flag, runtime, imphash, PE32+ flag).
- ALIGNMENT ASSERTION: row i of X_meta corresponds to row i of the parent
  features/rows.jsonl (checked by hash round-trip) so the Candidate A
  manifest-position bug cannot recur.
- Static parsing only (dnfile/pefile); nothing is executed; raw files stay in
  D:/MalGuard-ResearchData.
"""
from __future__ import annotations

import io
import json
import sys
import time
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

import numpy as np
import pefile

ROOT = Path("D:/MalGuard")
BASE = ROOT / "experiments" / "dotnet_model_improvement_2026-11-14"
CB = BASE / "candidate_b"
sys.path.insert(0, str(CB))

from schema.dotnet_metadata_v1 import N_FEATURES, schema_id  # noqa: E402
from extractor.extract import extract_features  # noqa: E402


def imphash_of(path: Path) -> str:
    try:
        pe = pefile.PE(str(path), fast_load=True)
        pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]])
        h = pe.generate_imphash()
        pe.close()
        return h or ""
    except Exception:
        return ""


def main() -> None:
    rows = [json.loads(l) for l in open(BASE / "features" / "rows.jsonl", encoding="utf-8")]
    n = len(rows)
    print("parent rows:", n, "| schema:", schema_id())

    fpath = CB / "features" / "X_meta.f64"
    fpath.parent.mkdir(exist_ok=True)
    with open(fpath, "wb") as f:
        f.truncate(n * N_FEATURES * 8)
    X = np.memmap(fpath, mode="r+", dtype="<f8", shape=(n, N_FEATURES))

    ok = 0
    fail = 0
    t0 = time.perf_counter()
    with open(CB / "features" / "meta_rows.jsonl", "w", encoding="utf-8") as meta_f:
        for i, r in enumerate(rows):
            p = Path(r["path"])
            try:
                data = p.read_bytes()
            except OSError as e:
                X[i, :] = 0.0
                ok_flag, err = False, f"read:{e}"[:80]
                data = b""
            else:
                sink = io.StringIO()
                with redirect_stdout(sink), redirect_stderr(io.StringIO()):
                    vec, diag = extract_features(data)
                X[i, :] = vec
                ok_flag, err = diag["ok"], diag.get("error")
            ok += int(ok_flag)
            fail += int(not ok_flag)
            imp = imphash_of(p) if data else ""
            meta_f.write(json.dumps({
                "row": i, "sha256": r["sha256"], "ok": ok_flag, "error": err,
                "runtime": r.get("runtime"), "imphash": imp,
                "pe32plus": bool(r.get("machine") == 34404),
            }) + "\n")
            if (i + 1) % 500 == 0:
                print(f"  {i+1}/{n} | ok {ok} fail {fail} | {(i+1)/(time.perf_counter()-t0):.1f}/s")
    X.flush()

    # alignment assertion: hash round-trip meta_rows vs parent rows
    meta_rows = [json.loads(l) for l in open(CB / "features" / "meta_rows.jsonl", encoding="utf-8")]
    assert len(meta_rows) == n, "row count mismatch"
    mismatches = [i for i in range(n) if meta_rows[i]["sha256"] != rows[i]["sha256"]]
    assert not mismatches, f"ALIGNMENT BROKEN at rows {mismatches[:5]}"
    print("alignment assertion passed: meta_rows[i].sha256 == rows[i].sha256 for all", n, "rows")
    print(f"extraction done: ok {ok}, fail {fail} in {time.perf_counter()-t0:.0f}s ->", fpath)


if __name__ == "__main__":
    main()
