"""Candidate C benign-DLL coverage analysis (the decisive pre-training gate).

Compares the NEW benign corpus against the reserved 120-assembly NuGet
holdout across the dimensions that caused B1/B2 to fail:
  EXE vs DLL, I386 vs AMD64, runtime generation (from CLR struct + metadata
  version string), package/source, file size, and key metadata dimensions
  (generic counts, InterfaceImpl, entrypoint presence).

Gate: the holdout's characteristic profile (no entrypoint, generic-heavy)
must be representable in the new training data before training proceeds.
Writes candidate_c/dataset/coverage_analysis.json + prints gate verdict.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import numpy as np

BASE = Path("D:/MalGuard/experiments/dotnet_model_improvement_2026-11-14")
CC = BASE / "candidate_c"
N_META = 96
sys.path.insert(0, str(BASE / "candidate_b" / "schema"))
from dotnet_metadata_v1 import FEATURE_NAMES  # noqa: E402

IX = {n: i for i, n in enumerate(FEATURE_NAMES)}
KEY = ["clr_has_entrypoint", "t_genericparam", "t_interfaceimpl", "t_methodspec",
       "t_typespec", "t_typedef", "r_typeref_per_typedef", "clr_runtime_major"]


def main() -> None:
    manifest = [json.loads(l) for l in open(CC / "splits" / "split_manifest_c.jsonl", encoding="utf-8")]
    Xm = np.fromfile(CC / "features" / "X_meta.f64", dtype="<f8").reshape(len(manifest), N_META)
    Xp = np.fromfile(CC / "features" / "X_pe.f64", dtype="<f8").reshape(len(manifest), 373)
    import pefile
    MACHINE_IX = None
    # machine from c_rows records
    machines = np.array([m.get("machine") or 0 for m in manifest])

    benign = [i for i, m in enumerate(manifest) if m["label"] == "benign"]
    prev = [i for i in benign if manifest[i]["row_kind"] == "previous_corpus"]
    sa = [i for i in benign if manifest[i]["row_kind"] == "source_a"]
    sb = [i for i in benign if manifest[i]["row_kind"] == "source_b"]

    def prof(rows, tag):
        X = Xm[rows]
        kinds = {}
        for i in rows:
            kinds[manifest[i].get("kind", "?")] = kinds.get(manifest[i].get("kind", "?"), 0) + 1
        amd = int((machines[rows] == 34404).sum())
        out = {"n": len(rows), "kind_counts": kinds, "amd64_n": amd,
               "runtime_gen": {}}
        rg = {}
        for i in rows:
            r = manifest[i].get("runtime")
            if not r:
                r = f"{Xm[i, IX['clr_runtime_major']]:.0f}.{Xm[i, IX['clr_runtime_minor']]:.0f}"
            rg[r] = rg.get(r, 0) + 1
        out["runtime_gen"] = dict(sorted(rg.items(), key=lambda kv: -kv[1])[:8])
        out["key_features_mean"] = {k: round(float(X[:, IX[k]].mean()), 3) for k in KEY}
        out["entrypoint_present_frac"] = float((X[:, IX["clr_has_entrypoint"]] > 0).mean())
        return out

    analysis = {
        "benign_previous_corpus": prof(prev, "prev"),
        "benign_source_a": prof(sa, "a"),
        "benign_source_b": prof(sb, "b"),
        "benign_all_new": prof(sa + sb, "new"),
        "malicious_all": prof([i for i, m in enumerate(manifest) if m["label"] == "malicious"], "mal"),
    }

    # reserved holdout profile
    import io
    from contextlib import redirect_stderr, redirect_stdout
    sys.path.insert(0, str(BASE / "candidate_b"))
    from extractor.extract import extract_features
    from dotnet_metadata_v1 import missing_vector
    hm = json.load(open(BASE / "candidate_b" / "external_holdout" / "nuget_holdout_manifest_v2.json", encoding="utf-8"))
    kept = [f for f in hm["files"] if f.get("saved_v2") and f.get("sha_verified")]
    Xh = np.empty((len(kept), N_META))
    for i, f in enumerate(kept):
        sink = io.StringIO()
        with redirect_stdout(sink), redirect_stderr(io.StringIO()):
            v, d = extract_features(Path(f["saved_v2"]).read_bytes())
        Xh[i] = v if d["ok"] else missing_vector()
    hold = {"n": len(kept),
            "entrypoint_present_frac": float((Xh[:, IX["clr_has_entrypoint"]] > 0).mean()),
            "key_features_mean": {k: round(float(Xh[:, IX[k]].mean()), 3) for k in KEY}}
    analysis["reserved_holdout_profile"] = hold

    # gate: fraction of holdout rows whose key-feature profile is inside the
    # new benign corpus's per-feature 10-90 range
    Xn = Xm[sa + sb]
    lo, hi = np.percentile(Xn, [10, 90], axis=0)
    idxs = [IX[k] for k in KEY]
    inside = np.mean([np.mean((Xh[:, idxs] >= lo[idxs]) & (Xh[:, idxs] <= hi[idxs]), axis=1) >= 0.6])
    analysis["gate_holdout_rows_represented_frac"] = float(inside)
    analysis["gate_verdict"] = ("PASS" if inside >= 0.7 else
                                "MARGINAL" if inside >= 0.5 else "FAIL")

    (CC / "dataset").mkdir(exist_ok=True)
    json.dump(analysis, open(CC / "dataset" / "coverage_analysis.json", "w"), indent=1)
    print(json.dumps(analysis["benign_all_new"], indent=1)[:600])
    print("holdout:", hold)
    print("GATE:", analysis["gate_verdict"], "| represented frac:", round(float(inside), 3))


if __name__ == "__main__":
    main()
