"""Pre-activation review: 469-feature pipeline compatibility audit.

Checks determinism, dimensionality, schema IDs, malformed-input safety,
native-PE handling, NaN/inf hygiene, train/inference preprocessing parity and
static-only extraction. Benign fixtures only; nothing is executed.
Writes feature_pipeline_audit.json.
"""
from __future__ import annotations

import hashlib
import io
import json
import struct
import sys
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

import numpy as np

ROOT = Path("D:/MalGuard")
BASE = ROOT / "experiments" / "dotnet_model_improvement_2026-11-14"
CB = BASE / "candidate_b"
OUT = BASE / "candidate_c_pre_activation_review"
OUT.mkdir(exist_ok=True)

sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(CB))

from schema.dotnet_metadata_v1 import N_FEATURES, missing_vector, schema_id  # noqa: E402
from extractor.extract import extract_features  # noqa: E402
from malguard.ml.pe_schema import PE_SCHEMA  # noqa: E402
from malguard.ml.universal_features import extract_raw_features  # noqa: E402
from malguard.ml.pe_features import flatten_pe_features  # noqa: E402

PE_NAMES = list(PE_SCHEMA.feature_names)
out: dict = {"checks": {}, "failures": []}


def pe_vec(data: bytes) -> list[float]:
    flat = flatten_pe_features(extract_raw_features(data))
    return [float(flat.get(n, 0.0)) for n in PE_NAMES]


def meta_vec(data: bytes):
    sink = io.StringIO()
    with redirect_stdout(sink), redirect_stderr(io.StringIO()):
        vec, diag = extract_features(data)
    return vec, diag


def full_vec(data: bytes) -> np.ndarray:
    return np.asarray(pe_vec(data) + list(meta_vec(data)[0]), dtype="<f8")


# ---- fixtures (benign only) -------------------------------------------------
hm = json.load(open(BASE / "candidate_b" / "external_holdout" / "nuget_holdout_manifest_v2.json", encoding="utf-8"))
dll_path = next(Path(f["saved_v2"]) for f in hm["files"] if Path(f["saved_v2"]).exists())
dll_data = dll_path.read_bytes()
# a benign managed EXE from the previous corpus
def _is_managed_exe(l: str) -> bool:
    r = json.loads(l)
    return r.get("label") == "benign" and r.get("kind") == "managed_exe"


exe_row = next(json.loads(l) for l in open(BASE / "candidate_c" / "features" / "c_rows.jsonl", encoding="utf-8")
               if _is_managed_exe(l))
exe_path = Path(exe_row["path"])
exe_data = exe_path.read_bytes()

# 1. determinism
v1, v2 = full_vec(dll_data), full_vec(dll_data)
out["checks"]["determinism_dll"] = bool(np.array_equal(v1, v2))
v3, v4 = full_vec(exe_data), full_vec(exe_data)
out["checks"]["determinism_exe"] = bool(np.array_equal(v3, v4))
out["checks"]["dll_fixture"] = {"path": str(dll_path), "sha256": hashlib.sha256(dll_data).hexdigest()}
out["checks"]["exe_fixture"] = {"path": str(exe_path), "sha256": hashlib.sha256(exe_data).hexdigest()}

# 2. dimensionality + schema
out["checks"]["n_pe_features"] = len(PE_NAMES)
out["checks"]["n_meta_features"] = N_FEATURES
out["checks"]["total"] = len(PE_NAMES) + N_FEATURES
out["checks"]["pe_schema_n"] = len(PE_SCHEMA.feature_names)
out["checks"]["meta_schema_id"] = schema_id()
out["checks"]["meta_schema_id_matches_record"] = schema_id() == "2fa0eee5d754d14f"

# 3. model receives 469 and predicts
import joblib  # noqa: E402
model = joblib.load(BASE / "candidate_c" / "candidate_c2" / "candidate_c2_v0.1.0.joblib")
p = float(model.predict_proba(v1.reshape(1, -1))[0, 1])
out["checks"]["model_predicts_on_469"] = True
out["checks"]["benign_dll_fixture_score"] = p
out["checks"]["benign_dll_below_threshold"] = p < 0.05529586085077469
p_exe = float(model.predict_proba(v3.reshape(1, -1))[0, 1])
out["checks"]["benign_exe_fixture_score"] = p_exe

# 4. malformed inputs fail safe
malformed = {
    "empty": b"",
    "garbage": b"\x00" * 4096,
    "text_not_pe": b"This is not a PE file. " * 100,
    "mz_only": b"MZ",
    "mz_truncated_header": b"MZ" + b"\x00" * 100,
    "mz_with_bogus_pe_offset": b"MZ" + b"\x00" * 58 + struct.pack("<I", 0xDEADBEEF) + b"\x00" * 400,
    "valid_pe_header_truncated_body": None,  # built below
}
# a syntactically valid tiny PE with no CLR directory (native-ish)
dos = b"MZ" + b"\x00" * 58 + struct.pack("<I", 0x40) + b"PE\x00\x00" + b"\x00" * 20
malformed["valid_pe_header_truncated_body"] = dos + b"\x00" * 512

mal_results = {}
for name, data in malformed.items():
    entry = {}
    try:
        pv = pe_vec(data)
        entry["pe_ok"] = True
        entry["pe_len"] = len(pv)
        entry["pe_finite"] = bool(np.isfinite(np.asarray(pv, dtype="<f8")).all())
    except Exception as e:  # noqa: BLE001
        entry["pe_ok"] = False
        entry["pe_error"] = f"{type(e).__name__}: {e}"[:200]
    try:
        mv, diag = meta_vec(data)
        entry["meta_ok"] = True
        entry["meta_len"] = len(mv)
        entry["meta_is_missing_vector"] = mv == missing_vector()
        entry["meta_diag_ok_false"] = diag.get("ok") is False if isinstance(diag, dict) else None
    except Exception as e:  # noqa: BLE001
        entry["meta_ok"] = False
        entry["meta_error"] = f"{type(e).__name__}: {e}"[:200]
    mal_results[name] = entry
out["malformed_inputs"] = mal_results

# 5. native PE (real, no CLR) must not be treated as managed: use a native fixture
native_row = None
for line in open(BASE / "candidate_c" / "dataset" / "source_a_triage.jsonl", encoding="utf-8"):
    r = json.loads(line)
    if r["class"] == "native_dll":
        native_row = r
        break
if native_row:
    nd = (Path("D:/MalGuard-ResearchData/dotnet_candidate_c/source_a_muharrem") / native_row["file"]).read_bytes()
    mv, diag = meta_vec(nd)
    out["checks"]["native_pe"] = {
        "fixture": native_row["file"],
        "meta_is_missing_vector": mv == missing_vector(),
        "diag_ok": diag.get("ok"),
        "note": "native PE without CLR directory maps to the documented missing vector",
    }

# 6. NaN/inf hygiene on real fixtures
for label, v in (("dll", v1), ("exe", v3)):
    out["checks"][f"{label}_vector_finite"] = bool(np.isfinite(v).all())
    out["checks"][f"{label}_vector_len"] = int(v.size)

# 7. train/inference parity: rebuild one training row's vector from its file bytes
#    and compare against the stored matrix row.
rows = [json.loads(l) for l in open(BASE / "candidate_c" / "features" / "c_rows.jsonl", encoding="utf-8")]
n = len(rows)
Xp = np.fromfile(BASE / "candidate_c" / "features" / "X_pe.f64", dtype="<f8").reshape(n, 373)
Xm = np.fromfile(BASE / "candidate_c" / "features" / "X_meta.f64", dtype="<f8").reshape(n, 96)
check_row = next(r for r in rows if r["row_kind"] == "source_b")
rd = Path(check_row["path"]).read_bytes()
stored = np.hstack([Xp[check_row["row"]], Xm[check_row["row"]]])
recomputed = full_vec(rd)
diff = float(np.abs(stored - recomputed).max())
out["checks"]["train_inference_parity"] = {
    "row": check_row["row"], "max_abs_diff": diff, "identical": bool(diff == 0.0),
    "fixture_sha256": hashlib.sha256(rd).hexdigest(),
}

# 8. static-only: code-level assertion
src = (CB / "extractor" / "extract.py").read_text(encoding="utf-8")
banned = ("subprocess", "os.system", "Popen", "ctypes.windll", "CreateProcess")
out["checks"]["extractor_static_only"] = {b: (b in src) for b in banned}
out["checks"]["extractor_header_claim"] = src.splitlines()[1].strip()[:100]

out["verdict"] = "PASS" if (out["checks"]["determinism_dll"] and out["checks"]["determinism_exe"]
                            and out["checks"]["total"] == 469
                            and out["checks"]["meta_schema_id_matches_record"]
                            and out["checks"]["train_inference_parity"]["identical"]
                            and all(e.get("meta_ok", False) or e.get("meta_len") == 96
                                    for e in mal_results.values())) else "REVIEW"
(OUT / "feature_pipeline_audit.json").write_text(json.dumps(out, indent=1), encoding="utf-8")
print(json.dumps({k: out["checks"][k] for k in
                  ("determinism_dll", "determinism_exe", "total", "meta_schema_id",
                   "benign_dll_fixture_score", "benign_dll_below_threshold",
                   "benign_exe_fixture_score", "train_inference_parity")},
                 indent=1))
print("malformed meta results:", json.dumps({k: (v.get("meta_ok"), v.get("meta_len"), v.get("meta_error")) for k, v in mal_results.items()}, indent=1))
print("verdict:", out["verdict"])
