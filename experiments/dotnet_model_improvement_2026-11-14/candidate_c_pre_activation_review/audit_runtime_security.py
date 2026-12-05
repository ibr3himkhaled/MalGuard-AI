"""Pre-activation review: runtime/operational safety assessment (isolated, benign
fixtures only) + security/supply-chain review (inspection-based).

Writes runtime_safety_assessment.json and security_review.json.
Nothing production is loaded into a serving state; no sample is executed.
"""
from __future__ import annotations

import hashlib
import io
import json
import os
import sys
import tempfile
import time
import tracemalloc
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

import numpy as np

ROOT = Path("D:/MalGuard")
BASE = ROOT / "experiments" / "dotnet_model_improvement_2026-11-14"
CC = BASE / "candidate_c"
OUT = BASE / "candidate_c_pre_activation_review"
OUT.mkdir(exist_ok=True)
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(BASE / "candidate_b"))

import joblib  # noqa: E402

from schema.dotnet_metadata_v1 import N_FEATURES  # noqa: E402
from extractor.extract import extract_features  # noqa: E402
from malguard.ml.pe_schema import PE_SCHEMA  # noqa: E402
from malguard.ml.universal_features import extract_raw_features  # noqa: E402
from malguard.ml.pe_features import flatten_pe_features  # noqa: E402

PE_NAMES = list(PE_SCHEMA.feature_names)


def full_vec(data: bytes) -> np.ndarray:
    flat = flatten_pe_features(extract_raw_features(data))
    pe = [float(flat.get(nm, 0.0)) for nm in PE_NAMES]
    sink = io.StringIO()
    with redirect_stdout(sink), redirect_stderr(io.StringIO()):
        mv, _ = extract_features(data)
    return np.asarray(pe + list(mv), dtype="<f8")


art = CC / "candidate_c2" / "candidate_c2_v0.1.0.joblib"
runtime: dict = {"environment": {"python": sys.version.split()[0], "pid": os.getpid()},
                 "checks": {}}

# 1. load time
t0 = time.perf_counter()
model = joblib.load(art)
load_s = time.perf_counter() - t0
runtime["checks"]["model_load_seconds"] = round(load_s, 4)
runtime["checks"]["artifact_size_bytes"] = art.stat().st_size

# 2. inference latency on benign fixtures (extraction + predict), repeated
hm = json.load(open(BASE / "candidate_b" / "external_holdout" / "nuget_holdout_manifest_v2.json", encoding="utf-8"))
fixtures = [Path(f["saved_v2"]) for f in hm["files"][:6] if Path(f["saved_v2"]).exists()]
lat_extract, lat_infer = [], []
sizes = []
for p in fixtures:
    data = p.read_bytes()
    sizes.append(len(data))
    t0 = time.perf_counter()
    v = full_vec(data)
    lat_extract.append(time.perf_counter() - t0)
    t0 = time.perf_counter()
    model.predict_proba(v.reshape(1, -1))
    lat_infer.append(time.perf_counter() - t0)

runtime["checks"]["fixtures_n"] = len(fixtures)
runtime["checks"]["fixture_sizes_bytes"] = sizes
runtime["checks"]["extract_ms_mean"] = round(1000 * float(np.mean(lat_extract)), 2)
runtime["checks"]["extract_ms_max"] = round(1000 * float(np.max(lat_extract)), 2)
runtime["checks"]["infer_ms_mean"] = round(1000 * float(np.mean(lat_infer)), 3)
runtime["checks"]["infer_ms_max"] = round(1000 * float(np.max(lat_infer)), 3)

# 3. memory for a single full pipeline run (tracemalloc over extraction+predict)
data = fixtures[0].read_bytes()
tracemalloc.start()
v = full_vec(data)
model.predict_proba(v.reshape(1, -1))
cur, peak = tracemalloc.get_traced_memory()
tracemalloc.stop()
runtime["checks"]["pipeline_peak_mem_mb"] = round(peak / 1e6, 2)

# 4. repeated inference stability (same input -> same output, 20x)
v = full_vec(data)
scores = [float(model.predict_proba(v.reshape(1, -1))[0, 1]) for _ in range(20)]
runtime["checks"]["repeat_inference_stable"] = bool(max(scores) == min(scores))

# 5. malformed / large synthetic input behavior
big = fixtures[0].read_bytes() + b"\x00" * (200 * 1024 * 1024 // 1)  # ~200 MB benign-padded
t0 = time.perf_counter()
try:
    vb = full_vec(big)
    ok = bool(np.isfinite(vb).all())
    err = None
except Exception as e:  # noqa: BLE001
    ok, err = False, f"{type(e).__name__}: {e}"[:200]
runtime["checks"]["large_input_200mb"] = {
    "seconds": round(time.perf_counter() - t0, 2), "finite": ok, "error": err}
del big

# empty / garbage inputs through the full vector path (fail-safe check)
for name, b in (("empty", b""), ("garbage_64k", os.urandom(65536))):
    try:
        vv = full_vec(b)
        runtime["checks"][f"malformed_{name}"] = {"ok": bool(np.isfinite(vv).all()), "error": None}
    except Exception as e:  # noqa: BLE001
        runtime["checks"][f"malformed_{name}"] = {"ok": False, "error": f"{type(e).__name__}: {e}"[:200]}

runtime["checks"]["dependency_footprint"] = {
    "lightgbm": __import__("lightgbm").__version__,
    "sklearn": __import__("sklearn").__version__,
    "numpy": np.__version__,
    "joblib": __import__("joblib").__version__,
    "pefile": __import__("pefile").__version__,
    "dnfile": getattr(__import__("dnfile"), "__version__", "unknown"),
}
runtime["checks"]["compatibility_note"] = (
    "Candidate C2 trained and loaded with the repository's own LightGBMModel wrapper in the "
    "production venv (D:/MalGuard/.venv) with no environment change; loading is compatible.")
(OUT / "runtime_safety_assessment.json").write_text(json.dumps(runtime, indent=1), encoding="utf-8")
print(json.dumps(runtime["checks"], indent=1, default=str)[:2200])

# ---- security / supply-chain review (inspection + measured facts) -----------
import malguard.ml.models.lightgbm_model as lm  # noqa: E402

security = {
    "model_artifact_storage": {
        "path": str(art),
        "sha256_recorded_in_candidate_record": True,
        "production_registry_hash_binding": (
            "production sidecars are hash-bound via provenance.artifact_sha256 and discovery "
            "rejects HASH_MISMATCH/UNBOUND_ARTIFACT (malguard/ml/discovery.py, sidecar_violations); "
            "an experimental candidate only becomes hash-bound when registered."),
        "access_control": "inherits NTFS ACLs of the repository volume; no dedicated ACL changes made",
    },
    "deserialization_trust_boundary": {
        "format": "joblib/pickle of malguard.ml.models.lightgbm_model.LightGBMModel",
        "risk": "loading a pickled model executes no arbitrary code by itself but trusts the file; "
                "anyone able to write the artifact can change model behavior",
        "mitigation_existing": "hash-bound sidecars + provenance verification at discovery/audit time; "
                               "verify_digests=False only inside the per-request hot path (documented in inference.py)",
        "recommendation": "verify provenance.artifact_sha256 at load time before first serve after registration",
    },
    "dependency_versions": runtime["checks"]["dependency_footprint"],
    "temporary_file_handling": {
        "extractor": "extract_features operates on in-memory bytes; no temp files written",
        "audit_scripts": "no temp files written during this review; the 200 MB padded input was in-memory and freed",
    },
    "input_parsing_boundaries": {
        "pe_parse": "pefile on in-memory bytes; malformed input handled (see feature_pipeline_audit malformed_inputs)",
        "clr_parse": "dnfile; parse failure -> documented missing vector with ok=False diagnostics",
        "note": "extraction never executes the analyzed sample; no subprocess/os.system/Popen in extractor source",
    },
    "error_messages_and_logging": {
        "extractor": "returns (missing_vector, diagnostics dict); no file paths or contents embedded in features",
        "features_contain_no_names_or_paths": "schema rules: normalized/log-scaled counts only (dotnet_metadata_v1 header)",
    },
    "sensitive_file_content_exposure": {
        "vector_composition": "373 PE structural + 96 .NET metadata counts/ratios; no strings, hashes, paths or contents",
        "conclusion": "the inference path does not expose file contents beyond structural statistics",
    },
    "metadata_integrity": {
        "candidate_record_hash_referenced": json.load(open(CC / "candidate_c2" / "candidate_c2_record.json", encoding="utf-8"))["artifact_sha256"],
        "artifact_sha_now": hashlib.sha256(art.read_bytes()).hexdigest(),
        "unmodified": json.load(open(CC / "candidate_c2" / "candidate_c2_record.json", encoding="utf-8"))["artifact_sha256"] == hashlib.sha256(art.read_bytes()).hexdigest(),
        "tamper_detection": "any artifact swap is detectable by comparing artifact_sha256 in the record/sidecar against the file; the production registry enforces this automatically for registered models",
    },
    "secrets": "none accessed; review used no credentials, keys or external services",
}
(OUT / "security_review.json").write_text(json.dumps(security, indent=1), encoding="utf-8")
print("security review written")
