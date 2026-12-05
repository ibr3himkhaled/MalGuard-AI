"""Feature-contract parity test: production serving path vs the validated
external-evaluation path, on the benign managed .NET fixture.

Production: PEAnalyzer.extract_features -> MLEngine schema resolution -> ordered
469 vector -> frozen artifact predict_proba.
Validated: extract_raw_features -> flatten_pe_features (373) + dotnet extractor
(96), exactly as evaluate_frozen_c2_external.py scored them.
"""
from __future__ import annotations

import io
import json
import sys
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

import joblib
import numpy as np

sys.path.insert(0, r"D:\MalGuard")

from malguard.analyzers.pe.analyzer import PEAnalyzer  # noqa: E402
from malguard.ml.dotnet_hybrid_schema import FEATURE_NAMES as HYBRID  # noqa: E402
from malguard.ml.dotnet_hybrid_schema import DOTNET_HYBRID_SCHEMA as _HYBRID_SCHEMA  # noqa: E402
from malguard.ml.dotnet_metadata_features import extract_features as extract_meta  # noqa: E402
from malguard.ml.dotnet_metadata_schema import missing_vector  # noqa: E402
from malguard.ml.pe_features import flatten_pe_features  # noqa: E402
from malguard.ml.pe_schema import FEATURE_NAMES as PE_NAMES  # noqa: E402
from malguard.ml.schema import feature_schema_id  # noqa: E402
from malguard.ml.universal_features import extract_raw_features  # noqa: E402

ARTIFACT = Path(r"D:\MalGuard\models\candidate_c2_v0.1.0.joblib")
FROZEN_SHA = "6c1f6f39b9a4888a615ae78516c48189e952634a7e13753702c0549a1c5f7293"
THRESHOLD = 0.05529586085077469

import hashlib  # noqa: E402

assert hashlib.sha256(ARTIFACT.read_bytes()).hexdigest() == FROZEN_SHA
model = joblib.load(ARTIFACT)

fixture = Path(
    r"D:\MalGuard-ResearchData\dotnet_improvement\nuget_holdout_v2"
    r"\Newtonsoft.Json_13.0.4\net20__Newtonsoft.Json.dll"
)
data = fixture.read_bytes()

# --- validated external-eval path (ground truth) ---
sink = io.StringIO()
with redirect_stdout(sink), redirect_stderr(io.StringIO()):
    meta_vec, meta_diag = extract_meta(data)
    flat = flatten_pe_features(extract_raw_features(data))
Xp = [float(flat.get(n, 0.0)) for n in PE_NAMES]
Xm = list(meta_vec) if meta_diag["ok"] else list(missing_vector())
X_ref = np.hstack([np.asarray(Xp, dtype="<f8"), np.asarray(Xm, dtype="<f8").ravel()])[None, :]
p_ref = float(model.predict_proba(X_ref)[:, 1][0])

# --- production serving path ---
feats = PEAnalyzer().extract_features(fixture)
assert all(n in feats for n in HYBRID), "production vector missing hybrid names"
X_prod = np.asarray([[float(feats[n]) for n in HYBRID]], dtype="<f8")
p_prod = float(model.predict_proba(X_prod)[:, 1][0])

# --- engine schema resolution: the engine must match the hybrid contract ---
from malguard.ml.engine import MLEngine  # noqa: E402
from malguard.ml.registry.model_registry import ModelRegistry  # noqa: E402

engine = MLEngine(registry=ModelRegistry(Path(r"D:\MalGuard\models")))
result = engine.predict(feats, model_name="candidate_c2", model_version="0.1.0")

checks = {
    "artifact_sha256_matches_frozen": hashlib.sha256(ARTIFACT.read_bytes()).hexdigest() == FROZEN_SHA,
    "vector_shape_469": X_prod.shape == (1, 469),
    "no_nan_in_production_vector": bool(np.isfinite(X_prod).all()),
    "bit_identical_vectors": bool(np.array_equal(X_ref, X_prod)),
    "probability_reference": p_ref,
    "probability_production": p_prod,
    "probability_match_exact": p_ref == p_prod,
    "engine_schema_id": result.feature_schema_id,
    "engine_contract_schema_id": result.schema_id,
    "engine_schema_matches_hybrid": (
        result.schema_id == _HYBRID_SCHEMA.schema_id
        and result.feature_schema_id == feature_schema_id(list(HYBRID))
    ),
    "engine_confidence": float(result.confidence),
    "engine_confidence_matches": float(result.confidence) == p_prod,
    "engine_model": f"{result.model_name} v{result.model_version}",
    "engine_raw_prediction_before_threshold": int(result.prediction),
    "expected_prediction_at_frozen_threshold_vs_default_0p5": {
        "at_frozen_threshold": int(p_prod >= THRESHOLD),
        "at_default_0p5": int(p_prod >= 0.5),
    },
    "deterministic_second_extraction": bool(
        np.array_equal(
            np.asarray([[float(PEAnalyzer().extract_features(fixture)[n]) for n in HYBRID]], dtype="<f8"),
            X_prod,
        )
    ),
}

out = {
    "fixture": str(fixture),
    "artifact_sha256": FROZEN_SHA,
    "frozen_threshold": THRESHOLD,
    "checks": checks,
    "pass": bool(
        checks["bit_identical_vectors"]
        and checks["probability_match_exact"]
        and checks["engine_schema_matches_hybrid"]
        and checks["engine_confidence_matches"]
        and checks["no_nan_in_production_vector"]
        and checks["deterministic_second_extraction"]
        and checks["vector_shape_469"]
    ),
}
ev = Path(r"D:\MalGuard\experiments\dotnet_model_improvement_2026-11-14\candidate_c_activation")
(ev / "feature_contract_tests.json").write_text(json.dumps(out, indent=2), encoding="utf-8")
print(json.dumps(checks, indent=1))
print("PARITY:", "PASS" if out["pass"] else "FAIL")
