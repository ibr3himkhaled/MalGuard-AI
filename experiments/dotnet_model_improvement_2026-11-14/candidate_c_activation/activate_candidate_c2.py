"""Controlled activation of candidate_c2_v0.1.0 via the supported mechanism."""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

sys.path.insert(0, r"D:\MalGuard")

from malguard.ml.registry.model_registry import ModelIdentity, ModelRegistry  # noqa: E402

MODELS = Path(r"D:\MalGuard\models")
FROZEN_SHA = "6c1f6f39b9a4888a615ae78516c48189e952634a7e13753702c0549a1c5f7293"
EV = Path(r"D:\MalGuard\experiments\dotnet_model_improvement_2026-11-14\candidate_c_activation")

artifact = MODELS / "candidate_c2_v0.1.0.joblib"
assert hashlib.sha256(artifact.read_bytes()).hexdigest() == FROZEN_SHA, "frozen artifact mismatch before activation"

registry = ModelRegistry(MODELS)
identity = ModelIdentity(
    name="candidate_c2",
    version="0.1.0",
    target_analyzer="pe",
    supported_pe_subtypes=("dotnet",),
    feature_count=469,
    artifact_sha256=FROZEN_SHA,
)
result = registry.activate_exact(identity)
print("status:", result.status, "| active:", result.active, "| verified:", result.verified)
print("changed:", result.changed)

# Read back
persisted = json.loads((MODELS / "candidate_c2_v0.1.0.json").read_text(encoding="utf-8-sig"))
assert persisted["is_active"] is True, "is_active did not persist"
rec = registry.load("candidate_c2", "0.1.0")
assert rec is not None

out = {
    "action": "activate_exact",
    "status": result.status,
    "active": result.active,
    "verified": result.verified,
    "changed": list(result.changed),
    "identity": {
        "name": "candidate_c2",
        "version": "0.1.0",
        "target_analyzer": "pe",
        "supported_pe_subtypes": ["dotnet"],
        "feature_count": 469,
        "artifact_sha256": FROZEN_SHA,
    },
    "read_back_is_active": persisted["is_active"],
    "artifact_sha256_after_activation": hashlib.sha256(artifact.read_bytes()).hexdigest(),
    "experimental_source_artifact_sha256": hashlib.sha256(
        Path(r"D:\MalGuard\experiments\dotnet_model_improvement_2026-11-14\candidate_c\candidate_c2\candidate_c2_v0.1.0.joblib").read_bytes()
    ).hexdigest(),
}
(EV / "activation_result.json").write_text(json.dumps(out, indent=2), encoding="utf-8")
assert out["artifact_sha256_after_activation"] == FROZEN_SHA
assert out["experimental_source_artifact_sha256"] == FROZEN_SHA
print("activation verified; artifact hashes unchanged")
