"""Promotion of script_candidate v0.1.0 (PowerShell AI) to active production.

Family-appropriate mechanism: the SCRIPT family is served by a dedicated
hash-verified loader (malguard/mobile/script_inference.py) whose scoring gate
reads ``is_active`` from its own sidecar — not the generic model registry.
Activation = atomic sidecar flip + independent read-back, mirroring the
registry's ``_persist_is_active`` guarantees. The artifact bytes are untouched.
"""
from __future__ import annotations

import hashlib
import json
import os
import tempfile
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(r"D:\MalGuard")
ARTIFACT = ROOT / "experiments" / "exp-009-script-model" / "exp-009-script-model.joblib"
SIDECAR = ROOT / "experiments" / "exp-009-script-model" / "script_candidate.sidecar.json"
FROZEN_SHA = "c362608873cf754dbbf2d73ec41167eabb6085df9b68ff8e08810bf55d6e7fc2"
ACTDIR = ROOT / "experiments" / "ai_ml_production_activation"

# 1. Artifact integrity before any change
sha = hashlib.sha256(ARTIFACT.read_bytes()).hexdigest()
assert sha == FROZEN_SHA, f"artifact hash mismatch: {sha}"
print("artifact hash verified:", sha[:16], "...")

meta = json.loads(SIDECAR.read_text(encoding="utf-8-sig"))
assert meta["name"] == "script_candidate" and meta["version"] == "0.1.0"
assert meta.get("is_active") is False, "already active?"
assert meta.get("experimental") is True
threshold = meta["threshold"]
assert threshold == 0.4617879934803036

# 2. Atomic flip (temp file + os.replace), preserving every other key
now = datetime.now(timezone.utc).isoformat(timespec="seconds")
meta["is_active"] = True
activation = dict(meta.get("activation") or {})
activation.update({
    "eligible": True,
    "is_active": True,
    "activated_utc": now,
    "activation_authority": "Project-owner authorization: complete AI/ML model promotion to active production (2026-11-15)",
    "activation_mechanism": "dedicated sidecar is_active flip with atomic write + read-back (script family serving path)",
    "reason": "Eligible champion promoted: trained, hash-verified, test-evaluated (MCC 0.94361, recall 0.9594, FPR 0.0169, AUC 0.99493), serving path complete, PowerShell-only eligibility gate intact. Previous 'activation withheld' reason superseded by explicit project-owner authorization.",
    "previous_reason": activation.get("reason"),
})
meta["activation"] = activation

fd, tmp = tempfile.mkstemp(dir=str(SIDECAR.parent), suffix=".tmp")
try:
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(meta, f, indent=2)
    os.replace(tmp, SIDECAR)
except BaseException:
    os.unlink(tmp)
    raise

# 3. Independent read-back
persisted = json.loads(SIDECAR.read_text(encoding="utf-8-sig"))
assert persisted["is_active"] is True, "is_active did not persist"
assert persisted["threshold"] == threshold
assert persisted["feature_count"] == 55
assert hashlib.sha256(ARTIFACT.read_bytes()).hexdigest() == FROZEN_SHA
print("activation persisted and verified; artifact bytes unchanged")

out = {
    "route": "script/powershell",
    "model": "script_candidate v0.1.0",
    "artifact": str(ARTIFACT),
    "artifact_sha256_verified": sha,
    "sidecar": str(SIDECAR),
    "sidecar_sha256_after": hashlib.sha256(SIDECAR.read_bytes()).hexdigest(),
    "threshold": threshold,
    "feature_count": 55,
    "schema_id": persisted.get("schema_id"),
    "is_active_read_back": persisted["is_active"],
    "activation_block": persisted["activation"],
    "activated_utc": now,
}
(ACTDIR / "script_activation_result.json").write_text(json.dumps(out, indent=2), encoding="utf-8")
print("script_activation_result.json written")
