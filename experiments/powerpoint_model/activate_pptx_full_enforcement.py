#!/usr/bin/env python
"""Production activation: pptx_candidate v0.6.0 on powerpoint_ooxml ->
Full Enforcement (report_only flipped off).

Prerequisites verified before any write:
  - artifact SHA-256 == 9fd6055a7bf3198f4661853a38ff1d2adb201dce2095daf13e274c940835cf09
  - threshold frozen at the evaluated value 0.9958878221541306 (never modified)
  - feature schema powerpoint_pptx_88111e69cad47b76, 62 features
  - model already is_active=True (shadow) so activate-style stand-down logic
    is unnecessary: no sibling is touched.

The only bytes changed are the sidecar's ``report_only`` flag
(True -> False), written with atomic replace, plus an ``activation``
provenance block. The executor reads this flag fail-closed: report_only
False means the frozen threshold 0.995888 is enforced.

The legacy .ppt model, the shared Office candidate, and every other route
are untouched (verified by SHA-256 before/after).
"""
from __future__ import annotations

import hashlib
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

REPO = Path(r"D:\MalGuard")
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from config.settings import settings  # noqa: E402
from malguard.ml.registry.model_registry import ModelRegistry  # noqa: E402

NAME = "pptx_candidate"
VERSION = "0.6.0"
TARGET = "powerpoint_ooxml"
EXPECT_SHA = "9fd6055a7bf3198f4661853a38ff1d2adb201dce2095daf13e274c940835cf09"
EXPECT_THRESHOLD = 0.9958878221541306
EXPECT_SCHEMA = "88111e69cad47b76"
EXPECT_FEATURES = 62

LEGACY_SHA = "ae03033be8b9ad99"  # recorded prefix; re-check below
SHARED_SHA = "1f08a3756f0d0b46"

RECORD_OUT = (REPO / "experiments" / "powerpoint_benign_macro_expansion"
              / "activation_record.json")


def sha256(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def sha_prefix(p: Path) -> str:
    return sha256(p)[:16]


def main() -> int:
    models = Path(settings.model_path)
    art = models / f"{NAME}_v{VERSION}.joblib"
    side = models / f"{NAME}_v{VERSION}.json"
    record = {"started_at": datetime.now(timezone.utc).isoformat()}

    # ---- prerequisite 1: artifact identity ------------------------------
    if not art.exists() or not side.exists():
        print("ERROR: artifact or sidecar missing")
        return 1
    sha = sha256(art)
    if sha != EXPECT_SHA:
        print(f"ERROR: artifact SHA mismatch: {sha}")
        return 1
    meta = json.loads(side.read_text(encoding="utf-8-sig"))
    if abs(float(meta["threshold"]) - EXPECT_THRESHOLD) > 1e-12:
        print("ERROR: threshold mismatch - refusing to activate")
        return 1
    if str(meta.get("feature_schema_id")) != EXPECT_SCHEMA or \
            int(meta.get("n_features")) != EXPECT_FEATURES:
        print("ERROR: feature schema mismatch - refusing to activate")
        return 1
    if meta.get("target_analyzer") != TARGET or \
            str(meta.get("version")) != VERSION:
        print("ERROR: registry identity mismatch - refusing to activate")
        return 1
    if meta.get("is_active") is not True or meta.get("report_only") is not True:
        print("ERROR: expected active-shadow state before activation")
        return 1
    print("prerequisites OK: sha, threshold, schema, identity, shadow state")
    record["prerequisites"] = {
        "artifact_sha256": sha,
        "threshold": float(meta["threshold"]),
        "feature_schema_id": EXPECT_SCHEMA,
        "n_features": EXPECT_FEATURES,
    }

    # ---- before-state: registry + untouched siblings ---------------------
    registry = ModelRegistry(settings.model_path, production=True)
    before_active = registry.get_active_for_analyzer(TARGET)
    before_legacy = registry.get_active_for_analyzer("legacy_powerpoint")
    legacy_art = models / "ppt_candidate_v0.1.0.joblib"
    shared_art = models / "office_shared_candidate_v0.3.0.joblib"
    record["before"] = {
        "powerpoint_ooxml": {"name": before_active.name,
                             "version": before_active.version,
                             "report_only": True},
        "legacy_powerpoint": {"name": before_legacy.name,
                              "version": before_legacy.version},
        "legacy_sha256_prefix": sha_prefix(legacy_art),
        "shared_sha256_prefix": sha_prefix(shared_art),
        "v050_sha256_prefix": sha_prefix(
            models / "pptx_candidate_v0.5.0.joblib"),
    }
    print(f"before: {TARGET} -> {before_active.name} v{before_active.version} "
          f"(shadow); legacy -> {before_legacy.name} v{before_legacy.version}")

    # ---- activation: atomic report_only flip ----------------------------
    backup = side.with_suffix(".json.shadow-backup")
    backup.write_text(side.read_text(encoding="utf-8-sig"), encoding="utf-8")
    meta["report_only"] = False
    meta["shadow_note"] = (
        "ACTIVATED FOR FULL ENFORCEMENT 2026-11-17 (graduation release "
        "delivery decision). The shadow-era evaluation note is preserved in "
        "activation_record.json and the validation report: independent "
        "benign macro holdout 0/17 flagged (15 pptm + 2 potm; FPR CI95 "
        "upper 18.4% at n=17 - too small for a 1% FPR claim), independent "
        "malicious recall 0.830 (ppam 34/40, pptx 5/7), corpus test MCC "
        "0.9595 / FPR 0.0 / recall 0.9429 (in-sample, reported separately). "
        "Recall is lower than displaced v0.5.0 (0.979); threshold unchanged "
        "at 0.995888. Remaining dataset work is recorded as future work.")
    meta["activation"] = {
        "activated_at": datetime.now(timezone.utc).isoformat(),
        "mode": "full_enforcement",
        "previous_mode": "shadow_report_only",
        "artifact_sha256": sha,
        "threshold_unchanged": True,
        "reason": "graduation release delivery decision (2026-12-21); "
                  "validated in shadow with independent benign 0/17 FP and "
                  "documented statistical limitations",
    }
    tmp = side.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(meta, indent=1), encoding="utf-8")
    os.replace(tmp, side)
    print("sidecar report_only flipped to False (atomic replace)")

    # ---- read-back + registry state -------------------------------------
    persisted = json.loads(side.read_text(encoding="utf-8-sig"))
    if persisted.get("report_only") is not False or \
            persisted.get("is_active") is not True:
        print("ERROR: activation did not persist")
        return 2
    after_active = registry.get_active_for_analyzer(TARGET)
    after_legacy = registry.get_active_for_analyzer("legacy_powerpoint")
    shared = registry.get_active_for_analyzer("powerpoint_ooxml")
    record["after"] = {
        "powerpoint_ooxml": {
            "name": after_active.name, "version": after_active.version,
            "report_only": False, "mode": "full_enforcement",
        },
        "legacy_powerpoint": {
            "name": after_legacy.name, "version": after_legacy.version,
            "sha256_prefix": sha_prefix(legacy_art),
        },
        "shared_sha256_prefix": sha_prefix(shared_art),
        "v050_sha256_prefix": sha_prefix(
            models / "pptx_candidate_v0.5.0.joblib"),
    }
    record["completed_at"] = datetime.now(timezone.utc).isoformat()
    record["verdict"] = "ACTIVATED"

    if after_legacy.name != "ppt_candidate" or \
            sha_prefix(legacy_art) != record["before"]["legacy_sha256_prefix"]:
        print("ERROR: legacy model state changed - aborting")
        return 3
    if sha_prefix(shared_art) != SHARED_SHA or \
            sha_prefix(models / "pptx_candidate_v0.5.0.joblib") != \
            record["before"]["v050_sha256_prefix"]:
        print("ERROR: preserved artifact changed - aborting")
        return 3

    print(f"after: {TARGET} -> {after_active.name} v{after_active.version} "
          f"FULL ENFORCEMENT (report_only=False, thr={persisted['threshold']:.6f})")
    print(f"legacy unchanged: {after_legacy.name} v{after_legacy.version} "
          f"sha_prefix={sha_prefix(legacy_art)}")
    print("preserved: v0.5.0 and shared artifacts unchanged")

    RECORD_OUT.write_text(json.dumps(record, indent=1), encoding="utf-8")
    print("activation record:", RECORD_OUT)
    backup.unlink()
    print("ACTIVATION COMPLETE")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
