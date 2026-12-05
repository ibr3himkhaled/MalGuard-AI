#!/usr/bin/env python
"""Production activation of legacy_excel_macro_robust_candidate v0.3.0.

Stages the approved repair_v3 Excel candidate from the staging package into the
production registry, then activates it with exact identity verification.
Follows the reviewed activate_win64.py procedure.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

REPO = Path(r"D:\MalGuard")
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from config.settings import settings  # noqa: E402
from malguard.ml.registry.model_registry import ModelIdentity, ModelRegistry  # noqa: E402

STAGING = REPO / "experiments" / "govdocs1_macro_robustness" / "activation_2026-11-12" / "staging"
NAME = "legacy_excel_macro_robust_candidate"
VERSION = "0.3.0"
TARGET = "legacy_office"
FEATURE_COUNT = 88

src_meta = json.loads((STAGING / f"{NAME}_v{VERSION}.json").read_text(encoding="utf-8-sig"))
ARTIFACT_SHA = str(src_meta["provenance"]["artifact_sha256"]).lower()
SCHEMA_ID = str(src_meta["provenance"]["schema_id"])


def _identity() -> ModelIdentity:
    return ModelIdentity(
        name=NAME,
        version=VERSION,
        target_analyzer=TARGET,
        artifact_sha256=ARTIFACT_SHA,
        schema_id=SCHEMA_ID,
        feature_count=FEATURE_COUNT,
    )


def main() -> int:
    staging_registry = ModelRegistry(STAGING)
    inspection = staging_registry.inspect_exact(_identity())
    print(f"staging inspection: identity_matches={inspection['identity_matches']} "
          f"is_active={inspection['is_active']}")
    for m in inspection["mismatches"]:
        print("  mismatch:", m)
    if not inspection["identity_matches"]:
        print("ERROR: staging identity mismatch")
        return 1

    prod_registry = ModelRegistry(settings.model_path, production=True)
    print(f"production registry root: {prod_registry.model_dir}")

    print("staging candidate into production registry (is_active forced false)...")
    stage_result = staging_registry.stage_exact(
        _identity(), settings.model_path, allow_production=True
    )
    print(f"  stage: ok={stage_result.ok} status={stage_result.status}")
    if not stage_result.ok:
        print(f"  ERROR: {stage_result.detail}")
        return 1

    prod_inspection = prod_registry.inspect_exact(_identity())
    print(f"staged in production: identity_matches={prod_inspection['identity_matches']} "
          f"is_active={prod_inspection['is_active']}")
    if not prod_inspection["identity_matches"]:
        print("ERROR: staged identity mismatch")
        return 1

    print("activating with exact identity verification...")
    activation = prod_registry.activate_exact(_identity())
    print(f"  activation: ok={activation.ok} status={activation.status} "
          f"active={activation.active} changed={list(activation.changed)}")
    if not activation.ok:
        print(f"  ERROR: {activation.detail}")
        return 2

    final = prod_registry.inspect_exact(_identity())
    active_name = prod_registry.get_active_name(TARGET)
    record = prod_registry.get_active_for_analyzer(TARGET)
    print("\nPOST-ACTIVATION STATE")
    print(f"  is_active read-back: {final['is_active']}")
    print(f"  active name for {TARGET}: {active_name}")
    if record is not None:
        print(f"  loaded record: {record.name} v{record.version} "
              f"model_type={record.model_type} n_features={len(record.feature_names)}")
    else:
        print("  ERROR: active model does not load")
        return 3
    print("ACTIVATION COMPLETE")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
