#!/usr/bin/env python
"""Production activation of legacy_word_macro_robust_candidate v0.3.0.

Stages the approved repair_v3 Word candidate (word_pilot_repro_full) from the
staging package into the production registry, then activates it with exact
identity verification. The Excel model (legacy_office) is untouched: this
writes a separate registry identity (legacy_word) and deactivates nothing
(activate_exact only deactivates overlapping siblings, of which none exist).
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

STAGING = REPO / "experiments" / "govdocs1_macro_robustness" / "word_activation_2026-11-12" / "staging"
NAME = "legacy_word_macro_robust_candidate"
VERSION = "0.3.0"
TARGET = "legacy_word"
FEATURE_COUNT = 88
EXCEL_SHA = "a60df075a063f15c919202043c5a32fc1cc5279535119604b7f61188628529fe"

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
    word_active = prod_registry.get_active_for_analyzer(TARGET)
    excel_active = prod_registry.get_active_for_analyzer("legacy_office")
    print("\nPOST-ACTIVATION STATE")
    print(f"  word is_active read-back: {final['is_active']}")
    print(f"  word model: {word_active.name} v{word_active.version} "
          f"model_type={word_active.model_type} n_features={len(word_active.feature_names)}"
          if word_active is not None else "  ERROR: word model does not load")
    excel_sha_ok = (REPO / "models" / "legacy_excel_macro_robust_candidate_v0.3.0.joblib")
    import hashlib
    sha = hashlib.sha256(excel_sha_ok.read_bytes()).hexdigest()
    print(f"  excel still active: {excel_active is not None and excel_active.name == 'legacy_excel_macro_robust_candidate'}")
    print(f"  excel artifact sha unchanged: {sha == EXCEL_SHA}")
    if word_active is None or sha != EXCEL_SHA:
        return 3
    print("ACTIVATION COMPLETE")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
