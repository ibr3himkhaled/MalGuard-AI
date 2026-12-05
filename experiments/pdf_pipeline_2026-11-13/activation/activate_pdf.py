#!/usr/bin/env python
"""Production activation of pdf_malware_candidate v0.3.0 (dedicated PDF pipeline).

Stages the approved candidate from the staging package into the production
registry, then activates it with exact identity verification. The universal
model (PE) and every other production model are untouched: this writes a
separate registry identity (pdf) and deactivates nothing (activate_exact only
deactivates overlapping siblings, of which none exist for analyzer 'pdf').
"""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

REPO = Path(r"D:\MalGuard")
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from config.settings import settings  # noqa: E402
from malguard.ml.registry.model_registry import ModelIdentity, ModelRegistry  # noqa: E402

STAGING = REPO / "experiments" / "pdf_pipeline_2026-11-13" / "activation" / "staging"
NAME = "pdf_malware_candidate"
VERSION = "0.3.0"
TARGET = "pdf"
FEATURE_COUNT = 231
UNIVERSAL_SHA = "a763c06f3bc03798d6916c335422baa17e650c7a3889a110cf706e7fc58c7ab8"


def sha_file(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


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
    pdf_active = prod_registry.get_active_for_analyzer(TARGET)
    universal_active = prod_registry.get_active_for_analyzer("universal")
    print("\nPOST-ACTIVATION STATE")
    print(f"  pdf is_active read-back: {final['is_active']}")
    if pdf_active is not None:
        print(f"  pdf model: {pdf_active.name} v{pdf_active.version} "
              f"model_type={pdf_active.model_type} n_features={len(pdf_active.feature_names)}")
    else:
        print("  ERROR: pdf model does not load")
    universal_sha = sha_file(REPO / "models" / "xgboost_v1.0.joblib")
    print(f"  universal still active: {universal_active is not None and universal_active.name == 'xgboost'}")
    print(f"  universal artifact sha unchanged: {universal_sha == UNIVERSAL_SHA}")
    if pdf_active is None or universal_sha != UNIVERSAL_SHA:
        return 3

    # after-hashes for integrity comparison
    hashes_after = {}
    for f in sorted((Path(settings.model_path)).iterdir()):
        if f.is_file():
            hashes_after[f.name] = sha_file(f)
    (REPO / "experiments" / "pdf_pipeline_2026-11-13" / "activation"
     / "production_hashes_after.json").write_text(
        json.dumps({
            "created_utc": __import__("datetime").datetime.now(
                __import__("datetime").timezone.utc).isoformat(),
            "hashes": hashes_after,
        }, indent=2), encoding="utf-8")
    print("ACTIVATION COMPLETE")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
