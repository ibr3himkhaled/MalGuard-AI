"""Line-protocol worker used by the Windows multi-process refresh test.

This is a test helper, not application code. It keeps one InferenceService
alive for the life of the process so its cached routing snapshot is real.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

from malguard.ml.engine import MLEngine
from malguard.ml.inference import InferenceService
from malguard.ml.registry.model_registry import ModelIdentity, ModelRegistry

LABEL = "win64_candidate v0.3.0"
IDENTITY = ModelIdentity(
    name="win64_candidate",
    version="0.3.0",
    target_analyzer="win64",
    artifact_sha256="8d9e49f03a5e3c8c457b92f8d4455c186a75271a06d6e6f2db5be892615ddafa",
    schema_id="b3c53a162dfdaeb7",
    contract_schema_id="362aac2dd40866ec",
    feature_count=2568,
    supported_pe_subtypes=("win64",),
)


def main() -> int:
    models = Path(sys.argv[1])
    experiments = Path(sys.argv[2])
    production = ModelRegistry(models, production=True)
    experimental = ModelRegistry(experiments, production=False)
    service = InferenceService(
        engine=MLEngine(registry=production),
        experimental_engine=MLEngine(registry=experimental),
    )

    for line in sys.stdin:
        command = json.loads(line)
        action = command.get("action")
        if action == "status":
            response = {
                "pid": os.getpid(),
                "active": service._is_active_pe_model(LABEL),
                "win32_active": production.get_active_name("pe") == "win32_candidate",
            }
        elif action == "refresh":
            service.refresh()
            response = {
                "pid": os.getpid(),
                "refreshed": True,
                "active": service._is_active_pe_model(LABEL),
                "win32_active": production.get_active_name("pe") == "win32_candidate",
            }
        elif action == "activate":
            result = production.activate_exact(IDENTITY)
            response = {"pid": os.getpid(), "changed": result.changed}
        elif action == "deactivate":
            result = production.deactivate_exact(IDENTITY)
            response = {"pid": os.getpid(), "changed": result.changed}
        else:
            response = {"error": f"unknown action {action!r}"}
        print(json.dumps(response), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
