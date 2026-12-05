"""Record the post-activation registry state and preserve v0.1.0 evidence.

The registry's ``activate_exact`` writes ``is_active=false`` into the v0.1.0
sidecar when v0.2.0 takes over.  That is the correct operational state, but it
mutates the sidecar bytes.  The training-time v0.1.0 sidecar is therefore
preserved verbatim under the v0.2.0 evidence directory, and the deployed
sidecar's human-readable ``status`` is corrected from the stale
``active_report_only`` to ``inactive_superseded``.

No artifact is deleted or replaced.  No model is loaded or scored here.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import tempfile
import time
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parents[4]
OUT = REPO / "experiments" / "msi_candidate" / "v0.2.0"
EVIDENCE = OUT / "evidence"
MODELS = REPO / "models"
V2 = "0.2.0"
V1 = "0.1.0"
EVIDENCE.mkdir(parents=True, exist_ok=True)


def now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def write_json_atomic(path: Path, payload: Any) -> None:
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), suffix=".tmp")
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2, sort_keys=True)
    os.replace(tmp, path)


def main() -> None:
    started = now()
    training_sidecar = REPO / "experiments" / "msi_candidate" / "artifacts" / f"msi_candidate_v{V1}.json"
    preserved = EVIDENCE / f"msi_candidate_v{V1}_sidecar_pre_activation.json"
    if not preserved.exists():
        shutil.copy2(training_sidecar, preserved)

    v1_sidecar = MODELS / f"msi_candidate_v{V1}.json"
    v1_artifact = MODELS / f"msi_candidate_v{V1}.joblib"
    v2_sidecar = MODELS / f"msi_candidate_v{V2}.json"
    v2_artifact = MODELS / f"msi_candidate_v{V2}.joblib"

    v1_meta = json.loads(v1_sidecar.read_text(encoding="utf-8-sig"))
    if v1_meta.get("is_active") is not False:
        raise SystemExit("v0.1.0 is still active; refusing to record supersession")
    if v1_meta.get("provenance", {}).get("artifact_sha256") != sha256_file(v1_artifact):
        raise SystemExit("v0.1.0 sidecar is not bound to its preserved artifact")

    if v1_meta.get("status") != "inactive_superseded":
        v1_meta["status"] = "inactive_superseded"
        v1_meta["superseded_by"] = {
            "name": "msi_candidate",
            "version": V2,
            "artifact_sha256": sha256_file(v2_artifact),
            "superseded_at": now(),
        }
        write_json_atomic(v1_sidecar, v1_meta)

    v2_meta = json.loads(v2_sidecar.read_text(encoding="utf-8"))
    if v2_meta.get("is_active") is not True:
        raise SystemExit("v0.2.0 is not active")
    if v2_meta.get("report_only") is not True:
        raise SystemExit("v0.2.0 is not report-only")

    active_msi = []
    for sidecar in sorted(MODELS.glob("*.json")):
        try:
            meta = json.loads(sidecar.read_text(encoding="utf-8-sig"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            continue
        if (
            str(meta.get("target_analyzer") or "").strip().lower() == "msi"
            and meta.get("is_active") is True
        ):
            active_msi.append(
                {
                    "name": meta.get("name"),
                    "version": meta.get("version"),
                    "sidecar": sidecar.name,
                    "report_only": meta.get("report_only"),
                    "threshold": meta.get("threshold"),
                }
            )
    if len(active_msi) != 1 or active_msi[0]["version"] != V2:
        raise SystemExit(f"exactly one active MSI candidate was not verified: {active_msi}")

    state = {
        "checked_at": started,
        "active_msi_candidates": active_msi,
        "v0_2_0": {
            "artifact": v2_artifact.name,
            "artifact_sha256": sha256_file(v2_artifact),
            "sidecar": v2_sidecar.name,
            "sidecar_sha256": sha256_file(v2_sidecar),
            "is_active": v2_meta.get("is_active"),
            "report_only": v2_meta.get("report_only"),
            "status": v2_meta.get("status"),
            "threshold": v2_meta.get("threshold"),
            "contract_schema_id": v2_meta.get("contract_schema_id"),
            "provenance_schema_id": v2_meta.get("provenance", {}).get("schema_id"),
        },
        "v0_1_0": {
            "artifact": v1_artifact.name,
            "artifact_sha256": sha256_file(v1_artifact),
            "deployed_sidecar": v1_sidecar.name,
            "deployed_sidecar_sha256": sha256_file(v1_sidecar),
            "is_active": v1_meta.get("is_active"),
            "report_only": v1_meta.get("report_only"),
            "status": v1_meta.get("status"),
            "threshold": v1_meta.get("threshold"),
            "training_time_sidecar_preserved": preserved.name,
            "training_time_sidecar_sha256": sha256_file(preserved),
            "training_time_sidecar_is_active": json.loads(
                preserved.read_text(encoding="utf-8-sig")
            ).get("is_active"),
        },
        "note": (
            "v0.1.0 remains on disk for rollback; the registry activation changed "
            "its operational is_active flag.  The training-time sidecar is "
            "preserved byte-for-byte under this evidence directory."
        ),
    }
    write_json_atomic(EVIDENCE / "registry_state.json", state)
    print(json.dumps(state, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
