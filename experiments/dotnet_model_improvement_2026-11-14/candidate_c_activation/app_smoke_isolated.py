"""Application-level smoke test through the real FastAPI app.

Isolated storage (temp data dir / DB / uploads, seeded admin via first-run
setup) but the REAL production models directory and REAL routing/inference, so
the managed .NET scan exercises the actual activated candidate_c2 path.
"""
from __future__ import annotations

import json
import os
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, r"D:\MalGuard")

# Isolated storage BEFORE the app is imported (mirrors tests/conftest.py).
tmp = Path(tempfile.mkdtemp(prefix="malguard_c2_smoke_"))
os.environ["MALGUARD_DATA_DIR"] = str(tmp / "data")
os.environ["MALGUARD_UPLOAD_DIR"] = str(tmp / "uploads")
os.environ["MALGUARD_REPORT_DIR"] = str(tmp / "reports")
os.environ["MALGUARD_DATABASE_URL"] = f"sqlite:///{(tmp / 'smoke.db').as_posix()}"
os.environ["MALGUARD_ENABLE_FIRST_RUN_SETUP"] = "true"

from fastapi.testclient import TestClient  # noqa: E402

from malguard.api.server import app  # noqa: E402

# Create the isolated database schema (as tests/conftest.py does for test runs).
from malguard.db.bootstrap import create_schema_if_absent  # noqa: E402
from malguard.db.session import use_database  # noqa: E402

use_database(os.environ["MALGUARD_DATABASE_URL"])
created = create_schema_if_absent()
print("isolated schema: OK", created)

app = app  # real FastAPI application instance
client_cm = TestClient(app)
client = client_cm.__enter__()

# First-run setup + login (real endpoints)
token = client.get("/api/v1/auth/csrf").json()["csrf_token"]
r = client.post(
    "/api/v1/auth/setup",
    json={"username": "smoke-admin", "password": "smoke-only-passphrase-2026"},
    headers={"X-CSRF-Token": token},
)
assert r.status_code in (201, 409), f"setup: {r.status_code} {r.text[:200]}"
token = client.get("/api/v1/auth/csrf").json()["csrf_token"]
r = client.post(
    "/api/v1/auth/login",
    json={"username": "smoke-admin", "password": "smoke-only-passphrase-2026"},
    headers={"X-CSRF-Token": token},
)
assert r.status_code == 200, f"login: {r.status_code} {r.text[:200]}"
print("auth: OK (isolated admin)")

# Model listing through the real API: candidate_c2 must be active
r = client.get("/api/v1/models")
models = r.json()
c2 = [
    m for m in (models if isinstance(models, list) else models.get("models", []))
    if m.get("name") == "candidate_c2" and m.get("version") == "0.1.0"
]
print("candidate_c2 in /api/v1/models:", bool(c2), "| is_active:", c2[0].get("is_active") if c2 else None)

# Upload + analyze the benign managed .NET DLL
fx = Path(
    r"D:\MalGuard-ResearchData\dotnet_improvement\nuget_holdout_v2"
    r"\Newtonsoft.Json_13.0.4\net20__Newtonsoft.Json.dll"
)
r = client.post(
    "/api/v1/analyze/analyze",
    files={"file": ("net20__Newtonsoft.Json.dll", fx.read_bytes(), "application/octet-stream")},
    headers={"X-CSRF-Token": client.cookies.get("malguard_csrf", "")},
)
assert r.status_code in (200, 201, 202), f"analyze: {r.status_code} {r.text[:300]}"
analysis_id = r.json()["analysis_id"]
print("analysis queued:", analysis_id)

final = None
for _ in range(120):
    time.sleep(1.5)
    r2 = client.get(f"/api/v1/analyze/{analysis_id}")
    if r2.status_code != 200:
        continue
    body = r2.json()
    st = body.get("status")
    if st in ("completed", "failed", "error"):
        final = body
        break
assert final is not None, "analysis did not finish"

# Extract the model-facing facts
ml = final.get("ml") or final.get("ml_details") or {}
risk = final.get("risk") or {}
facts = {
    "status": final.get("status"),
    "verdict": final.get("verdict"),
    "file_type": final.get("file_type"),
    "risk_score": final.get("risk_score"),
    "model_name": (risk.get("model_name") or ml.get("model_name")),
    "model_version": (risk.get("model_version") or ml.get("model_version")),
    "model_confidence": (risk.get("model_confidence") or ml.get("confidence")),
    "threshold": ml.get("threshold") if isinstance(ml, dict) else None,
    "keys_top": sorted(final.keys())[:24],
}
out = {"analysis_id": analysis_id, "facts": facts, "final": final}
ev = Path(r"D:\MalGuard\experiments\dotnet_model_improvement_2026-11-14\candidate_c_activation")
(ev / "app_smoke_test_result.json").write_text(json.dumps(out, indent=2, default=str), encoding="utf-8")
print(json.dumps(facts, indent=1, default=str))
client_cm.__exit__(None, None, None)
