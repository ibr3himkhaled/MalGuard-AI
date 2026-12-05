"""Start an isolated FastAPI instance for Playwright against the React build.

A disposable database and credential store are mandatory; the guards refuse to
run against production. Only the read-only UI projections and the existing
production API are used -- no analysis engine is replaced or retrained.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DATA_DIR = Path(os.environ.get("MALGUARD_DATA_DIR", "")).resolve()
PORT = os.environ.get("MALGUARD_TEST_PORT", "8813")

if not DATA_DIR or DATA_DIR == ROOT:
    raise SystemExit("MALGUARD_DATA_DIR must be set to a disposable directory")

DATA_DIR.mkdir(parents=True, exist_ok=True)
env = dict(os.environ)
for key in (
    "MALGUARD_DATABASE_URL",
    "MALGUARD_ALLOW_PRODUCTION_DB",
    "MALGUARD_REQUIRE_DISPOSABLE_DB",
    "MALGUARD_REQUIRE_DISPOSABLE_STORES",
):
    env.pop(key, None)
env["MALGUARD_DATA_DIR"] = str(DATA_DIR)
env["MALGUARD_REQUIRE_DISPOSABLE_DB"] = "1"
env["MALGUARD_REQUIRE_DISPOSABLE_STORES"] = "1"
env["MALGUARD_MIGRATE_ON_STARTUP"] = "true"
# Nine browser tests each sign in; the production login limit would throttle them.
env["MALGUARD_LOGIN_RATE_LIMIT_PER_MINUTE"] = "1000"

db = DATA_DIR / "malguard.db"
subprocess.run(
    [sys.executable, "-m", "alembic", "upgrade", "head"],
    cwd=ROOT,
    env=env,
    check=True,
)
subprocess.run(
    [sys.executable, "scripts/seed_browser_env.py", "--database", f"sqlite:///{db.as_posix()}"],
    cwd=ROOT,
    env=env,
    check=True,
)
os.chdir(ROOT)
os.execve(
    sys.executable,
    [
        sys.executable,
        "-m",
        "uvicorn",
        "malguard.api.server:app",
        "--host",
        "127.0.0.1",
        "--port",
        PORT,
        "--log-level",
        "warning",
    ],
    env,
)
