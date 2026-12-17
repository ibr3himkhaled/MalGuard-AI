from __future__ import annotations

import os
import subprocess
import sys

from config.settings import settings
from malguard.execution.pool import build_worker_environment


def test_worker_environment_does_not_inherit_api_credentials(monkeypatch) -> None:
    monkeypatch.setattr(settings, "env", "production")
    parent = {
        "PATH": "/safe/bin",
        "HOME": "/service",
        "PYTHONPATH": "/attacker-controlled",
        "MALGUARD_ENV": "production",
        "MALGUARD_SECRET_KEY": "real-api-signing-secret-that-must-not-leak",
        "MALGUARD_DATABASE_URL": "postgresql://admin:password@db/malguard",
        "OPENAI_API_KEY": "third-party-secret",
        "AWS_SECRET_ACCESS_KEY": "cloud-secret",
        "SMTP_PASSWORD": "mail-secret",
        "MALGUARD_WORKER_CWD": "/opt/malguard",
    }

    child = build_worker_environment(parent)

    assert child["PATH"] == "/safe/bin"
    assert child["HOME"] == "/service"
    assert child["MALGUARD_ENV"] == "production"
    assert child["MALGUARD_WORKER_PROCESS"] == "1"
    assert child["MALGUARD_SECRET_KEY"] != parent["MALGUARD_SECRET_KEY"]
    assert len(child["MALGUARD_SECRET_KEY"]) >= 32
    assert child["MALGUARD_MODEL_DIR"] == str(settings.model_dir)
    assert child["MALGUARD_UPLOAD_DIR"] == str(settings.upload_dir)
    assert child["MALGUARD_WORKER_CWD"] == "/opt/malguard"
    assert "PYTHONPATH" not in child
    assert "MALGUARD_DATABASE_URL" not in child
    assert "OPENAI_API_KEY" not in child
    assert "AWS_SECRET_ACCESS_KEY" not in child
    assert "SMTP_PASSWORD" not in child
    assert not any(
        secret in value
        for secret in (
            parent["MALGUARD_SECRET_KEY"],
            parent["MALGUARD_DATABASE_URL"],
            parent["OPENAI_API_KEY"],
            parent["AWS_SECRET_ACCESS_KEY"],
            parent["SMTP_PASSWORD"],
        )
        for value in child.values()
    )


def test_worker_environment_preserves_username_for_child_tools() -> None:
    # vivisect (inside capa) calls getpass.getuser() on Windows; without
    # USERNAME it falls back to the POSIX-only pwd module and capa crashes.
    child = build_worker_environment({"PATH": "/safe/bin", "USERNAME": "analyst"})

    assert child["USERNAME"] == "analyst"


def test_worker_mode_disables_automatic_dotenv_loading() -> None:
    env = os.environ.copy()
    env["MALGUARD_WORKER_PROCESS"] = "1"
    env["MALGUARD_ENV"] = "development"
    env["MALGUARD_SECRET_KEY"] = "worker-dotenv-test-secret-key-0123456789"
    completed = subprocess.run(
        [
            sys.executable,
            "-c",
            "from config.settings import Settings; print(repr(Settings.model_config.get('env_file')))",
        ],
        check=False,
        capture_output=True,
        text=True,
        env=env,
        timeout=30,
    )
    assert completed.returncode == 0, completed.stderr
    assert completed.stdout.strip() == "None"
