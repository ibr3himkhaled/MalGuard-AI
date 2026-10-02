"""The suite must never touch production persistence.

Before M7 the isolation argument was "the store's JSON file is somewhere else".
M7 replaced the file with a database, so the argument is now: the engine points
at a temporary SQLite file, ``data/analyses.json`` is only ever read by the
one-shot legacy importer, and the engine override is released when the session
ends. These tests check all three, because each has its own way of quietly
failing.
"""

from __future__ import annotations

import hashlib
from pathlib import Path

from fastapi.testclient import TestClient

PRODUCTION_HISTORY = Path("data/analyses.json")
PRODUCTION_DATABASE = Path("data/malguard.db")


def _sha256(path: Path) -> str | None:
    if not path.exists():
        return None
    return hashlib.sha256(path.read_bytes()).hexdigest()


def test_upload_does_not_modify_production_history(client: TestClient) -> None:
    """Regression coverage: the suite must never write to ``data/analyses.json``.

    The upload must land in the temporary database, so this asserts both halves
    of the contract: the record is really retrievable (the write happened), and
    neither production file changed (it happened somewhere else).
    """
    from config.settings import settings
    from malguard.api.analysis_store import analysis_store

    assert settings.upload_path != Path("uploads")

    before = _sha256(PRODUCTION_HISTORY)
    before_db = _sha256(PRODUCTION_DATABASE)

    upload = client.post(
        "/api/v1/analyze/upload",
        files={"file": ("isolation_probe.ps1", b'Write-Host "hello"', "text/plain")},
    )
    assert upload.status_code == 200
    analysis_id = upload.json()["analysis_id"]

    detail = client.get(f"/api/v1/analyze/{analysis_id}")
    assert detail.status_code == 200

    # The write really happened, in SQL.
    assert analysis_store.get(analysis_id) is not None

    # ...and not in either production artefact.
    assert _sha256(PRODUCTION_HISTORY) == before
    assert _sha256(PRODUCTION_DATABASE) == before_db

    # the sample itself must also stay out of the real uploads directory
    assert not (Path("uploads") / "uploads").exists()
    assert settings.upload_path.is_dir()


def test_analysis_store_does_not_read_the_legacy_json() -> None:
    """The store must be a database client, not a JSON reader.

    This is a source-level check on purpose. The behavioural tests above can
    only prove the production file was unchanged during a run; they cannot
    distinguish "never opened it" from "opened it read-only". After M7 the only
    reader of ``data/analyses.json`` is the one-shot importer, and this pins
    that separation at the source so a future convenience import cannot quietly
    reintroduce JSON persistence into the request path.

    The check parses the module rather than grepping it, so a docstring that
    *mentions* the legacy file (the module documents the separation) neither
    satisfies nor breaks it -- only a real import or call can.
    """
    import ast
    from pathlib import Path as _Path

    import malguard.api.analysis_store as store_module

    tree = ast.parse(_Path(store_module.__file__).read_text(encoding="utf-8"))

    json_modules: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            json_modules += [a.name for a in node.names if a.name.split(".")[0] == "json"]
        elif isinstance(node, ast.ImportFrom) and (node.module or "").split(".")[0] == "json":
            json_modules.append(node.module or "json")

    assert not json_modules, (
        f"analysis_store imports {json_modules}; M7 moved legacy JSON reading to "
        f"malguard.db.legacy_migration, and the request path must not reopen it"
    )
    # It must be talking to the database.
    assert any(
        isinstance(node, ast.ImportFrom) and (node.module or "").startswith("malguard.db")
        for node in ast.walk(tree)
    ), "analysis_store should be importing the database layer"


def test_database_override_is_released_at_session_end(tmp_path: Path) -> None:
    """The engine redirect must be reversible, and reversibly.

    The session fixture restores ``settings.database_url`` and then clears the
    override. This exercises that mechanism directly, because a test cannot
    observe its own session's teardown: if ``reset_database`` stopped dropping
    the override, the process would keep writing into a temporary file that
    pytest has already deleted, and no other test in the suite would notice.

    The original override is restored in a ``finally`` so that a failure here
    cannot leave the rest of the session pointed at the wrong database.
    """
    from config.settings import settings
    from malguard.db.session import effective_url, reset_database, use_database

    configured = settings.database_url
    original = effective_url()
    probe = f"sqlite:///{(tmp_path / 'override-probe.db').as_posix()}"
    assert probe != original, "the probe URL must differ from the live database"

    try:
        use_database(probe)
        assert effective_url() == probe

        # The setting alone is not enough: without the override being dropped,
        # effective_url would keep reporting the probe.
        reset_database()
        assert effective_url() == configured
    finally:
        # Whatever happened above, this test must not decide the database for
        # the tests that follow it.
        use_database(original)

    assert effective_url() == original
