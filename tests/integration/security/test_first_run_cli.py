"""First-run operator tooling: the admin CLI and the secret generator.

These are the recommended way to get a usable installation, and they are the
path that still works when the HTTP setup endpoint is disabled, so they are
covered rather than left as untested scripts.
"""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

from tests.conftest import ADMIN_PASSWORD, PRODUCTION_HISTORY, requires_production_state


class TestProductionIsolation:
    """The suite must never be able to touch real operator data.

    Regression cover for a real incident: analysis runs on a background thread
    that persists its result when it finishes, so an upload whose test function
    returned early wrote its record into ``data/analyses.json`` after the
    session fixture had already put the production path back.
    """

    def test_history_store_points_into_the_temporary_directory(self) -> None:
        """Since M7 the "history store" is a database, so this checks the DSN.

        The property that matters is the same one as before -- the thing that
        persists results must live under the temporary directory and must not be
        the shipped database. The DSN is parsed with ``make_url`` rather than
        ``urlparse`` because a SQLite URL on Windows encodes an absolute path as
        ``sqlite:///C:/...``, which a naive parse turns into ``/C:/...`` and
        which then compares unequal to the real location. The DSN itself is only
        ever used here; it is never returned by an endpoint.
        """
        from sqlalchemy.engine import make_url

        from config.settings import settings
        from malguard.db.session import current_url, effective_url
        from tests.conftest import PRODUCTION_DATABASE, PRODUCTION_HISTORY

        # The URL the engine was actually built from, which is the one that
        # matters: the override, not merely the setting.
        url = current_url() or effective_url()
        assert url
        parsed = make_url(url)
        assert parsed.get_backend_name() == "sqlite", (
            f"expected a local SQLite test DSN, got {url!r}"
        )

        database = Path(parsed.database).resolve()
        assert database != PRODUCTION_DATABASE.resolve()
        assert database != PRODUCTION_HISTORY.resolve().parent

        # Under the pytest temporary tree, not under the repository's data dir.
        import tempfile

        assert database.is_relative_to(Path(tempfile.gettempdir()).resolve())
        assert database != Path("data/malguard.db").resolve()
        assert Path(settings.data_dir).resolve() != PRODUCTION_HISTORY.resolve().parent

    def test_spawned_workers_inherit_the_temporary_data_dir(self) -> None:
        """A worker subprocess re-imports settings from the environment, so the
        redirect has to be there too and not only in-process."""
        import os

        from config.settings import settings

        assert os.environ.get("MALGUARD_DATA_DIR") == settings.data_dir
        assert Path(settings.data_dir).resolve() != Path("data").resolve()

    def test_upload_and_report_dirs_are_temporary(self) -> None:
        """The writable locations must be temporary, never the shipped ones.

        Since M7 each test also gets its *own* upload directory rather than
        sharing the session one, so the assertion is on the property that
        actually matters -- "under the system temp dir, and definitely not the
        repository's" -- instead of on the name of the session folder.
        """
        import tempfile

        from config.settings import settings

        temp_root = Path(tempfile.gettempdir()).resolve()
        for setting, production in (
            (settings.upload_dir, Path("uploads")),
            (settings.report_dir, Path("reports")),
        ):
            resolved = Path(setting).resolve()
            assert resolved.is_absolute()
            assert resolved != production.resolve(), f"{setting} points at the production directory"
            assert temp_root in resolved.parents, (
                f"{setting} is not under the system temp dir ({temp_root})"
            )

    def test_each_test_gets_its_own_upload_dir(self) -> None:
        """Uploads must be per-test, or one test can delete another's input.

        This is the M7 fix for the interference M6 verification recorded: the
        application lifespan clears ``settings.upload_path`` on startup, so a
        shared directory let one test remove a still-running job's file.
        """
        from config.settings import settings

        upload_dir = Path(settings.upload_dir).resolve()
        # pytest's per-test directory carries the test's own name, so it is
        # strictly deeper than the session-scoped temp root it was built from.
        assert "malguard_isolated" not in upload_dir.parts, (
            "upload dir is the shared session directory, not a per-test one"
        )
        assert upload_dir.name == "uploads"

    @requires_production_state
    def test_production_history_is_untouched_so_far(self) -> None:
        """Skipped where there is no production history to have touched.

        The hash of the live analyses.json is only knowable where analyses.json
        is. Asserting it in a clean checkout would be asserting the absence of
        the subject, which is not the same claim.
        """
        from tests.conftest import _sha256

        digest = _sha256(PRODUCTION_HISTORY)
        assert digest == ("74dbd433eb08f341f8e1d951d978715f400143fcfcf633ded1db34d38d4401ea"), (
            "production analysis history changed during the test session"
        )


class TestCreateAdmin:
    def test_prompts_for_a_username_when_omitted(self, capsys, monkeypatch) -> None:
        import builtins

        from malguard.security import create_admin
        from malguard.security.user_store import user_store

        monkeypatch.setattr(builtins, "input", lambda *a: "typed-operator")
        monkeypatch.setattr(create_admin, "_read_password", lambda confirm: ADMIN_PASSWORD)
        assert create_admin.main(["--force"]) == 0
        assert user_store.get_by_username("typed-operator") is not None

        out = capsys.readouterr().out
        assert "typed-operator" in out
        # The password must never reach stdout, the log, or an argv.
        assert ADMIN_PASSWORD not in out
        assert "cannot be recovered" in out

    def test_refuses_to_run_without_a_username_on_empty_stdin(self, monkeypatch) -> None:
        import builtins

        from malguard.security import create_admin

        def _eof(*args):
            raise EOFError

        monkeypatch.setattr(builtins, "input", _eof)
        assert create_admin.main(["--force"]) == 2

    def test_refuses_to_add_a_second_user_without_force(self, capsys) -> None:
        from malguard.security import create_admin

        # The bootstrap users already exist.
        assert create_admin.main(["--username", "second-admin"]) == 1
        assert "already exist" in capsys.readouterr().err

    def test_rejects_a_weak_password(self, monkeypatch, capsys) -> None:
        from malguard.security import create_admin

        monkeypatch.setattr(create_admin, "_read_password", lambda confirm: "short")
        assert create_admin.main(["--username", "weakling", "--force"]) == 2
        assert "at least" in capsys.readouterr().err

    def test_rejects_an_invalid_username(self, monkeypatch, capsys) -> None:
        from malguard.security import create_admin

        monkeypatch.setattr(create_admin, "_read_password", lambda confirm: ADMIN_PASSWORD)
        assert create_admin.main(["--username", "a b", "--force"]) == 2
        assert "username must be" in capsys.readouterr().err

    def test_prints_a_fingerprint_that_matches_the_stored_hash(self, capsys, monkeypatch) -> None:
        from malguard.security import create_admin
        from malguard.security.user_store import user_store

        monkeypatch.setattr(create_admin, "_read_password", lambda confirm: ADMIN_PASSWORD)
        assert create_admin.main(["--username", "fingerprint", "--force"]) == 0

        out = capsys.readouterr().out
        stored = user_store.get_by_username("fingerprint")["password_hash"]
        expected = hashlib.sha256(stored.encode("utf-8")).hexdigest()[:16]
        assert expected in out
        # The stored hash itself must never be printed.
        assert stored not in out

    def test_reads_the_password_from_a_pipe(self, monkeypatch) -> None:
        import io
        import sys

        from malguard.security import create_admin

        monkeypatch.setattr(sys.stdin, "isatty", lambda: False, raising=False)
        monkeypatch.setattr(sys, "stdin", io.StringIO("piped-passphrase-value\n"))
        assert create_admin._read_password(confirm=False) == "piped-passphrase-value"

    def test_analyst_role_is_available(self, monkeypatch) -> None:
        from malguard.security import create_admin
        from malguard.security.user_store import user_store

        monkeypatch.setattr(create_admin, "_read_password", lambda confirm: ADMIN_PASSWORD)
        assert (
            create_admin.main(["--username", "readonly-analyst", "--role", "analyst", "--force"])
            == 0
        )
        assert user_store.get_by_username("readonly-analyst")["role"] == "analyst"

    def test_rejects_an_unknown_role(self) -> None:
        from malguard.security import create_admin

        with pytest.raises(SystemExit):
            create_admin.main(["--role", "superuser"])


class TestGenerateSecret:
    def test_prints_a_usable_secret(self, capsys) -> None:
        from malguard.security.generate_secret import main

        assert main([]) == 0
        value = capsys.readouterr().out.strip()
        assert len(value) >= 32
        # It must satisfy the production validator.
        from config.settings import Settings

        assert Settings(_env_file=None, env="production", secret_key=value).secret_key == value

    def test_output_differs_between_runs(self, capsys) -> None:
        from malguard.security.generate_secret import main

        main([])
        first = capsys.readouterr().out.strip()
        main([])
        second = capsys.readouterr().out.strip()
        assert first != second

    def test_refuses_a_weak_length(self, capsys) -> None:
        from malguard.security.generate_secret import main

        assert main(["--bytes", "8"]) == 2
        assert "at least 32" in capsys.readouterr().err

    def test_honours_a_larger_request(self, capsys) -> None:
        from malguard.security.generate_secret import main

        assert main(["--bytes", "64"]) == 0
        assert len(capsys.readouterr().out.strip()) > 64
