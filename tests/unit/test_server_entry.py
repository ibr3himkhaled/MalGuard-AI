"""Tests for the container entrypoint.

This module is the image's ``ENTRYPOINT``: it is the process that decides whether
a container is allowed to touch a database, and it is the first thing an operator
reads when the container comes up wrong. It had no tests at all, which meant the
one behaviour the whole M11 deployment story rests on -- "the container refuses to
migrate" -- was only ever verified by hand, once, on one machine.

What is asserted here:

* In the test environment ``migrate_on_startup`` is overridden, not defaulted: the
  environment is set to true deliberately and the entrypoint must still refuse,
  because a suite must never migrate a database it did not create.
* In a real deployment it is honoured. The refusal that used to live here moved
  into the startup migration itself, which backs the database up first.
* ``--check-only`` resolves and reports the target without importing the app or
  binding a port.
* The startup line names the resolved database target, because "the switch was set"
  is not evidence that it took effect.
* A missing secret key is a loud error, not a silent ephemeral secret.
* Uvicorn is asked for the settings that a reverse-proxied deployment needs, and
  the graceful timeout is larger than the application's own drain.
"""

from __future__ import annotations

import sys
from typing import Any

import pytest

from malguard.api import server_entry


@pytest.fixture(autouse=True)
def _isolated_env(monkeypatch: pytest.MonkeyPatch) -> None:
    """Every test starts from a known environment, never the developer's."""
    from config.settings import settings

    monkeypatch.setenv("MALGUARD_ENV", "test")
    monkeypatch.setenv("MALGUARD_DATA_DIR", "unused-by-these-tests")
    monkeypatch.delenv("MALGUARD_MIGRATE_ON_STARTUP", raising=False)
    monkeypatch.setenv("MALGUARD_SECRET_KEY", "test-secret-key-0123456789abcdef0123")
    # main() forces this off on the process-wide singleton. Restore it afterwards
    # or every later test in the same session inherits the entrypoint's policy.
    monkeypatch.setattr(settings, "migrate_on_startup", settings.migrate_on_startup)


class TestMigrationPolicy:
    """Who decides whether a startup may migrate the database."""

    def test_the_test_environment_still_overrides_the_flag(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("MALGUARD_MIGRATE_ON_STARTUP", "true")
        assert server_entry.main(["--check-only"]) == 0

        from config.settings import settings

        # Not "we passed the default": overridden, because this is a test run.
        assert settings.migrate_on_startup is False

    def test_the_startup_line_says_who_decided(
        self, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        monkeypatch.setenv("MALGUARD_MIGRATE_ON_STARTUP", "true")
        server_entry.main(["--check-only"])
        out = capsys.readouterr().out
        assert "forced off: test run" in out
        assert "migrate_on_startup=False" in out

    def test_a_real_deployment_keeps_the_configured_value(
        self, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        """The regression: an older install must be able to migrate itself.

        The entrypoint used to force the flag off for every deployment, so the
        startup migration in malguard.db.bootstrap never ran and a user upgrading
        an install met a 500 on the first upload. The test run is the only
        process that still overrides it, which is asserted by pretending not to
        be one.
        """
        from config.settings import settings

        monkeypatch.setattr(settings, "migrate_on_startup", True)
        monkeypatch.setattr(server_entry, "_in_test_environment", lambda: False)

        assert server_entry._apply_startup_migration_policy() is False
        assert settings.migrate_on_startup is True

        server_entry._log_startup(forced=False)
        out = capsys.readouterr().out
        assert "from configuration" in out

    def test_check_only_does_not_import_the_application(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        """--check-only must be safe to run against any database.

        If it started the app it would run the lifespan, which boots the analysis
        worker pool and opens the database. A diagnostic meant to answer "which
        database would this use?" must not itself have effects.
        """
        sys.modules.pop("malguard.api.server", None)
        server_entry.main(["--check-only"])
        assert "malguard.api.server" not in sys.modules
        assert "check-only: not serving." in capsys.readouterr().out


class TestStartupLogging:
    def test_the_resolved_target_is_printed(self, capsys: pytest.CaptureFixture[str]) -> None:
        """A process that silently opens the wrong database is the M10.1 failure."""
        server_entry.main(["--check-only"])
        out = capsys.readouterr().out
        assert server_entry.STARTUP_LOG.split("%s")[0] in out
        assert "->" in out

    def test_database_description_is_printed(self, capsys: pytest.CaptureFixture[str]) -> None:
        server_entry.main(["--check-only"])
        # resolve_database().describe() states the backend and what decided it.
        out = capsys.readouterr().out
        assert len(out.splitlines()) >= 3


class _RecordingLogger:
    """Stands in for the module logger so a call can be asserted directly.

    Asserting through the real logging machinery does not work here:
    ``_log_startup`` calls ``logging.basicConfig``, and the per-test fixtures
    install the application's own file and console handlers on the ``malguard``
    logger, so whether a record reaches a given capture point depends on
    fixture ordering rather than on the code under test. Swapping the logger is
    the honest way to assert *that the warning is emitted*.
    """

    def __init__(self) -> None:
        self.errors: list[str] = []
        self.warnings: list[str] = []

    def error(self, message: str, *args: object, **kwargs: object) -> None:
        self.errors.append(message % args if args else message)

    def warning(self, message: str, *args: object, **kwargs: object) -> None:
        self.warnings.append(message % args if args else message)


class TestSecretKey:
    def test_a_missing_secret_is_logged_as_an_error(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A missing secret must be loud.

        The application carries on with an ephemeral key so an operator can still
        reach the health endpoint, which means the failure mode of getting this
        wrong is a service that looks healthy and silently forgets every session
        on restart. The log line is the only signal, so it is asserted here.
        """
        monkeypatch.setattr("config.settings.settings.secret_key", "", raising=True)
        recorder = _RecordingLogger()
        monkeypatch.setattr(server_entry, "logger", recorder)

        server_entry.main(["--check-only"])

        assert any("MALGUARD_SECRET_KEY" in m for m in recorder.errors), recorder.errors

    def test_a_present_secret_is_not_warned_about(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The converse, so the warning cannot become unconditional noise."""
        monkeypatch.setattr(
            "config.settings.settings.secret_key", "a-perfectly-fine-secret-value"
        )
        recorder = _RecordingLogger()
        monkeypatch.setattr(server_entry, "logger", recorder)

        server_entry.main(["--check-only"])

        assert not [m for m in recorder.errors if "MALGUARD_SECRET_KEY" in m]


class TestUvicornInvocation:
    """The run itself is mocked: binding a port is not a unit test's job."""

    @pytest.fixture
    def _capture_run(self, monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
        captured: dict[str, Any] = {}

        class _FakeUvicorn:
            @staticmethod
            def run(app: Any, **kwargs: Any) -> None:
                captured["app"] = app
                captured["kwargs"] = kwargs

        monkeypatch.setitem(sys.modules, "uvicorn", _FakeUvicorn)
        # Set on the settings *object*, not the environment. `config.settings`
        # builds a module-level Settings() at import time, so an env var changed
        # after that has no effect on what the entrypoint reads. Asserting the
        # entrypoint honours os.environ here would be asserting something false.
        monkeypatch.setattr("config.settings.settings.host", "0.0.0.0")
        monkeypatch.setattr("config.settings.settings.port", 8123)
        monkeypatch.setattr("config.settings.settings.trusted_proxies", "")
        return captured

    def test_host_and_port_come_from_settings(
        self, _capture_run: dict[str, Any]
    ) -> None:
        assert server_entry.main([]) == 0
        kwargs = _capture_run["kwargs"]
        assert kwargs["host"] == "0.0.0.0"
        assert kwargs["port"] == 8123

    def test_command_line_overrides_settings(
        self, _capture_run: dict[str, Any]
    ) -> None:
        server_entry.main(["--host", "127.0.0.1", "--port", "9999"])
        kwargs = _capture_run["kwargs"]
        assert kwargs["host"] == "127.0.0.1"
        assert kwargs["port"] == 9999

    def test_proxy_headers_are_trusted(
        self, _capture_run: dict[str, Any]
    ) -> None:
        """Behind a reverse proxy the client IP comes from the forwarded header.

        With this off, every request looks like it came from the proxy, so
        rate limiting collapses to a single bucket and audit logs record one IP.
        """
        assert server_entry.main([]) == 0
        kwargs = _capture_run["kwargs"]
        assert kwargs["proxy_headers"] is True
        assert kwargs["forwarded_allow_ips"] == "127.0.0.1"

    def test_only_configured_proxy_addresses_are_trusted(
        self, _capture_run: dict[str, Any], monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr("config.settings.settings.trusted_proxies", "10.0.0.5,10.0.0.6")
        assert server_entry.main([]) == 0
        assert _capture_run["kwargs"]["forwarded_allow_ips"] == "10.0.0.5,10.0.0.6"

    def test_a_single_worker_is_requested(
        self, _capture_run: dict[str, Any]
    ) -> None:
        """Extra workers would duplicate the thread pool and contend on SQLite."""
        assert server_entry.main([]) == 0
        assert _capture_run["kwargs"]["workers"] == 1

    def test_graceful_timeout_exceeds_the_application_drain(
        self, _capture_run: dict[str, Any]
    ) -> None:
        """Getting this backwards does not fail loudly; it kills near-done analyses."""
        from malguard.api.server import SHUTDOWN_DRAIN_SECONDS

        assert server_entry.main([]) == 0
        assert (
            _capture_run["kwargs"]["timeout_graceful_shutdown"]
            > SHUTDOWN_DRAIN_SECONDS
        )
        assert server_entry.GRACEFUL_SHUTDOWN_SECONDS > SHUTDOWN_DRAIN_SECONDS


def test_entrypoint_is_the_module_the_image_names() -> None:
    """If this module is renamed, the image's ENTRYPOINT breaks silently."""
    assert server_entry.__name__ == "malguard.api.server_entry"
    assert hasattr(server_entry, "main")
    assert callable(server_entry.main)
