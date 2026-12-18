"""Optional engine configuration and MISP service semantics.

MISP is disabled by default, configured only through the application Settings
surface (``MALGUARD_`` prefix / repo ``.env``), and malformed optional values
must never prevent the core application from starting.
"""

from __future__ import annotations

import json
from types import SimpleNamespace

import config.settings as settings_module
from config.settings import Settings
from malguard.security_intelligence.threat_intelligence.misp import (
    MISPAttribute,
    MISPClient,
    MISPConfig,
    MISPResult,
    MISPService,
    MISPStatus,
)


def _settings(**overrides) -> Settings:
    values = {
        "_env_file": None,
        "env": "development",
        "secret_key": "a-stable-test-key-with-more-than-32-bytes",
        "trusted_proxies": "",
    }
    values.update(overrides)
    return Settings(**values)


def test_optional_engine_defaults_are_safe() -> None:
    configured = _settings()

    assert configured.yara_enabled is True
    assert configured.yara_timeout_seconds == 30.0
    assert configured.capa_enabled is True
    assert configured.capa_path == ""
    assert configured.capa_rules_dir == ""
    assert configured.capa_timeout_seconds == 60.0

    assert configured.misp_enabled is False
    assert configured.misp_url == ""
    assert configured.misp_api_key == ""
    assert "misp_api_key=" not in repr(configured)
    assert "misp_timeout=" in repr(configured)
    assert configured.misp_verify_tls is True
    assert configured.misp_timeout == 10


def test_malformed_optional_engine_values_fall_back_to_safe_defaults(
    monkeypatch,
) -> None:
    monkeypatch.setenv("MALGUARD_MISP_TIMEOUT", "not-a-number")
    monkeypatch.setenv("MALGUARD_MISP_VERIFY_TLS", "maybe")
    monkeypatch.setenv("MALGUARD_CAPA_TIMEOUT_SECONDS", "oops")
    monkeypatch.setenv("MALGUARD_YARA_TIMEOUT_SECONDS", "bad")

    configured = Settings(
        _env_file=None,
        env="development",
        secret_key="a-stable-test-key-with-more-than-32-bytes",
        trusted_proxies="",
    )

    assert configured.misp_timeout == 10
    assert configured.misp_verify_tls is True
    assert configured.capa_timeout_seconds == 60.0
    assert configured.yara_timeout_seconds == 30.0


def test_misp_config_reads_prefixed_environment_values(monkeypatch) -> None:
    monkeypatch.setenv("MALGUARD_MISP_URL", "https://misp.example.invalid")
    monkeypatch.setenv("MALGUARD_MISP_API_KEY", "test-api-key-value")
    monkeypatch.setenv("MALGUARD_MISP_ENABLED", "true")
    monkeypatch.setenv("MALGUARD_MISP_VERIFY_TLS", "false")
    monkeypatch.setenv("MALGUARD_MISP_TIMEOUT", "25")

    config = MISPConfig.from_env()

    assert config.url == "https://misp.example.invalid"
    assert config.api_key == "test-api-key-value"
    assert config.enabled is True
    assert config.verify_tls is False
    assert config.timeout == 25
    assert config.has_credentials() is True
    assert config.is_configured() is True
    assert "test-api-key-value" not in repr(config)


def test_misp_config_never_raises_on_malformed_legacy_or_prefixed_timeout(
    monkeypatch,
) -> None:
    # Legacy unprefixed names are not a second configuration surface; if an
    # operator still has a malformed one in the environment, startup must not
    # fail because of it.
    monkeypatch.setenv("MISP_TIMEOUT", "not-a-number")
    monkeypatch.setenv("MALGUARD_MISP_TIMEOUT", "still-not-a-number")

    config = MISPConfig.from_env()
    assert config.timeout == 10


def test_legacy_unprefixed_misp_variables_are_read_with_warning_and_no_secret(
    monkeypatch, caplog
) -> None:
    for name in (
        "MALGUARD_MISP_ENABLED",
        "MALGUARD_MISP_URL",
        "MALGUARD_MISP_API_KEY",
        "MALGUARD_MISP_VERIFY_TLS",
        "MALGUARD_MISP_TIMEOUT",
    ):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(
        settings_module,
        "settings",
        SimpleNamespace(
            model_fields_set=set(),
            misp_enabled=False,
            misp_url="",
            misp_api_key="",
            misp_verify_tls=True,
            misp_timeout=10,
        ),
    )
    monkeypatch.setenv("MISP_ENABLED", "true")
    monkeypatch.setenv("MISP_URL", "https://legacy.invalid")
    monkeypatch.setenv("MISP_API_KEY", "legacy-secret-value")
    monkeypatch.setenv("MISP_VERIFY_TLS", "false")
    monkeypatch.setenv("MISP_TIMEOUT", "25")

    with caplog.at_level("WARNING"):
        config = MISPConfig.from_env()

    assert config.enabled is True
    assert config.url == "https://legacy.invalid"
    assert config.api_key == "legacy-secret-value"
    assert config.verify_tls is False
    assert config.timeout == 25
    assert "MISP_API_KEY" in caplog.text
    assert "MISP_URL" in caplog.text
    assert "legacy-secret-value" not in caplog.text


def test_legacy_misp_url_and_key_alone_do_not_enable(
    monkeypatch, caplog
) -> None:
    for name in (
        "MALGUARD_MISP_ENABLED",
        "MALGUARD_MISP_URL",
        "MALGUARD_MISP_API_KEY",
        "MALGUARD_MISP_VERIFY_TLS",
        "MALGUARD_MISP_TIMEOUT",
    ):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(settings, "misp_enabled", False, raising=False)
    monkeypatch.setattr(settings, "misp_url", "", raising=False)
    monkeypatch.setattr(settings, "misp_api_key", "", raising=False)
    monkeypatch.setattr(settings, "misp_verify_tls", True, raising=False)
    monkeypatch.setattr(settings, "misp_timeout", 10, raising=False)
    monkeypatch.setenv("MISP_URL", "https://legacy.invalid")
    monkeypatch.setenv("MISP_API_KEY", "legacy-key")

    with caplog.at_level("WARNING"):
        config = MISPConfig.from_env()

    assert config.enabled is False
    assert config.url == "https://legacy.invalid"
    assert config.api_key == "legacy-key"
    assert config.is_configured() is False
    assert config.configuration_status() is MISPStatus.DISABLED
    assert "MISP_API_KEY" in caplog.text


def test_canonical_misp_environment_and_settings_take_precedence_over_legacy(
    monkeypatch, caplog
) -> None:
    monkeypatch.setenv("MALGUARD_MISP_URL", "https://canonical.invalid")
    monkeypatch.setenv("MALGUARD_MISP_API_KEY", "canonical-secret-value")
    monkeypatch.setenv("MALGUARD_MISP_ENABLED", "false")
    monkeypatch.setenv("MISP_URL", "https://legacy.invalid")
    monkeypatch.setenv("MISP_API_KEY", "legacy-secret-value")
    monkeypatch.setenv("MISP_ENABLED", "true")
    monkeypatch.setenv("MISP_TIMEOUT", "99")
    monkeypatch.setattr(
        settings_module,
        "settings",
        SimpleNamespace(
            model_fields_set=set(),
            misp_enabled=False,
            misp_url="",
            misp_api_key="",
            misp_verify_tls=True,
            misp_timeout=17,
        ),
    )

    with caplog.at_level("WARNING"):
        config = MISPConfig.from_env()

    assert config.url == "https://canonical.invalid"
    assert config.api_key == "canonical-secret-value"
    assert config.enabled is False
    assert config.timeout == 17
    assert "MISP_URL" not in caplog.text
    assert "MISP_API_KEY" not in caplog.text
    assert "MISP_ENABLED" not in caplog.text
    assert "legacy-secret-value" not in caplog.text
    assert "canonical-secret-value" not in caplog.text

    monkeypatch.delenv("MALGUARD_MISP_URL")
    monkeypatch.delenv("MALGUARD_MISP_API_KEY")
    monkeypatch.delenv("MALGUARD_MISP_ENABLED")
    monkeypatch.setattr(
        settings_module,
        "settings",
        SimpleNamespace(
            model_fields_set={"misp_url", "misp_api_key", "misp_enabled"},
            misp_enabled=True,
            misp_url="https://settings.invalid",
            misp_api_key="settings-secret",
            misp_verify_tls=True,
            misp_timeout=17,
        ),
    )
    caplog.clear()

    with caplog.at_level("WARNING"):
        settings_config = MISPConfig.from_env()

    assert settings_config.url == "https://settings.invalid"
    assert settings_config.api_key == "settings-secret"
    assert settings_config.enabled is True
    assert "MISP_URL" not in caplog.text
    assert "MISP_API_KEY" not in caplog.text
    assert "MISP_ENABLED" not in caplog.text


def test_misp_service_distinguishes_disabled_from_not_configured() -> None:
    disabled = MISPService(MISPConfig(enabled=False))
    disabled_result = disabled.lookup_indicator("example.com", "domain")
    assert disabled_result.status is MISPStatus.DISABLED
    assert "not configured" in (disabled_result.error or "").lower()

    enabled_without_credentials = MISPService(MISPConfig(enabled=True))
    missing_result = enabled_without_credentials.lookup_indicator(
        "example.com", "domain"
    )
    assert missing_result.status is MISPStatus.NOT_CONFIGURED
    assert "MALGUARD_MISP_URL" in (missing_result.error or "")


def test_env_example_documents_optional_engine_defaults() -> None:
    from pathlib import Path

    path = Path(__file__).resolve().parents[3] / ".env.example"
    shipped = Settings(
        _env_file=path,
        _env_file_encoding="utf-8",
        env="development",
        secret_key="a-stable-test-key-with-more-than-32-bytes",
        trusted_proxies="",
    )

    assert shipped.yara_enabled is True
    assert shipped.capa_enabled is True
    assert shipped.misp_enabled is False
    assert "MALGUARD_CAPA_PATH=" in path.read_text(encoding="utf-8")
    assert "MALGUARD_MISP_URL=" in path.read_text(encoding="utf-8")


def test_misp_client_init_failure_is_lazy_and_falls_back_to_http(
    monkeypatch,
) -> None:
    class Response:
        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, tb):
            return False

        def read(self):
            return json.dumps({"response": {"Attribute": []}}).encode()

    def broken_init(self):
        raise RuntimeError("PyMISP cannot reach the server")

    monkeypatch.setattr(MISPClient, "_init_pymisp", broken_init)

    # Construction must not perform network work or raise.
    client = MISPClient(
        MISPConfig(
            url="https://misp.example.invalid",
            api_key="test-key",
            enabled=True,
        )
    )
    monkeypatch.setattr("urllib.request.urlopen", lambda *a, **k: Response())

    result = client.search_attribute("example.com", "domain")

    assert result.status is MISPStatus.ENABLED
    assert result.matches == []


def test_misp_errors_redact_api_key_and_host_paths(monkeypatch) -> None:
    monkeypatch.setattr(MISPClient, "_init_pymisp", lambda self: None)
    client = MISPClient(
        MISPConfig(
            url="https://misp.example.invalid",
            api_key="super-secret-api-key",
            enabled=True,
        )
    )

    def fail(*args, **kwargs):
        raise OSError(
            "lookup failed with super-secret-api-key at "
            r"C:\Users\Ibrahim\private\misp\cache.db"
        )

    monkeypatch.setattr("urllib.request.urlopen", fail)

    result = client.search_attribute("example.com", "domain")

    assert result.status is MISPStatus.ERROR
    assert result.error
    assert "super-secret-api-key" not in result.error
    assert "C:\\Users\\Ibrahim" not in result.error


def test_misp_service_does_not_cache_errors_or_mutate_cached_results() -> None:
    class FakeClient:
        def __init__(self) -> None:
            self.calls = 0

        def is_available(self) -> bool:
            return True

        def search_attribute(self, value: str, attribute_type: str) -> MISPResult:
            self.calls += 1
            if self.calls == 1:
                return MISPResult(
                    status=MISPStatus.ERROR,
                    indicator=value,
                    indicator_type=attribute_type,
                    error="temporary failure",
                )
            return MISPResult(
                status=MISPStatus.ENABLED,
                indicator=value,
                indicator_type=attribute_type,
            )

        def check_warning_list(self, value: str) -> list[str]:
            return []

    service = MISPService(
        MISPConfig(
            url="https://misp.example.invalid",
            api_key="test-key",
            enabled=True,
        )
    )
    fake = FakeClient()
    service.client = fake

    first = service.lookup_indicator("example.com", "domain")
    assert first.status is MISPStatus.ERROR
    assert first.cache_hit is False

    second = service.lookup_indicator("example.com", "domain")
    assert second.status is MISPStatus.ENABLED
    assert fake.calls == 2

    third = service.lookup_indicator("example.com", "domain")
    assert third.status is MISPStatus.ENABLED
    assert third.cache_hit is True
    assert fake.calls == 2
    assert second.cache_hit is False
    assert second.cache_age_seconds is None


class _DeepCopyClient:
    def __init__(self) -> None:
        self.calls: list[tuple[str, str]] = []

    def is_available(self) -> bool:
        return True

    def _result(self, value: str, attribute_type: str) -> MISPResult:
        return MISPResult(
            status=MISPStatus.ENABLED,
            indicator=value,
            indicator_type=attribute_type,
            matches=[
                MISPAttribute(
                    attribute_uuid="uuid-1",
                    attribute_type=attribute_type,
                    value=value,
                    event_info="original event",
                )
            ],
            warning_list_matches=["original-warning"],
        )

    def search_attribute(self, value: str, attribute_type: str) -> MISPResult:
        self.calls.append((value, attribute_type))
        return self._result(value, attribute_type)

    def check_warning_list(self, value: str) -> list[str]:
        return ["original-warning"]


def test_misp_cache_isolates_nested_matches_from_storage_retrieval_and_caller() -> None:
    service = MISPService(
        MISPConfig(
            url="https://misp.example.invalid",
            api_key="test-key",
            enabled=True,
        )
    )
    fake = _DeepCopyClient()
    service.client = fake

    first = service.lookup_indicator("example.com", "domain")
    assert first.cache_hit is False
    # Caller mutation after the first, uncached lookup must not leak into the
    # stored cache snapshot.
    first.matches[0].value = "mutated-by-caller"
    first.matches[0].event_info = "mutated event"
    first.matches.append(
        MISPAttribute(
            attribute_uuid="injected",
            attribute_type="domain",
            value="injected.invalid",
        )
    )
    first.warning_list_matches.append("mutated-warning")

    second = service.lookup_indicator("example.com", "domain")
    assert second.cache_hit is True
    assert fake.calls == [("example.com", "domain")]
    assert len(second.matches) == 1
    assert second.matches[0].value == "example.com"
    assert second.matches[0].event_info == "original event"
    assert second.warning_list_matches == ["original-warning"]

    # Mutating a cache-hit result must not corrupt the stored snapshot or the
    # next cache hit.
    second.matches[0].value = "mutated-by-cache-hit"
    second.warning_list_matches.append("cache-hit-warning")

    third = service.lookup_indicator("example.com", "domain")
    assert third.cache_hit is True
    assert third.cache_age_seconds is not None
    assert len(third.matches) == 1
    assert third.matches[0].value == "example.com"
    assert third.warning_list_matches == ["original-warning"]


def test_misp_cache_preserves_ttl_and_caches_clean_no_match(monkeypatch) -> None:
    from malguard.security_intelligence.threat_intelligence import misp as misp_module

    class NoMatchClient:
        def __init__(self) -> None:
            self.calls = 0

        def is_available(self) -> bool:
            return True

        def search_attribute(self, value: str, attribute_type: str) -> MISPResult:
            self.calls += 1
            return MISPResult(
                status=MISPStatus.ENABLED,
                indicator=value,
                indicator_type=attribute_type,
            )

        def check_warning_list(self, value: str) -> list[str]:
            return []

    clock = {"now": 1000.0}
    monkeypatch.setattr(misp_module.time, "time", lambda: clock["now"])
    service = MISPService(
        MISPConfig(
            url="https://misp.example.invalid",
            api_key="test-key",
            enabled=True,
        )
    )
    fake = NoMatchClient()
    service.client = fake

    first = service.lookup_indicator("example.com", "domain")
    assert first.status is MISPStatus.ENABLED
    assert first.matches == []
    assert first.cache_hit is False
    second = service.lookup_indicator("example.com", "domain")
    assert second.cache_hit is True
    assert fake.calls == 1

    clock["now"] += service._cache_ttl_seconds + 1
    third = service.lookup_indicator("example.com", "domain")
    assert third.cache_hit is False
    assert fake.calls == 2


def test_misp_lookup_wrappers_use_cache_and_keep_indicator_types() -> None:
    service = MISPService(
        MISPConfig(
            url="https://misp.example.invalid",
            api_key="test-key",
            enabled=True,
        )
    )
    fake = _DeepCopyClient()
    service.client = fake

    hash_first = service.lookup_hash("a" * 64, "sha256")
    hash_second = service.lookup_hash("a" * 64, "sha256")
    ip_first = service.lookup_ip("192.0.2.10")
    ip_second = service.lookup_ip("192.0.2.10")
    domain_first = service.lookup_domain("example.com")
    domain_second = service.lookup_domain("example.com")

    assert fake.calls == [
        ("a" * 64, "sha256"),
        ("192.0.2.10", "ip-dst|ip-src"),
        ("example.com", "domain"),
    ]
    assert hash_first.indicator_type == "sha256"
    assert hash_second.cache_hit is True
    assert hash_second.matches[0].value == "a" * 64
    assert ip_first.indicator_type == "ip-dst|ip-src"
    assert ip_second.cache_hit is True
    assert ip_second.matches[0].value == "192.0.2.10"
    assert domain_first.indicator_type == "domain"
    assert domain_second.cache_hit is True

    hash_second.matches[0].value = "mutated"
    ip_second.matches[0].value = "mutated"
    domain_second.matches[0].value = "mutated"
    assert service.lookup_hash("a" * 64, "sha256").matches[0].value == "a" * 64
    assert service.lookup_ip("192.0.2.10").matches[0].value == "192.0.2.10"
    assert service.lookup_domain("example.com").matches[0].value == "example.com"
    assert len(fake.calls) == 3

def test_explicit_settings_false_beats_legacy_misp_enabled_true(monkeypatch, caplog) -> None:
    from types import SimpleNamespace
    import config.settings as settings_module

    for name in (
        "MALGUARD_MISP_ENABLED",
        "MALGUARD_MISP_URL",
        "MALGUARD_MISP_API_KEY",
        "MALGUARD_MISP_VERIFY_TLS",
        "MALGUARD_MISP_TIMEOUT",
    ):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("MISP_ENABLED", "true")
    monkeypatch.setattr(
        settings_module,
        "settings",
        SimpleNamespace(
            model_fields_set={"misp_enabled"},
            misp_enabled=False,
            misp_url="",
            misp_api_key="",
            misp_verify_tls=True,
            misp_timeout=10,
        ),
    )

    with caplog.at_level("WARNING"):
        config = MISPConfig.from_env()

    assert config.enabled is False
    assert "MISP_ENABLED" not in caplog.text

