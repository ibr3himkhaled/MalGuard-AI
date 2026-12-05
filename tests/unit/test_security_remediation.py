from __future__ import annotations

import hashlib
import hmac
from types import SimpleNamespace

import httpx
import pytest
from pydantic import ValidationError

from config.settings import Settings, settings
from malguard.analyzers.archive.features import _Scan
from malguard.api.routes.analyst_feedback import _csv_safe_cell
from malguard.forensics.yara_rules import YaraRuleStore
from malguard.security.api_tokens import ApiTokenStore
from malguard.security.secret_encryption import (
    decrypt_secret,
    encrypt_legacy_notification_secrets,
    encrypt_secret,
    is_encrypted_secret,
)
from malguard.security_intelligence.notifications import (
    MAX_WEBHOOK_RESPONSE_BYTES,
    NotificationAdapter,
    _is_non_global_address,
)


def test_production_settings_refuse_http_first_run_setup() -> None:
    with pytest.raises(ValidationError, match="MALGUARD_ENABLE_FIRST_RUN_SETUP"):
        Settings(
            env="production",
            secret_key="production-test-secret-" + ("x" * 40),
            enable_first_run_setup=True,
        )



@pytest.mark.parametrize(
    "trusted_proxies",
    ["*", "localhost", "proxy.internal.example"],
)
def test_trusted_proxy_setting_rejects_wildcards_and_hostnames(
    trusted_proxies: str,
) -> None:
    with pytest.raises(ValidationError, match="IP addresses or CIDR networks"):
        Settings(
            env="development",
            secret_key="development-test-secret-" + ("x" * 40),
            trusted_proxies=trusted_proxies,
        )


def test_trusted_proxy_setting_accepts_exact_ip_and_cidr() -> None:
    configured = Settings(
        env="development",
        secret_key="development-test-secret-" + ("x" * 40),
        trusted_proxies="127.0.0.1,10.0.0.0/8,2001:db8::1",
    )
    assert configured.trusted_proxy_set == {
        "127.0.0.1",
        "10.0.0.0/8",
        "2001:db8::1",
    }


def test_uvicorn_forwarded_header_allowlist_is_never_wildcard(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from malguard.api.server_entry import _forwarded_allow_ips

    monkeypatch.setattr(settings, "trusted_proxies", "")
    assert _forwarded_allow_ips() == "127.0.0.1,::1"
    monkeypatch.setattr(settings, "trusted_proxies", "10.0.0.0/8,127.0.0.1")
    assert _forwarded_allow_ips() == "10.0.0.0/8,127.0.0.1"

def test_first_run_setup_is_disabled_by_default() -> None:
    configured = Settings(
        env="development",
        secret_key="development-test-secret-" + ("x" * 40),
    )
    assert configured.enable_first_run_setup is False


@pytest.mark.parametrize(
    ("names", "expected_executable", "expected_script"),
    [
        (("run.ps1", "sample.exe"), True, True),
        (("sample.exe", "run.ps1"), True, True),
        (("install.msi", "launch.js"), True, True),
        (("launch.js", "install.msi"), True, True),
    ],
)
def test_archive_indicator_flags_accumulate_independent_of_member_order(
    names: tuple[str, str],
    expected_executable: bool,
    expected_script: bool,
) -> None:
    features = {
        "has_executable": False,
        "has_script": False,
        "suspicious_filename_score": 0,
        "has_suspicious_filename": False,
        "nested_archive_depth": 0,
    }
    scan = _Scan(features)
    for name in names:
        scan.observe(name, 1)
    assert features["has_executable"] is expected_executable
    assert features["has_script"] is expected_script


@pytest.mark.parametrize(
    "value",
    [
        "=HYPERLINK(\"https://example.invalid\",\"click\")",
        "+SUM(1,1)",
        "-1+1",
        "@SUM(1,1)",
        "  =1+1",
        "\t=1+1",
        "\r@SUM(1,1)",
        "\n+1+1",
        "\ufeff=1+1",
        "\x00@SUM(1,1)",
    ],
)
def test_csv_export_neutralizes_spreadsheet_formula_prefixes(value: str) -> None:
    assert _csv_safe_cell(value) == "'" + value


def test_csv_export_preserves_non_formula_text_and_numeric_values() -> None:
    assert _csv_safe_cell("ordinary analyst note") == "ordinary analyst note"
    assert _csv_safe_cell(17) == 17
    assert _csv_safe_cell(-0.25) == -0.25
    assert _csv_safe_cell(None) is None


def test_development_secret_encryption_refuses_ephemeral_session_key(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(settings, "env", "development")
    monkeypatch.setattr(settings, "notification_encryption_key", "")
    monkeypatch.setattr(
        settings,
        "secret_key",
        "ephemeral-development-session-key-" + ("x" * 24),
    )
    with pytest.raises(RuntimeError, match="stable, separate"):
        encrypt_secret("smtp-password")


def test_notification_secrets_are_authenticated_ciphertext(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        settings,
        "notification_encryption_key",
        "unit-test-notification-key-" + ("x" * 40),
    )
    monkeypatch.setattr(settings, "secret_key", "different-session-signing-key-" + ("y" * 40))
    plaintext = "smtp-password-that-must-not-be-stored"
    encrypted = encrypt_secret(plaintext)
    assert is_encrypted_secret(encrypted)
    assert plaintext not in encrypted
    assert decrypt_secret(encrypted) == plaintext

    # Session-signing key rotation must not affect secrets when a dedicated key
    # is configured.
    monkeypatch.setattr(settings, "secret_key", "rotated-session-key-" + ("z" * 40))
    assert decrypt_secret(encrypted) == plaintext

    tamper_index = len("fernet:v1:") + 4
    replacement = "A" if encrypted[tamper_index] != "A" else "B"
    tampered = (
        encrypted[:tamper_index]
        + replacement
        + encrypted[tamper_index + 1 :]
    )
    with pytest.raises(ValueError, match="cannot be decrypted"):
        decrypt_secret(tampered)



def test_legacy_notification_secret_rows_are_migrated_once(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import malguard.security.secret_encryption as secrets_module

    monkeypatch.setattr(
        settings,
        "notification_encryption_key",
        "unit-test-migration-key-" + ("x" * 40),
    )
    legacy = SimpleNamespace(encrypted_value="legacy-smtp-password")
    already_encrypted = SimpleNamespace(
        encrypted_value=encrypt_secret("current-smtp-password")
    )

    class FakeSession:
        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, traceback):
            return False

        def execute(self, _statement):
            return self

        def scalars(self):
            return self

        def all(self):
            return [legacy, already_encrypted]

    monkeypatch.setattr(secrets_module, "session_scope", FakeSession)
    assert encrypt_legacy_notification_secrets() == 1
    assert decrypt_secret(legacy.encrypted_value) == "legacy-smtp-password"
    assert decrypt_secret(already_encrypted.encrypted_value) == "current-smtp-password"


def test_api_token_store_revokes_every_token_for_one_user(tmp_path) -> None:
    store = ApiTokenStore()
    store.path = tmp_path / "tokens.json"
    first, _ = store.issue("user-1", "first", scopes=["read"])
    second, _ = store.issue("user-1", "second", scopes=["write"])
    other, _ = store.issue("user-2", "other", scopes=["read"])

    assert store.verify(first) is not None
    assert store.verify(second) is not None
    assert store.revoke_all_for_user("user-1") == 2
    assert store.verify(first) is None
    assert store.verify(second) is None
    assert store.verify(other) is not None
    assert store.revoke_all_for_user("user-1") == 0


def test_yara_rollback_fails_honestly_until_snapshot_restore_exists() -> None:
    owner = SimpleNamespace(is_admin=True, username="admin")
    with pytest.raises(NotImplementedError, match="prior ruleset snapshots"):
        YaraRuleStore().rollback_ruleset(owner=owner)


def _webhook_alert() -> SimpleNamespace:
    return SimpleNamespace(
        id="alert-123",
        severity="high",
        matched_indicator_type="domain",
        matched_indicator_defanged="example[.]invalid",
        matched_indicator_value="example.invalid",
        analysis_id="analysis-123",
        source_engine="test",
        match_timestamp=None,
        status="new",
    )


def _webhook_adapter(handler) -> NotificationAdapter:
    adapter = NotificationAdapter()
    adapter._http_client.close()
    adapter._http_client = httpx.Client(
        transport=httpx.MockTransport(handler),
        follow_redirects=False,
        trust_env=False,
    )
    return adapter



@pytest.mark.parametrize(
    "address",
    [
        "127.0.0.1",
        "10.10.10.10",
        "169.254.1.1",
        "0.0.0.0",
        "255.255.255.255",
        "192.0.2.10",
        "::1",
        "fc00::1",
        "::ffff:127.0.0.1",
    ],
)
def test_webhook_destination_rejects_non_global_addresses(address: str) -> None:
    assert _is_non_global_address(address)


def test_webhook_destination_accepts_global_address() -> None:
    assert not _is_non_global_address("93.184.216.34")


def test_webhook_pins_validated_ip_and_uses_hmac(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import malguard.security_intelligence.notifications as notifications

    monkeypatch.setattr(
        notifications,
        "_resolve_and_validate_host",
        lambda host, allow_private=False: ["93.184.216.34"],
    )
    observed: dict[str, object] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        observed["url_host"] = request.url.host
        observed["host_header"] = request.headers.get("host")
        observed["sni"] = request.extensions.get("sni_hostname")
        observed["signature"] = request.headers.get("X-Malguard-Signature")
        observed["body"] = request.content
        return httpx.Response(200, content=b"ok")

    adapter = _webhook_adapter(handler)
    config = SimpleNamespace(webhook_url="https://alerts.example.test/hooks/malguard")
    try:
        delivery = adapter.deliver_webhook(
            alert=_webhook_alert(),
            config=config,
            secret="webhook-shared-secret",
        )
    finally:
        adapter.close()

    assert delivery.status == "delivered"
    assert observed["url_host"] == "93.184.216.34"
    assert observed["host_header"] == "alerts.example.test"
    assert observed["sni"] == "alerts.example.test"
    body = observed["body"]
    expected = hmac.new(
        b"webhook-shared-secret",
        body,  # type: ignore[arg-type]
        hashlib.sha256,
    ).hexdigest()
    assert observed["signature"] == f"sha256={expected}"


def test_webhook_response_body_is_bounded(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import malguard.security_intelligence.notifications as notifications

    monkeypatch.setattr(
        notifications,
        "_resolve_and_validate_host",
        lambda host, allow_private=False: ["93.184.216.34"],
    )
    adapter = _webhook_adapter(
        lambda request: httpx.Response(
            200,
            content=b"x" * (MAX_WEBHOOK_RESPONSE_BYTES + 1),
        )
    )
    config = SimpleNamespace(webhook_url="https://alerts.example.test/hooks/malguard")
    try:
        delivery = adapter.deliver_webhook(alert=_webhook_alert(), config=config)
    finally:
        adapter.close()

    assert delivery.status == "failed"
    assert "response exceeded" in (delivery.error_message or "")
