from __future__ import annotations

import hashlib
import hmac
from datetime import datetime, timezone
from types import SimpleNamespace
from unittest.mock import patch
from uuid import uuid4

from malguard.security_intelligence import notifications as module


class _Response:
    def __init__(self, status: int, body: bytes) -> None:
        self.status = status
        self._body = body

    def read(self, size: int = -1) -> bytes:
        return self._body[:size]


class _Connection:
    last = None

    def __init__(self, host, port, address, timeout):
        self.host = host
        self.port = port
        self.address = address
        self.timeout = timeout
        self.request_args = None
        self.response = _Response(204, b"")
        _Connection.last = self

    def request(self, method, target, body=None, headers=None):
        self.request_args = (method, target, body, headers)

    def getresponse(self):
        return self.response

    def close(self):
        pass


def _alert():
    return SimpleNamespace(
        id=uuid4(),
        severity="high",
        matched_indicator_type="domain",
        matched_indicator_value="example.com",
        matched_indicator_defanged="example[.]com",
        analysis_id="analysis-1",
        source_engine="ioc",
        match_timestamp=datetime.now(timezone.utc),
        status="new",
    )


def _config(url="https://webhook.example.test/ingest"):
    return SimpleNamespace(id=uuid4(), webhook_url=url)


def test_webhook_signs_exact_body_with_hmac_sha256(monkeypatch):
    monkeypatch.setattr(module, "_resolve_and_validate_host", lambda _host: ["93.184.216.34"])
    monkeypatch.setattr(module, "_PinnedHTTPSConnection", _Connection)
    adapter = module.NotificationAdapter()
    secret = "independent-webhook-secret"

    result = adapter.deliver_webhook(
        alert=_alert(), config=_config(), secret=secret
    )

    assert result.status == "delivered"
    method, target, body, headers = _Connection.last.request_args
    expected = hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    assert method == "POST"
    assert target == "/ingest"
    assert headers["X-Malguard-Signature"] == f"sha256={expected}"
    assert headers["Host"] == "webhook.example.test"


def test_webhook_response_body_is_bounded(monkeypatch):
    monkeypatch.setattr(module, "_resolve_and_validate_host", lambda _host: ["93.184.216.34"])
    monkeypatch.setattr(module, "_PinnedHTTPConnection", _Connection)
    _Connection.getresponse = lambda self: _Response(
        200, b"x" * (module.MAX_WEBHOOK_RESPONSE_BYTES + 100)
    )

    result = module.NotificationAdapter().deliver_webhook(
        alert=_alert(), config=_config("http://webhook.example.test/hook")
    )

    assert result.status == "failed"
    assert "exceeded" in result.error_message


def test_private_dns_answer_is_rejected(monkeypatch):
    class _Info:
        def __init__(self, address):
            self.value = (None, None, None, None, (address, 0))

        def __getitem__(self, index):
            return self.value[index]

    monkeypatch.setattr(
        module.socket,
        "getaddrinfo",
        lambda *_args, **_kwargs: [_Info("93.184.216.34"), _Info("127.0.0.1")],
    )
    try:
        module._resolve_and_validate_host("mixed.example.test")
    except ValueError as exc:
        assert "non-public" in str(exc)
    else:
        raise AssertionError("mixed public/private DNS answer must be rejected")


def test_pinned_http_connect_dials_ip_without_dns_lookup(monkeypatch):
    class _Socket:
        def __init__(self):
            self.read_timeout = None

        def settimeout(self, value):
            self.read_timeout = value

    sock = _Socket()
    seen = []

    def fake_create_connection(address, timeout):
        seen.append((address, timeout))
        return sock

    monkeypatch.setattr(module.socket, "create_connection", fake_create_connection)
    connection = module._PinnedHTTPConnection(
        "webhook.example.test", 8080, "93.184.216.34", 10
    )
    connection.connect()
    assert seen == [
        (("93.184.216.34", 8080), module.WEBHOOK_CONNECT_TIMEOUT)
    ]
    assert connection.sock is sock
    assert sock.read_timeout == module.WEBHOOK_READ_TIMEOUT


def test_production_webhook_refuses_cleartext_http(monkeypatch):
    monkeypatch.setattr(module.settings, "env", "production")
    monkeypatch.setattr(
        module, "_resolve_and_validate_host",
        lambda _host: (_ for _ in ()).throw(AssertionError("DNS must not be queried")),
    )
    result = module.NotificationAdapter().deliver_webhook(
        alert=_alert(),
        config=_config("http://webhook.example.test/ingest"),
        secret="must-not-travel-over-http",
    )
    assert result.status == "failed"
    assert "must use HTTPS" in result.error_message
