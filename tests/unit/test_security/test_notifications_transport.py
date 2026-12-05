"""Tests for the SSRF-resistant, IP-pinned webhook transport."""
from __future__ import annotations

import hashlib
import hmac
import socket
from io import BytesIO

import pytest

from malguard.security_intelligence import notifications


class _FakeSocket:
    def __init__(self, response: bytes):
        self.response = response
        self.request = b""
        self.timeout = None
        self.closed = False

    def sendall(self, data: bytes) -> None:
        self.request += data

    def settimeout(self, value: float) -> None:
        self.timeout = value

    def makefile(self, mode: str):
        assert mode == "rb"
        return BytesIO(self.response)

    def close(self) -> None:
        self.closed = True


def test_webhook_transport_connects_to_validated_ip_without_second_dns_lookup(
    monkeypatch,
) -> None:
    fake = _FakeSocket(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
    connections = []
    resolutions = []

    def resolve(host: str, allow_private: bool = False):
        resolutions.append((host, allow_private))
        return ["203.0.113.8"]

    def connect(address, timeout):
        connections.append((address, timeout))
        return fake

    monkeypatch.setattr(notifications, "_resolve_and_validate_host", resolve)
    monkeypatch.setattr(notifications.socket, "create_connection", connect)

    status = notifications._post_webhook_pinned(
        "http://hooks.example.test/notify?q=1",
        b'{"ok":true}',
        {"X-Test": "value"},
    )

    assert status == 204
    assert resolutions == [("hooks.example.test", False)]
    assert connections[0][0] == ("203.0.113.8", 80)
    assert b"Host: hooks.example.test" in fake.request
    assert b"POST /notify?q=1 HTTP/1.1" in fake.request
    assert b'{"ok":true}' in fake.request
    assert fake.closed is True


def test_webhook_response_size_is_enforced_before_body_read(monkeypatch) -> None:
    fake = _FakeSocket(
        b"HTTP/1.1 200 OK\r\nContent-Length: 65537\r\n\r\n"
    )
    monkeypatch.setattr(
        notifications, "_resolve_and_validate_host", lambda *args, **kwargs: ["198.51.100.7"]
    )
    monkeypatch.setattr(
        notifications.socket,
        "create_connection",
        lambda *args, **kwargs: fake,
    )

    with pytest.raises(ValueError, match="64 KiB"):
        notifications._post_webhook_pinned("http://hooks.example.test/", b"{}", {})


def test_webhook_signature_uses_hmac_sha256() -> None:
    body = b'{"alert":1}'
    expected = hmac.new(b"webhook-secret", body, hashlib.sha256).hexdigest()

    assert notifications._webhook_signature("webhook-secret", body) == expected


def test_private_webhook_destinations_are_rejected(monkeypatch) -> None:
    monkeypatch.setattr(
        notifications.socket,
        "getaddrinfo",
        lambda *args, **kwargs: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 0))
        ],
    )

    with pytest.raises(ValueError, match="disallowed address"):
        notifications._resolve_and_validate_host("internal.example.test")


def test_empty_dns_results_are_rejected(monkeypatch) -> None:
    monkeypatch.setattr(notifications.socket, "getaddrinfo", lambda *args, **kwargs: [])

    with pytest.raises(ValueError, match="did not resolve"):
        notifications._resolve_and_validate_host("missing.example.test")
