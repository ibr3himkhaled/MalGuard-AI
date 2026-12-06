from __future__ import annotations

import io
import json
import urllib.error

import pytest

from malguard.security_intelligence.threat_intelligence.misp import (
    MISPClient,
    MISPConfig,
    MISPStatus,
)


class _Response:
    def __init__(self, payload: bytes):
        self.payload = payload

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False

    def read(self):
        return self.payload


def _client(monkeypatch: pytest.MonkeyPatch) -> MISPClient:
    # PyMISP probes the configured server during initialization. These tests
    # exercise the urllib fallback, so keep construction offline and explicit.
    monkeypatch.setattr(MISPClient, "_init_pymisp", lambda self: None)
    return MISPClient(
        MISPConfig(
            url="https://misp.example.invalid",
            api_key="test-key",
            enabled=True,
        )
    )


@pytest.mark.parametrize(
    "failure",
    [
        urllib.error.URLError("network unavailable"),
        urllib.error.HTTPError(
            "https://misp.example.invalid/attributes/restSearch",
            503,
            "service unavailable",
            hdrs=None,
            fp=io.BytesIO(b""),
        ),
    ],
)
def test_http_fallback_errors_are_not_reported_as_empty_success(
    monkeypatch, failure
):
    client = _client(monkeypatch)

    def fail(*args, **kwargs):
        raise failure

    monkeypatch.setattr("urllib.request.urlopen", fail)
    result = client.search_attribute("example.com", "domain")

    assert result.status is MISPStatus.ERROR
    assert result.matches == []
    assert result.error


@pytest.mark.parametrize(
    "payload",
    [
        b"not-json",
        json.dumps({"unexpected": []}).encode(),
        json.dumps({"response": {"Attribute": {}}}).encode(),
    ],
)
def test_http_fallback_rejects_malformed_response(monkeypatch, payload):
    client = _client(monkeypatch)
    monkeypatch.setattr(
        "urllib.request.urlopen",
        lambda *args, **kwargs: _Response(payload),
    )

    result = client.search_attribute("example.com", "domain")

    assert result.status is MISPStatus.ERROR
    assert result.matches == []
    assert result.error


def test_valid_empty_http_response_is_a_successful_no_match(monkeypatch):
    client = _client(monkeypatch)
    payload = json.dumps({"response": {"Attribute": []}}).encode()
    monkeypatch.setattr(
        "urllib.request.urlopen",
        lambda *args, **kwargs: _Response(payload),
    )

    result = client.search_attribute("example.com", "domain")

    assert result.status is MISPStatus.ENABLED
    assert result.matches == []
    assert result.error is None
