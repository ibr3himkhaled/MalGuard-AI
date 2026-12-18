"""Optional engines can be disabled through settings without failing the API."""

from __future__ import annotations

from config.settings import settings
from tests.support.minimal_pe import build_minimal_pe

BASE = "/api/v1/security-intelligence"


def test_capa_scan_endpoint_reports_disabled(client, monkeypatch) -> None:
    monkeypatch.setattr(settings, "capa_enabled", False, raising=False)

    response = client.post(
        f"{BASE}/capa/scan",
        files={
            "file": (
                "synthetic.exe",
                build_minimal_pe(),
                "application/octet-stream",
            )
        },
    )

    assert response.status_code == 200, response.text
    body = response.json()
    assert body["status"] == "disabled"
    assert body["status"] != "completed_no_findings"
    assert body["error"]


def test_yara_scan_endpoint_reports_disabled(client, monkeypatch) -> None:
    monkeypatch.setattr(settings, "yara_enabled", False, raising=False)

    response = client.post(
        f"{BASE}/yara/scan",
        files={
            "file": (
                "fixture.txt",
                b"powershell FromBase64String($x); IEX($x)",
                "text/plain",
            )
        },
    )

    assert response.status_code == 200, response.text
    result = response.json()["result"]
    assert result["status"] == "disabled"
    assert result["status"] != "completed_no_findings"
    assert result["matches"] == []


def test_misp_lookup_endpoint_reflects_current_settings(client, monkeypatch) -> None:
    monkeypatch.setattr(settings, "misp_enabled", True, raising=False)
    monkeypatch.setattr(settings, "misp_url", "", raising=False)
    monkeypatch.setattr(settings, "misp_api_key", "", raising=False)

    response = client.get(
        f"{BASE}/threat-intel/lookup",
        params={"indicator": "example.invalid", "indicator_type": "domain"},
    )

    assert response.status_code == 200, response.text
    body = response.json()
    assert body["status"] == "not_configured"
    assert body["status"] != "completed_no_findings"
    assert "MALGUARD_MISP_URL" in (body["error"] or "")
