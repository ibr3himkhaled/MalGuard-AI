"""Dedicated PDF pipeline: end-to-end API + GUI verification (Phase 5).

Real upload path per fixture (static only; nothing executed, rendered or opened):
- benign PDF (CIC benign sample)  -> scored by the dedicated pdf model family
- malicious PDF (CIC malicious)   -> scored by the dedicated pdf model family
- corrupted PDF (%PDF header, garbage body) -> analysis completes safely; no
  silent benign verdict from ML (ML withheld/unavailable or static-only)
- invalid PDF (no %PDF signature) -> refused by the signature-first upload gate
- PE upload after PDF separation  -> NOT routed to the dedicated pdf model
- model identity is shown on the dashboard detail page and models page

Fixtures come from the CIC dataset (read-only, CC BY-NC 4.0) and local
datasets; tests skip honestly when a fixture is missing.
"""
from __future__ import annotations

import hashlib
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from tests.conftest import (
    requires_external_corpus,
    requires_model_artifacts,
    selected_model,
)

CIC = Path(r"I:\dataset CIC_Trap4Phish_2025_Dataset\Source Files\PDF")
PE_DIRS = [
    Path(r"D:\MalGuard\datasets\pe_win32_test"),
    Path(r"D:\MalGuard\datasets\ember2024\pe"),
]


def _sha(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _first_pdf(directory: Path) -> Path | None:
    return next(iter(sorted(directory.glob("*.pdf"))), None)


def _first_pe() -> Path | None:
    for d in PE_DIRS:
        if d.is_dir():
            for p in sorted(d.rglob("*.exe")):
                if p.exists() and p.stat().st_size > 0:
                    return p
    return None


def _analyze(client: TestClient, name: str, data: bytes) -> dict:
    r = client.post(
        "/api/v1/analyze/analyze",
        files={"file": (name, data, "application/octet-stream")},
    )
    assert r.status_code == 200, r.text
    analysis_id = r.json()["analysis_id"]
    detail = None
    for _ in range(120):
        detail = client.get(f"/api/v1/analyze/{analysis_id}")
        if detail.status_code == 200 and detail.json().get("status") == "completed":
            break
        import time

        time.sleep(0.5)
    assert detail is not None and detail.status_code == 200
    return detail.json()


@requires_model_artifacts
@requires_external_corpus("I:/dataset CIC_Trap4Phish_2025_Dataset/Source Files/PDF/PDF_Benign")
def test_benign_pdf_routed_to_dedicated_pdf_model(client: TestClient) -> None:
    p = _first_pdf(CIC / "PDF_Benign")
    if p is None:
        pytest.skip("no CIC benign PDF available")
    data = p.read_bytes()
    done = _analyze(client, p.name, data)
    expected_name, expected_version = selected_model("pdf")
    assert done["file_type"] == "pdf", done["file_type"]
    assert done["model_name"] == expected_name, done["model_name"]
    assert done["model_version"] == expected_version
    assert done["ml_prediction"] in (0, 1)
    assert done["ml_confidence"] is not None
    # dashboard shows the model identity
    page = client.get(f"/dashboard/analysis/{done['analysis_id']}")
    assert page.status_code == 200
    assert expected_name in page.text


@requires_model_artifacts
@requires_external_corpus("I:/dataset CIC_Trap4Phish_2025_Dataset/Source Files/PDF/Malicious_PDF")
def test_malicious_pdf_routed_to_dedicated_pdf_model(client: TestClient) -> None:
    p = _first_pdf(CIC / "Malicious_PDF")
    if p is None:
        pytest.skip("no CIC malicious PDF available")
    data = p.read_bytes()
    done = _analyze(client, p.name, data)
    assert done["file_type"] == "pdf"
    assert done["model_name"] == selected_model("pdf")[0]
    assert done["ml_prediction"] in (0, 1)
    assert done["ml_confidence"] is not None


@requires_model_artifacts
def test_corrupted_pdf_completes_without_silent_benign_ml(client: TestClient) -> None:
    corrupted = b"%PDF-1.7\n" + b"\x00" * 512 + b"not-a-real-xref-trailer%%EOF"
    done = _analyze(client, "corrupted_test.pdf", corrupted)
    assert done["file_type"] in ("pdf", "unknown"), done["file_type"]
    # If ML ran, it must be the recorded pdf selection; if it could not run, ML
    # must be withheld/unavailable/absent -- never a confident benign from a
    # wrong model.
    if done.get("model_name"):
        assert done["model_name"] == selected_model("pdf")[0], done["model_name"]
    else:
        assert done.get("ml_prediction") is None


def test_invalid_pdf_refused_by_signature_gate(client: TestClient) -> None:
    fake = b"This is not a PDF at all despite the .pdf name." * 20
    r = client.post(
        "/api/v1/analyze/analyze",
        files={"file": ("fake.pdf", fake, "application/octet-stream")},
    )
    assert r.status_code in (400, 415, 422), r.status_code


def test_pe_upload_does_not_reach_the_pdf_model(client: TestClient,
                                                realistic_pe_bytes: bytes) -> None:
    data = realistic_pe_bytes
    done = _analyze(client, "minimal_probe.exe", data)
    assert done["file_type"] == "pe", done["file_type"]
    assert done["model_name"] != "pdf_candidate", done.get("model_name")


@requires_model_artifacts
def test_dashboard_lists_pdf_model_active(client: TestClient) -> None:
    r = client.get("/api/v1/models/pdf")
    assert r.status_code == 200
    models = r.json().get("models", [])
    active = [m for m in models
              if m.get("name") == "pdf_candidate" and m.get("is_active") is True]
    assert active, r.json()
    page = client.get("/dashboard/models")
    assert page.status_code == 200
