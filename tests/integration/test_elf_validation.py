"""ELF end-to-end validation through the application's real workflow.

Fixtures are harmless synthetic ELF images built locally (``build_elf_bytes``);
no real-world ELF binary is used and nothing is ever executed. The suite
proves the full pipeline: content-first detection, the ELF analyzer on the
live upload path, the active ELF model scoring through the single inference
path, risk composition, and that malformed inputs degrade safely instead of
crashing the service. Scoring is proven by the persisted per-analysis model
fields; inference runs in a worker process, so an in-process spy would never
see it.
"""

from __future__ import annotations

import struct

import pytest

from tests.conftest import (
    build_elf_bytes,
    drain_in_flight_analyses,
    requires_model_artifacts,
    wait_for_analysis,
)

HARMLESS_ELF = build_elf_bytes(interp="/lib/ld-mock.so", gnu_stack_flags=0x6)
ELF_WITH_STRINGS = build_elf_bytes() + b"\x00" + b"http://c2.invalid/x\x00/bin/sh\x00" + b"\x00" * 8


@pytest.fixture(autouse=True)
def _no_leftover_jobs() -> None:  # type: ignore[misc]
    yield
    drain_in_flight_analyses()


def _upload(client, filename: str, data: bytes) -> dict:
    response = client.post(
        "/api/v1/analyze/upload",
        files={"file": (filename, data, "application/octet-stream")},
    )
    assert response.status_code == 200, response.text
    return response.json()


def _analyze(client, filename: str, data: bytes) -> tuple[dict, dict]:
    submitted = _upload(client, filename, data)
    return submitted, wait_for_analysis(client, submitted["analysis_id"])


@requires_model_artifacts
class TestEndToEndWorkflow:
    @pytest.mark.parametrize(
        "name", ["probe.elf", "libprobe.so"]
    )
    def test_elf_images_are_scored_by_the_active_elf_model(
        self, client, name
    ) -> None:
        data = build_elf_bytes(e_type=3 if name.endswith(".so") else 2)
        submitted, done = _analyze(client, name, data)
        assert submitted["file_type"] == "elf"
        assert done["file_type"] == "elf"
        assert done["status"] == "completed"
        # The active ELF model scores the file; the verdict follows its own
        # prediction instead of a static-only assumption.
        assert done["model_name"] is not None
        assert done["model_version"] is not None
        assert done["ml_prediction"] in (0, 1)
        assert done["ml_error"] is None
        assert done["is_scored"] is True
        # The ELF candidate is experimental, so the prediction is advisory.
        assert done["ml_enforcement_eligible"] is False
        assert done["verdict"] == "inconclusive"
        assert done["verdict_reason"]
        assert "static analysis indicators only" in done["risk_score_basis"]

    def test_url_and_shell_references_feed_the_existing_network_factor(
        self, client
    ) -> None:
        _submitted, done = _analyze(client, "talky.elf", ELF_WITH_STRINGS)
        assert done["status"] == "completed"
        contributions = {f["factor_name"]: f["contribution"] for f in done["breakdown"]}
        assert contributions.pop("Network Indicators") == 4.0
        assert "Model prediction (malicious)" not in contributions
        assert not contributions
        assert done["risk_score"] == 4.0
        assert done["verdict"] == "inconclusive"
        assert done["model_name"] is not None
        assert done["is_scored"] is True

    def test_detail_page_shows_the_model_that_scored_the_file(self, client) -> None:
        _submitted, done = _analyze(client, "probe.elf", HARMLESS_ELF)
        html = client.get(f"/dashboard/analysis/{done['analysis_id']}").text
        assert done["model_name"] in html
        assert "Model score:" in html
        assert "No model verdict for this file." not in html
        assert "Confirmed malicious" not in html
        assert "AI detected malware" not in html

    def test_history_records_the_elf_family(self, client) -> None:
        _submitted, done = _analyze(client, "probe.elf", HARMLESS_ELF)
        rows = client.get("/api/v1/analyze?limit=50").json()["items"]
        row = next(r for r in rows if r["analysis_id"] == done["analysis_id"])
        assert row["file_type"] == "elf"


class TestSafeHandling:
    """Malformed ELF and non-ELF uploads produce established behavior, never a 500."""

    @pytest.mark.parametrize(
        ("data", "name", "detail"),
        [
            (b"plain text, not a program\n", "notes.elf", "structurally valid ELF"),
            (b"", "empty.elf", "empty upload"),
            (b"plain text, not a program\n", "notes.so", "structurally valid ELF"),
            (HARMLESS_ELF[:40], "truncated.elf", "ELF magic is present"),
        ],
    )
    def test_non_elf_uploads_are_refused_before_persistence(
        self, client, data, name, detail
    ) -> None:
        response = client.post("/api/v1/analyze/upload", files={"file": (name, data)})
        assert response.status_code == 422, response.text
        assert detail in response.json()["detail"]
        rows = client.get("/api/v1/analyze?limit=50").json()["items"]
        assert all(row["file_name"] != name for row in rows)

    @requires_model_artifacts
    def test_malformed_tables_complete_safely_without_crashing(
        self, client
    ) -> None:
        """Valid header, corrupt tables: the analysis completes with recorded
        structural warnings instead of an error; the active ELF model scores
        whatever measurable features remain."""
        data = bytearray(build_elf_bytes(interp="/lib/ld-mock.so"))
        # point the section table outside a 4096-byte upload
        struct.pack_into("<Q", data, 40, 1 << 20)
        _submitted, done = _analyze(client, "broken-shdrs.elf", bytes(data))
        assert done["status"] == "completed"
        assert done["file_type"] == "elf"
        assert done["ml_prediction"] in (0, 1)
        assert done["ml_enforcement_eligible"] is False
        assert done["verdict"] == "inconclusive"
        assert done["verdict_reason"]
        assert done["model_name"] is not None
        assert client.get("/api/v1/health").json()["status"] == "healthy"

    @requires_model_artifacts
    def test_elf_candidate_scores_through_the_single_inference_path(
        self, client
    ) -> None:
        """One routing decision, one recorded prediction and model identity."""
        _submitted, done = _analyze(client, "probe.elf", HARMLESS_ELF)
        assert done["model_name"] is not None
        assert done["model_version"] is not None
        assert done["is_scored"] is True
        assert done["ml_prediction"] in (0, 1)
        assert done["ml_error"] is None
