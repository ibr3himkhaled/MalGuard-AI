"""ELF end-to-end validation through the application's real workflow.

Fixtures are harmless synthetic ELF images built locally (``build_elf_bytes``);
no real-world ELF binary is used and nothing is ever executed. The suite
proves the full pipeline: content-first detection, the ELF analyzer on the
live upload path, static-only risk results, honest refusal of inference (the
experimental ELF candidate stays inactive and unreachable), and that
malformed inputs degrade safely instead of crashing the service -- via the
``InferenceService.predict`` spy (the single documented inference path),
never by trusting a verdict.
"""

from __future__ import annotations

import struct

import pytest

from tests.conftest import build_elf_bytes, drain_in_flight_analyses, wait_for_analysis

HARMLESS_ELF = build_elf_bytes(interp="/lib/ld-mock.so", gnu_stack_flags=0x6)
ELF_WITH_STRINGS = build_elf_bytes() + b"\x00" + b"http://c2.invalid/x\x00/bin/sh\x00" + b"\x00" * 8


@pytest.fixture(autouse=True)
def _no_leftover_jobs() -> None:  # type: ignore[misc]
    yield
    drain_in_flight_analyses()


class _InferenceSpy:
    """Records every trip through the single inference path."""

    def __init__(self, monkeypatch) -> None:
        from malguard.ml.inference import InferenceService

        self.calls: list[dict] = []
        self._original = InferenceService.predict

        def spy(service, features, *, file_type: str, target_analyzer: str):
            try:
                result = self._original(
                    service, features, file_type=file_type, target_analyzer=target_analyzer
                )
            except Exception:
                self.calls.append(
                    {"file_type": file_type, "target_analyzer": target_analyzer, "scored": False}
                )
                raise
            self.calls.append(
                {"file_type": file_type, "target_analyzer": target_analyzer,
                 "scored": result is not None}
            )
            return result

        monkeypatch.setattr(InferenceService, "predict", spy)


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


class TestEndToEndWorkflow:
    @pytest.mark.parametrize(
        "name", ["probe.elf", "libprobe.so"]
    )
    def test_elf_images_are_analysed_statically_end_to_end(
        self, client, monkeypatch, name
    ) -> None:
        spy = _InferenceSpy(monkeypatch)
        data = build_elf_bytes(e_type=3 if name.endswith(".so") else 2)
        submitted, done = _analyze(client, name, data)
        assert submitted["file_type"] == "elf"
        assert done["file_type"] == "elf"
        assert done["status"] == "completed"
        assert done["verdict"] == "inconclusive"
        assert done["risk_score"] == 0.0
        assert done["risk_level"] == "low"
        assert done["is_scored"] is True
        assert done["risk_score_basis"] == (
            "static analysis indicators only; no model prediction was available"
        )
        assert done["model_name"] is None and done["model_version"] is None
        assert done["ml_prediction"] is None
        assert "was not trained on 'elf' files" in (done["ml_error"] or "")
        # the spy saw exactly the one refusal, never a scoring call
        assert [c["file_type"] for c in spy.calls] == ["elf"]
        assert all(c["target_analyzer"] == "universal" for c in spy.calls)
        assert all(c["scored"] is False for c in spy.calls)

    def test_url_and_shell_references_feed_the_existing_network_factor(
        self, client, monkeypatch
    ) -> None:
        spy = _InferenceSpy(monkeypatch)
        _submitted, done = _analyze(client, "talky.elf", ELF_WITH_STRINGS)
        assert done["status"] == "completed"
        contributions = {f["factor_name"]: f["contribution"] for f in done["breakdown"]}
        assert contributions == {"Network Indicators": 4.0}
        assert done["risk_score"] == 4.0
        assert done["verdict"] == "inconclusive"
        assert [c["file_type"] for c in spy.calls] == ["elf"]

    def test_detail_page_states_static_only(self, client) -> None:
        _submitted, done = _analyze(client, "probe.elf", HARMLESS_ELF)
        html = client.get(f"/dashboard/analysis/{done['analysis_id']}").text
        assert "No model verdict for this file." in html
        assert "rule-based risk engine only." in html
        assert "Confirmed malicious" not in html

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
        self, client, monkeypatch, data, name, detail
    ) -> None:
        spy = _InferenceSpy(monkeypatch)
        response = client.post("/api/v1/analyze/upload", files={"file": (name, data)})
        assert response.status_code == 422, response.text
        assert detail in response.json()["detail"]
        assert spy.calls == []
        rows = client.get("/api/v1/analyze?limit=50").json()["items"]
        assert all(row["file_name"] != name for row in rows)

    def test_malformed_tables_complete_safely_without_crashing(
        self, client, monkeypatch
    ) -> None:
        """Valid header, corrupt tables: the analysis completes with recorded
        structural warnings instead of an error, still without any ML call."""
        spy = _InferenceSpy(monkeypatch)
        data = bytearray(build_elf_bytes(interp="/lib/ld-mock.so"))
        # point the section table outside a 4096-byte upload
        struct.pack_into("<Q", data, 40, 1 << 20)
        _submitted, done = _analyze(client, "broken-shdrs.elf", bytes(data))
        assert done["status"] == "completed"
        assert done["file_type"] == "elf"
        assert done["verdict"] == "inconclusive"
        assert all(c["scored"] is False for c in spy.calls)
        assert client.get("/api/v1/health").json()["status"] == "healthy"

    def test_geographically_named_elf_candidate_stays_inactive(
        self, client, monkeypatch
    ) -> None:
        """The experimental ELF candidate is never selected, activated or
        scored: the workflow's explicit routing decision is 'universal', and
        the compatibility gate refuses 'elf'."""
        spy = _InferenceSpy(monkeypatch)
        _submitted, done = _analyze(client, "probe.elf", HARMLESS_ELF)
        assert spy.calls == [
            {"file_type": "elf", "target_analyzer": "universal", "scored": False}
        ]
        assert "was not trained on 'elf' files" in (done["ml_error"] or "")
