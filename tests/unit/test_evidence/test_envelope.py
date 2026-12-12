"""M11 WS-B: canonical evidence envelope contract tests.

Pinned behaviour:

* every section reports ``recorded`` / ``not_recorded`` explicitly;
* absent evidence is never converted into a success-shaped default, and a
  corrupt or missing envelope never rebuilds into recorded evidence;
* component contract versions are echoed without redefining them;
* serialization is deterministic and round-trips;
* older result objects (no sections at all) keep working.
"""

from __future__ import annotations

import json

import pytest

from malguard.evidence.envelope import EVIDENCE_VERSION, AnalysisEvidence


def _structural(status: str = "validated") -> dict:
    return {
        "contract_version": "1.0.0",
        "file_type": "pdf",
        "status": status,
        "validator": "pdf_structural_v1",
        "parser_available": True,
        "signature_only_detection": False,
        "reason": None,
        "complete": True,
        "downstream_eligible": status == "validated",
        "checks": [],
    }


class TestSectionStates:
    def test_every_section_is_explicit(self) -> None:
        envelope = AnalysisEvidence(
            analysis_id="a1", structural=_structural()
        )
        assert envelope.state_of("structural") == "recorded"
        for section in (
            "extraction",
            "observations",
            "diagnostics",
            "inference",
            "risk",
            "verdict",
        ):
            assert envelope.state_of(section) == "not_recorded"

    def test_unknown_section_name_is_rejected(self) -> None:
        envelope = AnalysisEvidence(analysis_id="a1")
        with pytest.raises(ValueError):
            envelope.state_of("guess")

    def test_absent_sections_are_serialized_as_not_recorded(self) -> None:
        payload = AnalysisEvidence(analysis_id="a2").as_dict()
        assert payload["evidence_version"] == EVIDENCE_VERSION
        for name, section in payload["sections"].items():
            assert section["recorded"] is False
            assert "content" not in section

    def test_all_success_still_lists_honest_flags(self) -> None:
        envelope = AnalysisEvidence(
            analysis_id="a3",
            structural=_structural(),
            inference={"outcome": "predicted"},
            risk={"score": 0.0, "level": "low"},
            verdict={"verdict": "malicious"},
            extraction={"status": "complete"},
            observations={"values": {"num_activities": 1}},
            diagnostics={"warnings": []},
        )
        payload = envelope.as_dict()
        assert all(s["recorded"] for s in payload["sections"].values())


class TestRoundTrip:
    def test_round_trip_preserves_content(self) -> None:
        envelope = AnalysisEvidence(
            analysis_id="a4", structural=_structural("invalid")
        )
        rebuilt = AnalysisEvidence.from_dict(envelope.as_dict())
        assert rebuilt is not None
        assert rebuilt.structural["status"] == "invalid"
        assert rebuilt.state_of("structural") == "recorded"
        assert rebuilt.state_of("extraction") == "not_recorded"

    def test_round_trip_is_deterministic(self) -> None:
        envelope = AnalysisEvidence(
            analysis_id="a5", structural=_structural(), inference={"outcome": "predicted"}
        )
        first = envelope.as_dict()
        second = AnalysisEvidence.from_dict(first).as_dict()
        assert first == json.loads(json.dumps(second))

    def test_legacy_envelope_without_section_reads_as_not_recorded(self) -> None:
        """A pre-observations record must open with an honest absence."""
        rebuilt = AnalysisEvidence.from_dict(
            {
                "evidence_version": EVIDENCE_VERSION,
                "analysis_id": "legacy",
                "sections": {"structural": {"recorded": False}},
            }
        )
        assert rebuilt is not None
        assert rebuilt.state_of("observations") == "not_recorded"

    def test_serialization_is_plain_json(self) -> None:
        envelope = AnalysisEvidence(
            analysis_id="a6", structural=_structural()
        )
        text = json.dumps(envelope.as_dict())
        assert "validated" in text


class TestNoFabrication:
    def test_absent_input_never_builds_recorded_evidence(self) -> None:
        assert AnalysisEvidence.from_dict(None) is None
        assert AnalysisEvidence.from_dict(42) is None
        assert AnalysisEvidence.from_dict({"sections": "nope"}) is None

    def test_claimed_without_content_stays_not_recorded(self) -> None:
        """A section claiming to be recorded with no content is not honored:
        honesty is structural, not ceremonial."""
        rebuilt = AnalysisEvidence.from_dict(
            {
                "evidence_version": EVIDENCE_VERSION,
                "analysis_id": "a7",
                "sections": {"structural": {"recorded": True}},
            }
        )
        assert rebuilt is not None
        assert rebuilt.structural is None
        assert rebuilt.state_of("structural") == "not_recorded"

    def test_section_content_must_be_a_dict(self) -> None:
        rebuilt = AnalysisEvidence.from_dict(
            {
                "analysis_id": "a8",
                "sections": {"risk": {"recorded": True, "content": "flat text"}},
            }
        )
        assert rebuilt is not None
        assert rebuilt.risk is None


class TestVersioning:
    def test_envelope_version_is_stated_once(self) -> None:
        payload = AnalysisEvidence(analysis_id="a9").as_dict()
        assert payload["evidence_version"] == EVIDENCE_VERSION

    def test_section_contract_versions_are_echoed(self) -> None:
        envelope = AnalysisEvidence(
            analysis_id="a10",
            structural=_structural(),
            extraction={"envelope_version": "1"},
        )
        sections = envelope.as_dict()["sections"]
        assert sections["structural"]["contract_version"] == "1.0.0"
        assert sections["extraction"]["contract_version"] == "1"
