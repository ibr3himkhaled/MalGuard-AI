"""Authenticode evidence in the analysis response contract.

The backend verifies PE signatures during extraction (``raw_record``) and
carries the result as display-only evidence. These tests pin that the API/PDF
surfaces publish exactly what the pipeline produced:

* presence, integrity and reason stay three separate values (never a bool);
* ``valid`` / ``invalid`` / ``unverifiable`` / ``not_applicable`` stay distinct;
* non-PE files and legacy records expose ``None`` rather than a guessed state;
* the record survives a save/read round-trip, including a fresh on-disk engine;
* verdict/risk/ML fields are byte-identical with and without the evidence.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone

from sqlalchemy import update

from malguard.api.analysis_store import analysis_store
from malguard.api.presentation import build_analysis_response
from malguard.api.schemas import AnalysisResponse
from malguard.common.constants import AnalysisStatus
from malguard.common.types import AnalysisResult, RiskResult
from malguard.db.models.analysis import Analysis
from malguard.db.session import dispose_database, effective_url, session_scope, use_database

VALID = {
    "num_certs": 4,
    "self_signed": 0,
    "chain_max_depth": 3,
    "latest_signing_time": 1_700_000_000,
    "signature_integrity": "valid",
    "signature_reason": "successful",
    "signer_name": "JAM Software GmbH",
    "program_name": "TreeSize Free",
}

INVALID = {
    "num_certs": 4,
    "self_signed": 0,
    "chain_max_depth": 3,
    "latest_signing_time": 1_700_000_000,
    "signature_integrity": "invalid",
    "signature_reason": "invalid_digest",
    "signer_name": "JAM Software GmbH",
    "program_name": "TreeSize Free",
}

UNSIGNED = {
    "num_certs": 0,
    "self_signed": 0,
    "chain_max_depth": 0,
    "latest_signing_time": 0,
    "signature_integrity": "not_applicable",
    "signature_reason": "not_applicable",
    "signer_name": None,
    "program_name": None,
}

UNVERIFIABLE = {
    "num_certs": 2,
    "self_signed": 0,
    "chain_max_depth": 1,
    "latest_signing_time": 0,
    "signature_integrity": "unverifiable",
    "signature_reason": "AuthenticodeParseError",
    "signer_name": None,
    "program_name": None,
}


def _pe_result(
    analysis_id: str = "auth-pe", *, file_type: str = "pe", **observability
) -> AnalysisResult:
    return AnalysisResult(
        file_name=f"{analysis_id}.exe",
        file_type=file_type,
        sha256="c" * 64,
        file_size=4096,
        is_malicious=False,
        ml_result=None,
        risk_result=RiskResult(
            score=42.0,
            level="medium",
            breakdown=[],
            score_basis="static analysis indicators only",
        ),
        explanation="explanation text",
        features={},
        started_at=datetime.now(timezone.utc),
        completed_at=datetime.now(timezone.utc),
        status=AnalysisStatus.COMPLETED.value,
        **observability,
    )


class TestResponsePassThrough:
    def test_pe_authenticode_passes_through_untouched(self) -> None:
        response = build_analysis_response("auth-1", _pe_result(authenticode=VALID))
        assert response.authenticode == VALID

    def test_invalid_digest_keeps_presence_and_integrity_separate(self) -> None:
        response = build_analysis_response("auth-2", _pe_result(authenticode=INVALID))
        payload = json.loads(response.model_dump_json())
        assert payload["authenticode"]["num_certs"] == 4  # presence
        assert payload["authenticode"]["signature_integrity"] == "invalid"  # integrity
        assert payload["authenticode"]["signature_reason"] == "invalid_digest"

    def test_unsigned_file_is_not_applicable_not_false(self) -> None:
        response = build_analysis_response("auth-3", _pe_result(authenticode=UNSIGNED))
        assert response.authenticode is not None
        assert response.authenticode["signature_integrity"] == "not_applicable"
        assert response.authenticode["num_certs"] == 0

    def test_unverifiable_stays_distinct_from_invalid(self) -> None:
        response = build_analysis_response(
            "auth-4", _pe_result(authenticode=UNVERIFIABLE)
        )
        assert response.authenticode["signature_integrity"] == "unverifiable"
        assert response.authenticode["signature_integrity"] != "invalid"

    def test_non_pe_never_exposes_authenticode(self) -> None:
        result = _pe_result(file_type="pdf", authenticode=VALID)
        response = build_analysis_response("auth-5", result)
        assert response.authenticode is None

    def test_legacy_record_without_evidence_stays_none(self) -> None:
        response = build_analysis_response("auth-6", _pe_result())
        assert response.authenticode is None
        payload = json.loads(response.model_dump_json())
        assert payload["authenticode"] is None
        # A missing verification result must not become a signature claim.
        assert payload["verdict"] in {"inconclusive", "malicious", "benign"}

    def test_signer_and_program_name_are_serialized_independently(self) -> None:
        response = build_analysis_response("auth-8", _pe_result(authenticode=VALID))
        payload = json.loads(response.model_dump_json())["authenticode"]
        assert payload["signer_name"] == "JAM Software GmbH"
        assert payload["program_name"] == "TreeSize Free"
        assert payload["signer_name"] != payload["program_name"]

    def test_missing_program_name_is_not_borrowed_from_the_signer(self) -> None:
        record = dict(VALID, program_name=None)
        response = build_analysis_response("auth-9", _pe_result(authenticode=record))
        assert response.authenticode["signer_name"] == "JAM Software GmbH"
        assert response.authenticode["program_name"] is None

    def test_legacy_program_name_does_not_become_the_signer(self) -> None:
        # A legacy record may carry only the program name. It must not be
        # promoted to the signer identity by the presentation layer.
        legacy = {
            "num_certs": 4,
            "signature_integrity": "valid",
            "signature_reason": "successful",
            "program_name": "TreeSize Free",
        }
        response = build_analysis_response("auth-10", _pe_result(authenticode=legacy))
        assert response.authenticode.get("signer_name") is None
        assert response.authenticode["program_name"] == "TreeSize Free"

    def test_field_is_optional_on_the_schema(self) -> None:
        assert AnalysisResponse.model_fields["authenticode"].is_required() is False

    def test_verdict_and_risk_are_unchanged_by_the_evidence(self) -> None:
        without = build_analysis_response("auth-7", _pe_result())
        with_auth = build_analysis_response("auth-7", _pe_result(authenticode=INVALID))
        for name in (
            "verdict",
            "is_malicious",
            "risk_score",
            "risk_level",
            "ml_prediction",
            "ml_confidence",
            "model_name",
            "explanation",
        ):
            assert getattr(without, name) == getattr(with_auth, name), name


class TestStoreRoundTrip:
    def test_authenticode_survives_save_and_get(self, store=analysis_store) -> None:
        store.create(
            "auth-rt-1",
            file_name="signed.exe",
            file_type="pe",
            sha256="d" * 64,
            file_size=8,
        )
        store.save("auth-rt-1", _pe_result("auth-rt-1", authenticode=INVALID))
        read_back = store.get("auth-rt-1")
        assert read_back is not None
        assert read_back.authenticode == INVALID
        assert build_analysis_response("auth-rt-1", read_back).authenticode == INVALID

    def test_absent_evidence_is_not_resurrected(self, store=analysis_store) -> None:
        store.create(
            "auth-rt-2",
            file_name="legacy.exe",
            file_type="pe",
            sha256="e" * 64,
            file_size=8,
        )
        store.save("auth-rt-2", _pe_result("auth-rt-2"))
        read_back = store.get("auth-rt-2")
        assert read_back is not None
        assert read_back.authenticode is None

    def test_every_observability_field_survives_the_round_trip(self) -> None:
        analysis_store.create(
            "auth-rt-3",
            file_name="evidence.exe",
            file_type="pe",
            sha256="f" * 64,
            file_size=8,
        )
        payload = {
            "structural_validation": {"status": "ok"},
            "extraction_provenance": {"extractor": "pe"},
            "feature_diagnostics": {"issues": []},
            "analysis_trace": {"events": [{"stage": "extract"}]},
            "consistency_report": {"consistent": True},
            "deobfuscation": {"decoded": 0},
            "authenticode": VALID,
        }
        analysis_store.save(
            "auth-rt-3", _pe_result("auth-rt-3", **payload)
        )
        read_back = analysis_store.get("auth-rt-3")
        assert read_back is not None
        for field, value in payload.items():
            assert getattr(read_back, field) == value, field

    def test_evidence_survives_a_fresh_on_disk_engine(self) -> None:
        """A new engine is the test-visible equivalent of a process restart."""
        url = effective_url()
        analysis_store.create(
            "auth-restart",
            file_name="signed.exe",
            file_type="pe",
            sha256="a" * 64,
            file_size=8,
        )
        analysis_store.save(
            "auth-restart",
            _pe_result("auth-restart", authenticode=VALID),
        )

        dispose_database()
        use_database(url)

        read_back = analysis_store.get("auth-restart")
        assert read_back is not None
        assert read_back.status == AnalysisStatus.COMPLETED.value
        assert read_back.authenticode == VALID
        assert read_back.ml_result == _pe_result("auth-restart").ml_result

    def test_legacy_row_without_the_column_reads_as_absent(self) -> None:
        analysis_store.create(
            "auth-legacy",
            file_name="legacy.exe",
            file_type="pe",
            sha256="b" * 64,
            file_size=8,
        )
        analysis_store.save("auth-legacy", _pe_result("auth-legacy", authenticode=VALID))
        with session_scope() as db:
            db.execute(
                update(Analysis)
                .where(Analysis.external_id == "auth-legacy")
                .values(observability=None)
            )

        read_back = analysis_store.get("auth-legacy")
        assert read_back is not None
        assert read_back.authenticode is None
        assert read_back.status == AnalysisStatus.COMPLETED.value

    def test_repeated_analyses_do_not_share_evidence(self) -> None:
        for analysis_id, record in (
            ("auth-iso-valid", VALID),
            ("auth-iso-invalid", INVALID),
        ):
            analysis_store.create(
                analysis_id,
                file_name=f"{analysis_id}.exe",
                file_type="pe",
                sha256=analysis_id.ljust(64, "0")[:64],
                file_size=8,
            )
            analysis_store.save(
                analysis_id,
                _pe_result(analysis_id, authenticode=record),
            )

        assert analysis_store.get("auth-iso-valid").authenticode == VALID
        assert analysis_store.get("auth-iso-invalid").authenticode == INVALID

    def test_stored_evidence_is_not_recomputed_on_read(self) -> None:
        # A marker that verification could never produce proves the read path
        # serves the stored record instead of re-running extraction.
        record = dict(VALID, served_from_store=True)
        analysis_store.create(
            "auth-stored",
            file_name="signed.exe",
            file_type="pe",
            sha256="9" * 64,
            file_size=8,
        )
        analysis_store.save("auth-stored", _pe_result("auth-stored", authenticode=record))
        read_back = analysis_store.get("auth-stored")
        assert read_back is not None
        assert read_back.authenticode == record
        assert read_back.authenticode["served_from_store"] is True
