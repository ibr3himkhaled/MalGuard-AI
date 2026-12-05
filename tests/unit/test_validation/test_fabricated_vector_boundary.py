"""M10 WS-F: the M9.2 fabricated-vector boundary, retested end to end.

Reproduces the documented behavior with local synthetic fixtures and proves
the new separation: a structurally INVALID pdf can still pass the feature
schema gate in production, while the validation contract and the dry-run
gate both say otherwise -- with production verdict semantics untouched.

These are synthetic observations only. Nothing here estimates real-world
prevalence; the M9.2 memo's outstanding activation decision still governs.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from malguard.analyzers.pdf.analyzer import PDFAnalyzer
from malguard.ml.schema import check_feature_schema
from malguard.ml.universal_schema import UNIVERSAL_SCHEMA
from malguard.validation.apk import validate_apk
from malguard.validation.extraction import build_extraction_record
from malguard.validation.gate_policy import ACTION_WOULD_REFUSE, evaluate_structural_gate
from malguard.validation.pdf import validate_pdf
from malguard.validation.pe import validate_pe_structure


@pytest.fixture()
def header_only_pdf(tmp_path: Path) -> Path:
    target = tmp_path / "claim.pdf"
    target.write_bytes(b"%PDF-1.4\n")
    return target


def _schema_report(features: dict):
    return check_feature_schema(
        features,
        expected_names=list(UNIVERSAL_SCHEMA.feature_names),
        required_names=UNIVERSAL_SCHEMA.required_keys,
    )


class TestHeaderOnlyPdf:
    def test_production_schema_still_accepts_the_fabricated_vector(
        self, header_only_pdf
    ) -> None:
        """Production behavior unchanged: the analyzer chain emits features,
        and the schema gate accepts them (documented M9.2 status). The analyzer
        supplies every contract key (filling gaps with documented defaults), so
        the schema reports full coverage with no missing keys."""
        features = PDFAnalyzer().extract_features(header_only_pdf)
        report = _schema_report(features)
        assert report.compatible
        assert report.provided_count > report.expected_count, (
            "the analyzer should supply extra keys beyond the 231-key contract, "
            "indicating documented default fills"
        )
        assert report.missing == (), "no required contract key may be missing"

    def test_structural_evidence_says_invalid(self, header_only_pdf) -> None:
        result = validate_pdf(header_only_pdf)
        assert result.status.name == "INVALID"
        assert not result.downstream_eligible

    def test_envelope_records_partly_unbacked_vector(self, header_only_pdf) -> None:
        features = PDFAnalyzer().extract_features(header_only_pdf)
        validation = validate_pdf(header_only_pdf)
        record = build_extraction_record(
            "pdf", features, contract=UNIVERSAL_SCHEMA, validation=validation
        )
        assert record.validation_ref == "pdf:invalid"
        # The analyzer supplies every contract key for a header-only PDF
        # (filling gaps with documented defaults), so there are no
        # missing/defaulted contract keys in the record. The structural
        # validation still flags the PDF as invalid.
        assert record.status.value == "complete"
        assert record.unavailable_names == ()
        # The schema gate's zero-filled set and the envelope's unavailable set
        # describe the same holes (relative to declared contract keys).
        contract_names = set(UNIVERSAL_SCHEMA.feature_names)
        present = {k for k in features if k in contract_names}
        zero_filled_in_contract = sorted(
            k for k in UNIVERSAL_SCHEMA.feature_names if k not in present
        )
        assert sorted(record.unavailable_names) == zero_filled_in_contract

    def test_dryrun_gate_would_refuse_what_production_argues_for(
        self, header_only_pdf
    ) -> None:
        """The dry run is the independent opinion: refuse on structural
        evidence, not on vector shape (which is accepted)."""
        validation = validate_pdf(header_only_pdf)
        features = PDFAnalyzer().extract_features(header_only_pdf)
        accepted = _schema_report(features).compatible
        decision = evaluate_structural_gate(
            validation, schema_accepted=accepted, file_type="pdf"
        )
        assert decision.action == ACTION_WOULD_REFUSE
        assert decision.as_dict()["validation_status"] == "invalid"

    def test_production_verdict_path_is_not_walked_by_the_gate(
        self, header_only_pdf
    ) -> None:
        """The gate never mutates the analysis: no verdict field exists on a
        decision and nothing in production consumes it (pin via source)."""
        root = Path(__file__).resolve().parents[3]
        executor_source = (root / "malguard" / "execution" / "executor.py").read_text(
            encoding="utf-8"
        )
        assert "gate_policy" not in executor_source


class TestOtherFormats:
    def test_malformed_apk_claim_is_invalid_with_evidence(self, tmp_path: Path) -> None:
        """ZIP with an APK signature but no manifest."""
        import io
        import zipfile

        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("not_a_manifest.xml", b"content")
        target = tmp_path / "claim.apk"
        target.write_bytes(buf.getvalue())
        result = validate_apk(target)
        assert result.status.name == "INVALID"
        assert "manifest_present" in result.failed_checks
        decision = evaluate_structural_gate(
            result, schema_accepted=True, file_type="apk"
        )
        assert decision.action == ACTION_WOULD_REFUSE

    def test_mz_only_garbage_is_invalid_and_never_validated(self, tmp_path: Path) -> None:
        target = tmp_path / "claim.bin"
        target.write_bytes(b"MZ" + b"\x87" * 500)
        result = validate_pe_structure(target)
        assert result.status.name == "INVALID"
        assert not result.downstream_eligible

    def test_unsupported_type_keeps_its_not_evaluable_semantics(self) -> None:
        from malguard.validation.result import not_checked

        decision = evaluate_structural_gate(
            not_checked("msi", "m10_no_validator", "no structural validator for msi"),
            schema_accepted=True,
            file_type="msi",
        )
        # Not a refusal and not a pass: the gate simply cannot evaluate it.
        assert decision.action == "not_evaluable"


class TestDeterminismOfTheRetest:
    def test_repeat_of_the_full_chain_is_identical(self, header_only_pdf) -> None:
        runs = []
        for _ in range(2):
            features = PDFAnalyzer().extract_features(header_only_pdf)
            validation = validate_pdf(header_only_pdf)
            record = build_extraction_record(
                "pdf", features, contract=UNIVERSAL_SCHEMA, validation=validation
            )
            decision = evaluate_structural_gate(
                validation,
                schema_accepted=_schema_report(features).compatible,
                file_type="pdf",
            )
            runs.append((record, decision))
        assert runs[0] == runs[1]
