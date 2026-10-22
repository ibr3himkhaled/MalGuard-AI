"""M10 WS-H: adversarial cross-format regression matrix.

The boundary claims are the same for every format, so they are asserted the
same way for every format. Each matrix row registers a validator with a
locally synthesized valid fixture and a hostile fixture (a signature claim
without structure), and the parameterized tests prove the *distinctions*:

* INVALID is never VALIDATED and never eligible downstream,
* a run that cannot complete is INDETERMINATE, never a quiet pass,
* parser unavailability is UNSUPPORTED, never INVALID input,
* feature-schema acceptance says nothing about structure,
* structural validity says nothing about benignness,
* a re-analysis produces fresh evidence, never cached stale verdicts.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Callable

import pytest

from malguard.ml.schema import check_feature_schema
from malguard.ml.universal_schema import UNIVERSAL_SCHEMA
from malguard.validation.result import (
    StructuralStatus,
    StructuralValidationResult,
)


def _build_valid_pdf() -> bytes:
    from tests.unit.test_validation.test_pdf_validator import build_valid_pdf

    return build_valid_pdf()


def _build_valid_pe() -> bytes:
    from tests.unit.test_validation.test_pe_validator import build_valid_pe

    return build_valid_pe()


def _build_apk() -> bytes:
    import io
    import zipfile

    def _axml(payload: bytes = b"stub-chunk-table") -> bytes:
        return b"\x03\x00\x08\x00" + payload

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("AndroidManifest.xml", _axml())
        zf.writestr("classes.dex", b"dex-en-035-classes")
        info = zipfile.ZipInfo("res/version.txt")
        info.compress_type = zipfile.ZIP_STORED
        zf.writestr(info, b"version-1.2.3")
    return buf.getvalue()


@dataclass
class FormatRow:
    """One format's validator plus locally synthesized fixtures."""

    name: str
    write_and_validate: Callable[[bytes, Path], StructuralValidationResult]
    valid_bytes: Callable[[], bytes]
    hostile_bytes: Callable[[], bytes]


def _pdf_runner(data: bytes, tmp_path: Path) -> StructuralValidationResult:
    from malguard.validation.pdf import validate_pdf

    target = tmp_path / "m.pdf"
    target.write_bytes(data)
    return validate_pdf(target)


def _apk_runner(data: bytes, tmp_path: Path) -> StructuralValidationResult:
    from malguard.validation.apk import validate_apk

    target = tmp_path / "m.apk"
    target.write_bytes(data)
    return validate_apk(target)


def _pe_runner(data: bytes, tmp_path: Path) -> StructuralValidationResult:
    from malguard.validation.pe import validate_pe_structure

    target = tmp_path / "m.bin"
    target.write_bytes(data)
    return validate_pe_structure(target)


_MATRIX = {
    "pdf": FormatRow(
        name="pdf",
        write_and_validate=_pdf_runner,
        valid_bytes=_build_valid_pdf,
        hostile_bytes=lambda: b"%PDF-1.4\n",
    ),
    "apk": FormatRow(
        name="apk",
        write_and_validate=_apk_runner,
        valid_bytes=_build_apk,
        # Same-length rename keeps the container structurally intact;
        # the package claim is what dies.
        hostile_bytes=lambda: _build_apk().replace(
            b"AndroidManifest.xml", b"InjectedManifest.zz"
        ),
    ),
    "pe": FormatRow(
        name="pe",
        write_and_validate=_pe_runner,
        valid_bytes=_build_valid_pe,
        hostile_bytes=lambda: b"MZ" + b"\x87" * 500,
    ),
}


@pytest.fixture(params=sorted(_MATRIX))
def row(request) -> FormatRow:
    return _MATRIX[request.param]


class TestInvalidIsNeverValidated:
    def test_hostile_fixture_is_invalid_for_every_format(self, row, tmp_path) -> None:
        validation = row.write_and_validate(row.hostile_bytes(), tmp_path)
        assert validation.status is StructuralStatus.INVALID
        assert not validation.downstream_eligible
        assert validation.failed_checks, "invalidity must name its evidence"

    def test_invalid_is_strictly_a_negation_of_validated(
        self, row, tmp_path
    ) -> None:
        validation = row.write_and_validate(row.hostile_bytes(), tmp_path)
        assert validation.status is not StructuralStatus.VALIDATED
        assert validation.status is not StructuralStatus.NOT_CHECKED
        assert validation.status is not StructuralStatus.INDETERMINATE


class TestIndeterminateIsNeverValidated:
    def test_incomplete_run_is_indeterminate_not_validated(
        self, tmp_path, monkeypatch
    ) -> None:
        from malguard.validation.pdf import validate_pdf

        monkeypatch.setattr("malguard.validation.pdf.ANALYSIS_WINDOW", 48)
        monkeypatch.setattr("malguard.validation.pdf._TAIL_WINDOW", 96)
        target = tmp_path / "partial.pdf"
        target.write_bytes(_build_valid_pdf())
        result = validate_pdf(target)
        assert result.status is StructuralStatus.INDETERMINATE
        assert not result.is_complete
        assert not result.downstream_eligible
        assert result.reason

    def test_parser_exception_is_indeterminate_not_invalid(
        self, tmp_path, monkeypatch
    ) -> None:
        """A parser bug is not proof of malformed input."""
        import lief

        from malguard.validation.pe import validate_pe_structure

        target = tmp_path / "real.bin"
        target.write_bytes(_build_valid_pe())

        def _boom(*_a: object, **_k: object) -> object:
            raise RuntimeError("parser exploded")

        monkeypatch.setattr(lief, "parse", _boom)
        result = validate_pe_structure(target)
        assert result.status is StructuralStatus.INDETERMINATE
        assert result.status is not StructuralStatus.INVALID
        assert result.status is not StructuralStatus.VALIDATED


class TestParserUnavailableIsNotInvalid:
    def test_missing_zip_machinery_is_unsupported_not_invalid(
        self, tmp_path, monkeypatch
    ) -> None:
        from malguard.validation import apk as apk_module

        target = tmp_path / "m.apk"
        target.write_bytes(_build_apk())

        def _raise(*args: object, **kwargs: object) -> object:
            raise ImportError("machinery unavailable")

        monkeypatch.setattr(apk_module.zipfile, "ZipFile", _raise)
        result = apk_module.validate_apk(target)
        assert result.status is StructuralStatus.UNSUPPORTED
        assert result.parser_available is False

    def test_missing_lief_is_unsupported_not_invalid(
        self, tmp_path, monkeypatch
    ) -> None:
        import sys

        from malguard.validation.pe import validate_pe_structure

        target = tmp_path / "m.bin"
        target.write_bytes(_build_valid_pe())
        monkeypatch.setitem(sys.modules, "lief", None)
        result = validate_pe_structure(target)
        assert result.status is StructuralStatus.UNSUPPORTED
        assert result.status is not StructuralStatus.INVALID
        assert result.checks, "bounded prechecks must survive as partial evidence"


class TestSchemaAcceptIsNotValidity:
    def test_schema_accepted_hostile_file_cannot_be_validated(
        self, tmp_path
    ) -> None:
        """The M9.2 boundary, stated generically: vector shape and structure
        are independent opinions about the same bytes."""
        from malguard.analyzers.pdf.analyzer import PDFAnalyzer
        from malguard.validation.pdf import validate_pdf

        target = tmp_path / "claim.pdf"
        target.write_bytes(b"%PDF-1.4\n")
        features = PDFAnalyzer().extract_features(target)
        report = check_feature_schema(
            features,
            expected_names=list(UNIVERSAL_SCHEMA.feature_names),
            required_names=UNIVERSAL_SCHEMA.required_keys,
        )
        validation = validate_pdf(target)
        assert report.compatible
        assert validation.status is StructuralStatus.INVALID
        assert not validation.downstream_eligible


class TestValidityIsNotBenignness:
    def test_structurally_valid_result_has_no_malware_semantics(
        self, row, tmp_path
    ) -> None:
        validation = row.write_and_validate(row.valid_bytes(), tmp_path)
        assert validation.status is StructuralStatus.VALIDATED
        assert not hasattr(validation, "is_malicious")
        assert not hasattr(validation, "verdict")
        assert not hasattr(validation, "risk_score")


class TestFreshEvidence:
    def test_reanalysis_of_changed_content_produces_new_evidence(
        self, tmp_path
    ) -> None:
        """No memoization: modified bytes re-validate from scratch."""
        from malguard.validation.pdf import validate_pdf

        target = tmp_path / "evolve.pdf"
        target.write_bytes(b"%PDF-1.4\n")
        first = validate_pdf(target)
        assert first.status is StructuralStatus.INVALID
        target.write_bytes(_build_valid_pdf())
        second = validate_pdf(target)
        assert second.status is StructuralStatus.VALIDATED
        # Fresh objects with independent evidence, not mutated shared state.
        assert first is not second
        assert first.checks != second.checks
