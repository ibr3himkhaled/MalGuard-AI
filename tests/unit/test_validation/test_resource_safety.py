"""M10 WS-I: resource-safety behaviour of the validators.

Guards the honesty property behind every bound: bounds stop *work*, they do
not turn uncertainty into success.

* a cross-reference table larger than the validation bound is accepted with
  an explicit bound note, not silently or rejected arbitrarily,
* CRC verification stops at its byte budget with a stated coverage note,
* hostile inputs (empty, saturated bytes, directories, noise) return honest
  statuses instead of raising out of the validators,
* repeated validation is deterministic,
* a moderately sized synthetic document validates inside a generous,
  explicitly non-benchmark timing ceiling (coarse regression bound only).
"""

from __future__ import annotations

import time
from pathlib import Path

import pytest

from malguard.validation.apk import validate_apk, validate_zip_container
from malguard.validation.pdf import validate_pdf
from malguard.validation.pe import validate_pe_structure
from malguard.validation.result import StructuralStatus


def _build_pdf_with_large_xref(entries: int = 5000) -> bytes:
    buf = bytearray(b"%PDF-1.4\n")
    catalog_offset = len(buf)
    buf += b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n"
    xref_offset = len(buf)
    buf += b"xref\n0 %d\n" % entries
    buf += b"0000000000 65535 f\r\n"
    for _ in range(entries - 1):
        buf += f"{catalog_offset:010d} 00000 n\r\n".encode()
    buf += b"trailer\n<< /Size %d /Root 1 0 R >>\n" % entries
    buf += b"startxref\n" + str(xref_offset).encode() + b"\n%%EOF\n"
    return bytes(buf)


def _build_apk() -> bytes:
    import io
    import zipfile

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("AndroidManifest.xml", b"\x03\x00\x08\x00stub-chunk-table")
        zf.writestr("classes.dex", b"dex-en-035-classes")
        zf.writestr("META-INF/CERT.SF", b"Signature-Version: 1.0\n")
        info = zipfile.ZipInfo("res/version.txt")
        info.compress_type = zipfile.ZIP_STORED
        zf.writestr(info, b"version-1.2.3")
    return buf.getvalue()


class TestBoundedCrossReferenceValidation:
    def test_large_xref_is_accepted_with_an_explicit_bound_note(
        self, tmp_path: Path
    ) -> None:
        """The bound stops validation work, not the verdict: entries inside
        the bound are proven well-formed, the rest are declared out of scope
        IN THE EVIDENCE."""
        target = tmp_path / "wide.pdf"
        target.write_bytes(_build_pdf_with_large_xref())
        result = validate_pdf(target)
        assert result.status is StructuralStatus.VALIDATED
        xref_check = next(c for c in result.checks if c.name == "xref_wellformed")
        assert "bound" in xref_check.evidence
        assert result.is_complete

    def test_large_xref_validation_stops_within_the_bound(
        self, tmp_path: Path
    ) -> None:
        """Work is capped: no matter the claimed entry count the validator
        reads a bounded region, so the run finishes fast."""
        target = tmp_path / "wide.pdf"
        target.write_bytes(_build_pdf_with_large_xref(entries=5000))
        started = time.monotonic()
        validate_pdf(target)
        elapsed = time.monotonic() - started
        # Deliberately generous: this asserts "capped work", not speed.
        assert elapsed < 5.0


class TestBoundedByteVerification:
    def test_crc_budget_stops_with_a_stated_coverage_note(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from malguard.validation import apk as apk_module

        target = tmp_path / "m.apk"
        target.write_bytes(_build_apk())
        monkeypatch.setattr(apk_module, "_CRC_BUDGET_BYTES", 16)
        result = validate_zip_container(target)
        integrity = next(c for c in result.checks if c.name == "entry_integrity")
        assert integrity.passed, "a spent budget is coverage honesty, not failure"
        assert "budget" in integrity.evidence
        assert result.status is StructuralStatus.VALIDATED

    def test_small_budget_never_leaks_into_invalid(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from malguard.validation import apk as apk_module

        target = tmp_path / "m.apk"
        target.write_bytes(_build_apk())
        monkeypatch.setattr(apk_module, "_CRC_BUDGET_BYTES", 0)
        result = validate_zip_container(target)
        assert result.status is StructuralStatus.VALIDATED


class TestExceptionStormsDoNotLeak:
    """No input Bullets -- content, shape or path -- may raise past the
    validator boundary; every outcome is a status with evidence."""

    HOSTILE_INPUTS = {
        "all-zero": b"\x00" * 4096,
        "all-ones": b"\xff" * 4096,
        "noise": bytes(range(256)) * 16,
        "single-byte": b"MZ",
    }

    @pytest.mark.parametrize("label", sorted(HOSTILE_INPUTS))
    def test_every_validator_returns_a_status_for_hostile_bytes(
        self, tmp_path: Path, label: str
    ) -> None:
        target = tmp_path / f"{label}.bin"
        target.write_bytes(self.HOSTILE_INPUTS[label])
        validators = (
            validate_pdf,
            validate_zip_container,
            validate_apk,
            validate_pe_structure,
        )
        for validator in validators:
            result = validator(target)
            assert isinstance(result.status, StructuralStatus)
            if result.status is StructuralStatus.INVALID:
                assert result.failed_checks

    def test_directory_input_is_indeterminate_not_a_crash(
        self, tmp_path: Path
    ) -> None:
        validators = (
            validate_pdf,
            validate_zip_container,
            validate_apk,
            validate_pe_structure,
        )
        for validator in validators:
            result = validator(tmp_path)
            assert result.status is StructuralStatus.INDETERMINATE
            assert result.reason

    def test_nonexistent_path_is_indeterminate_not_a_crash(
        self, tmp_path: Path
    ) -> None:
        missing = tmp_path / "ghost.bin"
        validators = (validate_pdf, validate_zip_container, validate_pe_structure)
        assert all(
            v(missing).status is StructuralStatus.INDETERMINATE for v in validators
        )


class TestDeterminism:
    @pytest.mark.parametrize(
        ("builder", "validator"),
        [(_build_pdf_with_large_xref, validate_pdf), (_build_apk, validate_apk)],
    )
    def test_repeated_validation_yields_identical_evidence(
        self, tmp_path: Path, builder, validator
    ) -> None:
        target = tmp_path / f"det.{validator.__module__.rsplit('.', 1)[-1]}"
        target.write_bytes(builder())
        first, second = validator(target), validator(target)
        assert first.status == second.status
        assert first.checks == second.checks


class TestTimingBound:
    def test_moderate_synthetic_document_validates_quickly(
        self, tmp_path: Path
    ) -> None:
        """Coarse regression bound, not a benchmark: valid structure with a
        middle pad larger than the head window still validates in seconds
        because work stays inside the windows."""
        from tests.unit.test_validation.test_pdf_validator import build_valid_pdf

        document = build_valid_pdf(pad=b"%" * (1024 * 1024))
        target = tmp_path / "padded.pdf"
        target.write_bytes(document)
        started = time.monotonic()
        result = validate_pdf(target)
        elapsed = time.monotonic() - started
        assert elapsed < 5.0
        assert result.status is StructuralStatus.VALIDATED
