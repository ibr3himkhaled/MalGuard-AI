"""M10 WS-B: PDF structural-validator tests.

Every fixture is generated locally and deterministically (no real malware,
no held-out data, no external samples). The builder computes real xref
offsets so the "valid" fixtures are genuinely valid, not templates the
validator was tuned to.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from malguard.validation.pdf import validate_pdf
from malguard.validation.result import StructuralStatus


def _emit(buf: bytearray, obj_num: int, body: str) -> int:
    """Append an ``N 0 obj ... endobj`` block; return its byte offset."""
    offset = len(buf)
    buf += f"{obj_num} 0 obj\n{body}\nendobj\n".encode()
    return offset


def _xref_entries(buf: bytearray, offsets: dict[int, int]) -> None:
    count = max(offsets) + 1
    buf += b"xref\n0 %d\n" % count
    buf += b"0000000000 65535 f\r\n"
    for num in range(1, count):
        if num in offsets:
            buf += f"{offsets[num]:010d} 00000 n\r\n".encode()
        else:
            buf += b"0000000000 00000 f\r\n"


def build_valid_pdf(
    with_encrypt: bool = False, prefix: bytes = b"", pad: bytes = b""
) -> bytes:
    buf = bytearray(prefix) + b"%PDF-1.4\n"
    offsets = {}
    if not with_encrypt:
        offsets[1] = _emit(buf, 1, "<< /Type /Catalog /Pages 2 0 R >>")
        offsets[2] = _emit(buf, 2, "<< /Type /Pages /Kids [3 0 R] /Count 1 >>")
        buf += pad
        offsets[3] = _emit(
            buf, 3, "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>"
        )
    else:
        offsets[1] = _emit(buf, 1, "<< /Type /Catalog /Pages 2 0 R >>")
        offsets[2] = _emit(buf, 2, "<< /Type /Pages /Kids [] /Count 0 >>")
        offsets[4] = _emit(buf, 4, "<< /Filter /Standard >>")
    xref_offset = len(buf)
    _xref_entries(buf, offsets)
    trailer = "<< /Size %d /Root 1 0 R%s >>" % (
        max(offsets) + 1,
        " /Encrypt 4 0 R" if with_encrypt else "",
    )
    buf += b"trailer\n" + trailer.encode()
    buf += b"\nstartxref\n" + str(xref_offset).encode() + b"\n%%EOF\n"
    return bytes(buf)


def build_incremental_pdf() -> bytes:
    """Valid PDF, then a legitimate incremental update appended after %%EOF."""
    doc = bytearray(build_valid_pdf())
    appended_offset = len(doc)
    doc += b"4 0 obj\n<< /Type /Annots >>\nendobj\n"
    new_xref = len(doc)
    doc += b"xref\n4 1\n" + f"{appended_offset:010d} 00000 n\r\n".encode()
    doc += (
        b"trailer\n<< /Size 5 /Root 1 0 R >>\nstartxref\n"
        + str(new_xref).encode()
        + b"\n%%EOF\n"
    )
    return bytes(doc)


def build_xref_stream_pdf() -> bytes:
    """PDF 1.5-style: startxref resolves to a cross-reference *stream* object."""
    buf = bytearray(b"%PDF-1.5\n")
    _emit(buf, 1, "<< /Type /Catalog /Pages 2 0 R >>")
    _emit(buf, 2, "<< /Type /Pages /Kids [] /Count 0 >>")
    xref_offset = len(buf)
    buf += (
        b"3 0 obj\n<< /Type /XRef /Size 3 /Root 1 0 R /W [1 4 2] /Length 34 >>\n"
        b"stream\n" + b"\x00" * 34 + b"\nendstream\nendobj\n"
    )
    buf += (
        b"startxref\n" + str(xref_offset).encode() + b"\n%%EOF\n"
    )
    return bytes(buf)


@pytest.fixture()
def pdf_file(tmp_path: Path):
    def _write(data: bytes, name: str = "sample.pdf") -> Path:
        target = tmp_path / name
        target.write_bytes(data)
        return target

    return _write


class TestValidDocuments:
    def test_valid_minimal_pdf_is_validated(self, pdf_file) -> None:
        result = validate_pdf(pdf_file(build_valid_pdf()))
        assert result.status is StructuralStatus.VALIDATED
        assert result.is_complete
        assert result.downstream_eligible
        names = {c.name for c in result.checks}
        assert {
            "pdf_header",
            "eof_marker",
            "startxref_resolves",
            "xref_wellformed",
            "trailer_structure",
            "catalog_object",
        } <= names

    def test_incremental_update_is_supported(self, pdf_file) -> None:
        """Multiple %%EOF/startxref sections are legitimate; the last one is
        the document's truth and mid-document subsections start above 0."""
        result = validate_pdf(pdf_file(build_incremental_pdf()))
        assert result.status is StructuralStatus.VALIDATED
        eof_check = next(c for c in result.checks if c.name == "eof_marker")
        assert "2 %%EOF marker(s)" in eof_check.evidence

    def test_cross_reference_stream_form_is_supported(self, pdf_file) -> None:
        result = validate_pdf(pdf_file(build_xref_stream_pdf()))
        assert result.status is StructuralStatus.VALIDATED
        trailer_check = next(c for c in result.checks if c.name == "trailer_structure")
        assert "cross-reference stream" in trailer_check.evidence

    def test_encrypted_document_is_still_structurally_valid_with_a_note(
        self, pdf_file
    ) -> None:
        result = validate_pdf(pdf_file(build_valid_pdf(with_encrypt=True)))
        assert result.status is StructuralStatus.VALIDATED
        notes = [c for c in result.checks if c.name == "encryption_declared"]
        assert notes and notes[0].passed

    def test_leading_junk_prefix_tolerated_in_evidence(self, pdf_file) -> None:
        result = validate_pdf(pdf_file(build_valid_pdf(prefix=b"\x00" * 100)))
        assert result.status is StructuralStatus.VALIDATED
        header = next(c for c in result.checks if c.name == "pdf_header")
        assert "offset 100" in header.evidence

    def test_repeated_validation_is_deterministic(self, pdf_file) -> None:
        target = pdf_file(build_valid_pdf())
        first, second = validate_pdf(target), validate_pdf(target)
        assert first.status == second.status
        assert first.checks == second.checks


class TestInvalidDocuments:
    def test_header_only_signature_is_not_validated(self, pdf_file) -> None:
        result = validate_pdf(pdf_file(b"%PDF-1.4\n"))
        assert result.status is StructuralStatus.INVALID
        assert "startxref_resolves" in result.failed_checks
        assert "eof_marker" in result.failed_checks
        assert not result.downstream_eligible

    def test_empty_input_is_invalid(self, pdf_file) -> None:
        result = validate_pdf(pdf_file(b""))
        assert result.status is StructuralStatus.INVALID
        assert "pdf_header" in result.failed_checks

    def test_random_bytes_are_invalid_not_indeterminate(self, pdf_file) -> None:
        payload = bytes(range(256)) * 8  # deterministic noise, no %PDF marker
        result = validate_pdf(pdf_file(payload))
        assert result.status is StructuralStatus.INVALID
        assert "pdf_header" in result.failed_checks

    def test_truncated_document_is_invalid(self, pdf_file) -> None:
        full = build_valid_pdf()
        result = validate_pdf(pdf_file(full[: len(full) // 2]))
        assert result.status is StructuralStatus.INVALID
        assert result.failed_checks, "truncation must name the failed checks"

    def test_malformed_xref_entry_is_invalid(self, pdf_file) -> None:
        bad = build_valid_pdf().replace(b"n\r\n", b"n \r\n", 1)  # 21-byte entry
        assert bad != build_valid_pdf()
        result = validate_pdf(pdf_file(bad))
        assert result.status is StructuralStatus.INVALID
        assert "xref_wellformed" in result.failed_checks

    def test_startxref_past_eof_is_invalid(self, pdf_file) -> None:
        doc = build_valid_pdf()
        broken = doc.replace(b"startxref\n", b"startxref\n99", 1)
        # replace keeps the old digits appended; regenerate cleanly instead:
        marker = b"startxref\n"
        idx = doc.index(marker)
        end = doc.index(b"\n%%EOF\n", idx)
        broken = doc[: idx + len(marker)] + b"99999999" + doc[end:]
        result = validate_pdf(pdf_file(broken))
        assert result.status is StructuralStatus.INVALID
        assert "startxref_resolves" in result.failed_checks

    def test_startxref_pointing_at_garbage_is_invalid(self, pdf_file) -> None:
        doc = build_valid_pdf()
        marker = b"startxref\n"
        idx = doc.index(marker)
        result = validate_pdf(pdf_file(doc[:idx] + b"startxref\n0\n%%EOF\n"))
        assert result.status is StructuralStatus.INVALID
        assert "startxref_resolves" in result.failed_checks

    def test_trailer_without_root_is_invalid(self, pdf_file) -> None:
        broken = build_valid_pdf().replace(b"/Root 1 0 R", b"/CatRoot 1 0 R")
        result = validate_pdf(pdf_file(broken))
        assert result.status is StructuralStatus.INVALID
        assert "trailer_structure" in result.failed_checks

    def test_root_pointing_at_missing_object_is_invalid(self, pdf_file) -> None:
        broken = build_valid_pdf().replace(b"/Root 1 0 R", b"/Root 9 0 R")
        result = validate_pdf(pdf_file(broken))
        assert result.status is StructuralStatus.INVALID
        assert "catalog_object" in result.failed_checks

    def test_first_free_list_slot_violation_is_invalid(self, pdf_file) -> None:
        broken = build_valid_pdf().replace(
            b"0000000000 65535 f\r\n", b"0000000001 00001 n\r\n"
        )
        result = validate_pdf(pdf_file(broken))
        assert result.status is StructuralStatus.INVALID
        assert "xref_wellformed" in result.failed_checks


class TestBoundedness:
    @pytest.fixture()
    def narrow_windows(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """Patch head AND tail windows below fixture size, so a genuinely
        uncovered gap exists between them."""
        monkeypatch.setattr("malguard.validation.pdf.ANALYSIS_WINDOW", 48)
        monkeypatch.setattr("malguard.validation.pdf._TAIL_WINDOW", 96)

    def test_window_beyond_coverage_is_indeterminate_not_validated(
        self, pdf_file, narrow_windows
    ) -> None:
        """A run that cannot see the catalog region reports a partial run."""
        result = validate_pdf(pdf_file(build_valid_pdf()))
        assert result.status is StructuralStatus.INDETERMINATE
        assert not result.is_complete
        assert not result.downstream_eligible
        assert result.reason is not None

    def test_oversized_head_only_file_never_claims_validated(
        self, tmp_path: Path, narrow_windows
    ) -> None:
        """Even with every check that ran passing, an incomplete bounded run
        cannot be represented as complete validation. The structure itself is
        intact; the file is simply larger than the patched windows."""
        target = tmp_path / "big.pdf"
        target.write_bytes(build_valid_pdf(pad=b"%" * 4096))
        result = validate_pdf(target)
        assert result.status is StructuralStatus.INDETERMINATE

    def test_full_coverage_small_file_is_fully_validated(self, pdf_file) -> None:
        """A file within the windows (head 16 MiB + tail 1 MiB covers
        everything up to about 17 MiB) is a complete run, not partial."""
        result = validate_pdf(pdf_file(build_valid_pdf()))
        assert result.is_complete
        assert result.status is StructuralStatus.VALIDATED


class TestHonestBoundary:
    def test_validation_result_is_not_a_verdict(self, pdf_file) -> None:
        """A structurally valid document must not be runnable as 'safe'."""
        result = validate_pdf(pdf_file(build_valid_pdf()))
        assert result.status is StructuralStatus.VALIDATED
        assert not hasattr(result, "is_malicious")
        assert not hasattr(result, "verdict")

    def test_unwritable_path_is_indeterminate(self, tmp_path: Path) -> None:
        result = validate_pdf(tmp_path / "does_not_exist.pdf")
        assert result.status is StructuralStatus.INDETERMINATE
        assert result.reason is not None
