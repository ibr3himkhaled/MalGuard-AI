"""Deep cross-reference stream validation tests.

Every fixture is a small deterministic synthetic PDF except the optional
known-sample compatibility check, which reads the original file only when it is
present and its SHA-256 matches the recorded value.
"""

from __future__ import annotations

import hashlib
import zlib
from collections.abc import Callable
from pathlib import Path

import pytest

from malguard.validation.pdf import validate_pdf
from malguard.validation.result import StructuralStatus

SAMPLE = Path(r"D:\T318_TMA_Others.pdf")
SAMPLE_SHA256 = "7d339116af8a85f51c297ecd3756b34e76b08a16e2dc96d087e461aff0da0e67"

CATALOG = b"<< /Type /Catalog /Pages 2 0 R >>"
PAGES = b"<< /Type /Pages /Kids [] /Count 0 >>"
OBJSTM = b"<< /Type /ObjStm /N 1 /First 6 /Length 0 >>\nstream\n\nendstream"

Entry = tuple[int, int, int, int]
EntryFactory = Callable[[dict[int, int]], list[Entry]]


def _emit(buf: bytearray, obj_num: int, body: bytes, generation: int = 0) -> int:
    offset = len(buf)
    buf += f"{obj_num} {generation} obj\n".encode() + body + b"\nendobj\n"
    return offset


def _pack(entries: list[Entry], widths: tuple[int, int, int]) -> bytes:
    out = bytearray()
    for _obj_num, entry_type, field2, field3 in entries:
        for width, value in zip(widths, (entry_type, field2, field3), strict=True):
            if width:
                out += value.to_bytes(width, "big")
    return bytes(out)


def _png_encode(data: bytes, columns: int, filter_type: int) -> bytes:
    """Encode rows with one PNG predictor filter type per row."""
    out = bytearray()
    previous = bytes(columns)
    for pos in range(0, len(data), columns):
        row = data[pos : pos + columns]
        if filter_type == 0:
            encoded = row
        elif filter_type == 1:
            encoded = bytes(
                (row[i] - (row[i - 1] if i else 0)) & 0xFF
                for i in range(columns)
            )
        elif filter_type == 2:
            encoded = bytes(
                (row[i] - previous[i]) & 0xFF for i in range(columns)
            )
        elif filter_type == 3:
            encoded = bytes(
                (
                    row[i]
                    - (((row[i - 1] if i else 0) + previous[i]) >> 1)
                )
                & 0xFF
                for i in range(columns)
            )
        else:
            encoded_bytes = bytearray()
            for i in range(columns):
                left = row[i - 1] if i else 0
                above = previous[i]
                upper_left = previous[i - 1] if i else 0
                estimate = left + above - upper_left
                distance_left = abs(estimate - left)
                distance_above = abs(estimate - above)
                distance_upper_left = abs(estimate - upper_left)
                if distance_left <= distance_above and distance_left <= distance_upper_left:
                    predicted = left
                elif distance_above <= distance_upper_left:
                    predicted = above
                else:
                    predicted = upper_left
                encoded_bytes.append((row[i] - predicted) & 0xFF)
            encoded = bytes(encoded_bytes)
        out += bytes([filter_type]) + encoded
        previous = row
    return bytes(out)


def _standard_entries(offsets: dict[int, int], size: int) -> list[Entry]:
    return [
        (num, 1, offsets[num], 0)
        if num in offsets and num != 0
        else (num, 0, 0, 65535 if num == 0 else 0)
        for num in range(size)
    ]


def _finish(buf: bytearray, xref_offset: int) -> bytes:
    buf += b"startxref\n" + str(xref_offset).encode() + b"\n%%EOF\n"
    return bytes(buf)


def _append_stream(
    buf: bytearray, *, obj_num: int, dict_bytes: bytes, payload: bytes
) -> int:
    offset = len(buf)
    buf += f"{obj_num} 0 obj\n".encode() + dict_bytes
    buf += b"\nstream\n" + payload + b"\nendstream\nendobj\n"
    return offset


def _stream_pdf(
    *,
    size: int = 4,
    xref_obj_num: int = 3,
    widths: tuple[int, int, int] = (1, 4, 2),
    index: list[int] | None = None,
    compress: bool = True,
    filter_value: bytes | None = b"/FlateDecode",
    extra_dict: bytes = b"",
    entry_factory: EntryFactory | None = None,
    objects: dict[int, bytes] | None = None,
    data: bytes | None = None,
    length: int | None = None,
    raw_transform: Callable[[bytes], bytes] | None = None,
    payload_transform: Callable[[bytes], bytes] | None = None,
) -> bytes:
    objects = objects or {1: CATALOG, 2: PAGES}
    buf = bytearray(b"%PDF-1.5\n")
    offsets = {num: _emit(buf, num, body) for num, body in sorted(objects.items())}
    xref_offset = len(buf)
    offsets[xref_obj_num] = xref_offset
    entries = (
        entry_factory(offsets)
        if entry_factory is not None
        else _standard_entries(offsets, size)
    )
    raw = _pack(entries, widths)
    if raw_transform is not None:
        raw = raw_transform(raw)
    if data is not None:
        payload = data
    elif compress and filter_value is not None:
        payload = zlib.compress(raw, 9)
    else:
        payload = raw
    if payload_transform is not None:
        payload = payload_transform(payload)
    if length is None:
        length = len(payload)
    parts = [
        b"/Type /XRef",
        b"/Size " + str(size).encode(),
        b"/W [" + b" ".join(str(width).encode() for width in widths) + b"]",
        b"/Root 1 0 R",
        b"/Length " + str(length).encode(),
    ]
    if index is not None:
        parts.append(b"/Index [" + b" ".join(str(value).encode() for value in index) + b"]")
    if filter_value is not None:
        parts.append(b"/Filter " + filter_value)
    dict_bytes = b"<< " + b" ".join(parts) + extra_dict + b" >>"
    _append_stream(buf, obj_num=xref_obj_num, dict_bytes=dict_bytes, payload=payload)
    return _finish(buf, xref_offset)


def _raw_stream_pdf(dict_bytes: bytes, payload: bytes = b"") -> bytes:
    buf = bytearray(b"%PDF-1.5\n")
    _emit(buf, 1, CATALOG)
    _emit(buf, 2, PAGES)
    xref_offset = len(buf)
    _append_stream(buf, obj_num=3, dict_bytes=dict_bytes, payload=payload)
    return _finish(buf, xref_offset)


def _classic_pdf() -> bytes:
    buf = bytearray(b"%PDF-1.4\n")
    offsets = {
        1: _emit(buf, 1, CATALOG),
        2: _emit(buf, 2, PAGES),
    }
    xref_offset = len(buf)
    buf += b"xref\n0 3\n"
    buf += b"0000000000 65535 f\r\n"
    for num in (1, 2):
        buf += f"{offsets[num]:010d} 00000 n\r\n".encode()
    buf += b"trailer\n<< /Size 3 /Root 1 0 R >>\n"
    return _finish(buf, xref_offset)


def _incremental_pdf(*, prev: int | str | None = None) -> bytes:
    buf = bytearray(_classic_pdf())
    base_xref = int(buf.rsplit(b"startxref\n", 1)[1].split(b"\n", 1)[0])
    offset3 = _emit(buf, 3, b"<< /Type /Annot >>")
    new_xref = len(buf)
    buf += b"xref\n3 1\n" + f"{offset3:010d} 00000 n\r\n".encode()
    trailer_prev = new_xref if prev == "self" else (base_xref if prev is None else prev)
    buf += b"trailer\n<< /Size 4 /Root 1 0 R"
    if trailer_prev is not None:
        buf += b" /Prev " + str(trailer_prev).encode()
    buf += b" >>\n"
    return _finish(buf, new_xref)


def _hybrid_pdf(*, xref_stm: int | None = None) -> bytes:
    buf = bytearray(b"%PDF-1.5\n")
    offsets = {
        1: _emit(buf, 1, CATALOG),
        2: _emit(buf, 2, PAGES),
    }
    stream_offset = len(buf)
    offsets[3] = stream_offset
    raw = _pack(_standard_entries(offsets, 3), (1, 4, 2))
    payload = zlib.compress(raw, 9)
    dict_bytes = (
        b"<< /Type /XRef /Size 3 /W [1 4 2] /Root 1 0 R "
        b"/Filter /FlateDecode /Length "
        + str(len(payload)).encode()
        + b" >>"
    )
    _append_stream(buf, obj_num=3, dict_bytes=dict_bytes, payload=payload)
    classic_offset = len(buf)
    buf += b"xref\r\n0 1\r\n0000000000 65535 f\r\n"
    buf += f"3 1\r\n{stream_offset:010d} 00000 n\r\n".encode()
    declared = stream_offset if xref_stm is None else xref_stm
    buf += (
        b"trailer\r\n<</Size 4/Root 1 0 R/XRefStm "
        + str(declared).encode()
        + b">>\r\n"
    )
    return _finish(buf, classic_offset)


@pytest.fixture()
def pdf_file(tmp_path: Path):
    def _write(data: bytes, name: str = "sample.pdf") -> Path:
        target = tmp_path / name
        target.write_bytes(data)
        return target

    return _write


class TestValidStructures:
    def test_classic_xref_table_is_validated(self, pdf_file) -> None:
        result = validate_pdf(pdf_file(_classic_pdf()))
        assert result.status is StructuralStatus.VALIDATED
        assert "xref_wellformed" in result.passed_checks

    def test_flate_xref_stream_is_validated(self, pdf_file) -> None:
        result = validate_pdf(pdf_file(_stream_pdf()))
        assert result.status is StructuralStatus.VALIDATED
        evidence = next(c.evidence for c in result.checks if c.name == "xref_entries")
        assert "decoded 4 entries" in evidence

    def test_xref_stream_with_index_is_validated(self, pdf_file) -> None:
        def entries(offsets: dict[int, int]) -> list[Entry]:
            return [(num, 1, offsets[num], 0) for num in (1, 2, 3)]

        result = validate_pdf(pdf_file(_stream_pdf(size=4, index=[1, 3], entry_factory=entries)))
        assert result.status is StructuralStatus.VALIDATED
        evidence = next(c.evidence for c in result.checks if c.name == "xref_entries")
        assert "/Index [1 3]" in evidence

    def test_xref_stream_without_index_uses_size_default(self, pdf_file) -> None:
        result = validate_pdf(pdf_file(_stream_pdf()))
        assert result.status is StructuralStatus.VALIDATED
        evidence = next(c.evidence for c in result.checks if c.name == "xref_entries")
        assert "default /Index [0 4]" in evidence

    @pytest.mark.parametrize(
        ("predictor", "filter_type"),
        [(10, 0), (11, 1), (12, 2), (13, 3), (14, 4), (15, 0)],
    )
    def test_png_predictor_xref_stream_is_validated(
        self, pdf_file, predictor: int, filter_type: int
    ) -> None:
        def entries(offsets: dict[int, int]) -> list[Entry]:
            return [(num, 1, offsets[num], 0) for num in (1, 2, 3)]

        data = _stream_pdf(
            index=[1, 3],
            widths=(1, 3, 0),
            entry_factory=entries,
            extra_dict=(
                b" /DecodeParms << /Predictor "
                + str(predictor).encode()
                + b" /Columns 4 >>"
            ),
            raw_transform=lambda raw: _png_encode(raw, 4, filter_type),
        )
        result = validate_pdf(pdf_file(data))
        assert result.status is StructuralStatus.VALIDATED
        evidence = next(c.evidence for c in result.checks if c.name == "xref_entries")
        assert "decoded 3 entries" in evidence

    def test_hybrid_reference_is_validated(self, pdf_file) -> None:
        result = validate_pdf(pdf_file(_hybrid_pdf()))
        assert result.status is StructuralStatus.VALIDATED
        evidence = next(c.evidence for c in result.checks if c.name == "xref_stream")
        assert "decoded 3 entries" in evidence

    def test_incremental_update_prev_chain_is_validated(self, pdf_file) -> None:
        result = validate_pdf(pdf_file(_incremental_pdf()))
        assert result.status is StructuralStatus.VALIDATED
        assert "xref_prev_chain" in result.passed_checks

    def test_type_zero_one_two_entries_are_validated(self, pdf_file) -> None:
        def entries(offsets: dict[int, int]) -> list[Entry]:
            return [
                (0, 0, 0, 65535),
                (1, 1, offsets[1], 0),
                (2, 1, offsets[2], 0),
                (3, 1, offsets[3], 0),
                (4, 1, offsets[4], 0),
                (5, 2, 3, 0),
            ]

        data = _stream_pdf(
            size=6,
            xref_obj_num=4,
            objects={1: CATALOG, 2: PAGES, 3: OBJSTM},
            entry_factory=entries,
        )
        result = validate_pdf(pdf_file(data))
        assert result.status is StructuralStatus.VALIDATED
        evidence = next(c.evidence for c in result.checks if c.name == "xref_entries")
        assert "443" not in evidence
        assert "1 object-stream reference(s) range-checked only" in evidence


class TestMalformedStructures:
    def test_truncated_decoded_stream_is_invalid(self, pdf_file) -> None:
        data = _stream_pdf(
            compress=False,
            filter_value=None,
            payload_transform=lambda payload: payload[:5],
        )
        result = validate_pdf(pdf_file(data))
        assert result.status is StructuralStatus.INVALID
        assert "xref_entries" in result.failed_checks

    def test_truncated_flate_stream_is_invalid(self, pdf_file) -> None:
        data = _stream_pdf(payload_transform=lambda payload: payload[:-4])
        result = validate_pdf(pdf_file(data))
        assert result.status is StructuralStatus.INVALID
        assert "xref_entries" in result.failed_checks

    def test_incorrect_decoded_entry_length_is_invalid(self, pdf_file) -> None:
        data = _stream_pdf(
            compress=False,
            filter_value=None,
            payload_transform=lambda payload: payload + b"\x00",
        )
        result = validate_pdf(pdf_file(data))
        assert result.status is StructuralStatus.INVALID
        assert "xref_entries" in result.failed_checks

    def test_truncated_predictor_row_is_invalid(self, pdf_file) -> None:
        data = _stream_pdf(
            widths=(1, 3, 0),
            extra_dict=b" /DecodeParms << /Predictor 12 /Columns 4 >>",
            raw_transform=lambda raw: _png_encode(raw, 4, 2)[:-2],
        )
        result = validate_pdf(pdf_file(data))
        assert result.status is StructuralStatus.INVALID
        evidence = next(c.evidence for c in result.checks if c.name == "xref_entries")
        assert "predictor" in evidence.lower()

    def test_invalid_predictor_row_filter_is_invalid(self, pdf_file) -> None:
        data = _stream_pdf(
            widths=(1, 3, 0),
            extra_dict=b" /DecodeParms << /Predictor 12 /Columns 4 >>",
            raw_transform=lambda raw: b"".join(
                b"\x09" + raw[pos : pos + 4]
                for pos in range(0, len(raw), 4)
            ),
        )
        result = validate_pdf(pdf_file(data))
        assert result.status is StructuralStatus.INVALID
        evidence = next(c.evidence for c in result.checks if c.name == "xref_entries")
        assert "filter type" in evidence.lower()

    def test_tiff_predictor_is_indeterminate(self, pdf_file) -> None:
        data = _stream_pdf(
            widths=(1, 3, 0),
            extra_dict=b" /DecodeParms << /Predictor 2 /Columns 4 >>",
        )
        result = validate_pdf(pdf_file(data))
        assert result.status is StructuralStatus.INDETERMINATE
        assert result.reason is not None

    def test_predictor_with_unsupported_colors_is_indeterminate(
        self, pdf_file
    ) -> None:
        data = _stream_pdf(
            widths=(1, 3, 0),
            extra_dict=b" /DecodeParms << /Predictor 12 /Columns 4 /Colors 3 >>",
        )
        result = validate_pdf(pdf_file(data))
        assert result.status is StructuralStatus.INDETERMINATE
        assert result.reason is not None

    @pytest.mark.parametrize(
        "widths",
        [(1, -4, 2), (1, 4), (0, 0, 0), (1, 4, 2, 1)],
    )
    def test_invalid_width_array_is_invalid(self, pdf_file, widths) -> None:
        tokens = b" ".join(str(width).encode() for width in widths)
        data = _raw_stream_pdf(
            b"<< /Type /XRef /Size 4 /W [" + tokens + b"] /Root 1 0 R /Length 0 >>"
        )
        result = validate_pdf(pdf_file(data))
        assert result.status is StructuralStatus.INVALID
        assert "xref_entries" in result.failed_checks

    def test_missing_size_is_invalid(self, pdf_file) -> None:
        data = _raw_stream_pdf(b"<< /Type /XRef /W [1 4 2] /Root 1 0 R /Length 0 >>")
        result = validate_pdf(pdf_file(data))
        assert result.status is StructuralStatus.INVALID
        assert "trailer_structure" in result.failed_checks

    def test_index_out_of_range_is_invalid(self, pdf_file) -> None:
        data = _stream_pdf(size=4, index=[0, 5])
        result = validate_pdf(pdf_file(data))
        assert result.status is StructuralStatus.INVALID
        assert "xref_entries" in result.failed_checks

    def test_odd_index_array_is_invalid(self, pdf_file) -> None:
        data = _stream_pdf(size=4, index=[0, 1, 2])
        result = validate_pdf(pdf_file(data))
        assert result.status is StructuralStatus.INVALID
        assert "xref_entries" in result.failed_checks

    def test_overlapping_index_ranges_are_invalid(self, pdf_file) -> None:
        def entries(offsets: dict[int, int]) -> list[Entry]:
            return [
                (0, 0, 0, 65535),
                (1, 1, offsets[1], 0),
                (1, 1, offsets[1], 0),
                (2, 1, offsets[2], 0),
                (3, 1, offsets[3], 0),
            ]

        data = _stream_pdf(size=4, index=[0, 2, 1, 3], entry_factory=entries)
        result = validate_pdf(pdf_file(data))
        assert result.status is StructuralStatus.INVALID
        evidence = next(c.evidence for c in result.checks if c.name == "xref_entries")
        assert "overlap" in evidence

    def test_invalid_entry_type_is_invalid(self, pdf_file) -> None:
        def entries(offsets: dict[int, int]) -> list[Entry]:
            rows = _standard_entries(offsets, 4)
            rows[1] = (1, 3, offsets[1], 0)
            return rows

        result = validate_pdf(pdf_file(_stream_pdf(entry_factory=entries)))
        assert result.status is StructuralStatus.INVALID
        assert "xref_entries" in result.failed_checks

    def test_type_one_offset_past_eof_is_invalid(self, pdf_file) -> None:
        def entries(offsets: dict[int, int]) -> list[Entry]:
            rows = _standard_entries(offsets, 4)
            rows[1] = (1, 1, 10**9, 0)
            return rows

        result = validate_pdf(pdf_file(_stream_pdf(entry_factory=entries)))
        assert result.status is StructuralStatus.INVALID
        assert "xref_entries" in result.failed_checks

    def test_type_one_wrong_object_number_is_invalid(self, pdf_file) -> None:
        def entries(offsets: dict[int, int]) -> list[Entry]:
            rows = _standard_entries(offsets, 4)
            rows[1] = (1, 1, offsets[2], 0)
            return rows

        result = validate_pdf(pdf_file(_stream_pdf(entry_factory=entries)))
        assert result.status is StructuralStatus.INVALID
        assert "xref_entries" in result.failed_checks

    def test_type_one_wrong_generation_is_invalid(self, pdf_file) -> None:
        def entries(offsets: dict[int, int]) -> list[Entry]:
            rows = _standard_entries(offsets, 4)
            rows[1] = (1, 1, offsets[1], 1)
            return rows

        result = validate_pdf(pdf_file(_stream_pdf(entry_factory=entries)))
        assert result.status is StructuralStatus.INVALID
        assert "xref_entries" in result.failed_checks

    def test_invalid_free_entry_is_invalid(self, pdf_file) -> None:
        def entries(offsets: dict[int, int]) -> list[Entry]:
            rows = _standard_entries(offsets, 4)
            rows[0] = (0, 0, 99, 65535)
            return rows

        result = validate_pdf(pdf_file(_stream_pdf(entry_factory=entries)))
        assert result.status is StructuralStatus.INVALID
        assert "xref_entries" in result.failed_checks

    def test_invalid_xref_stm_offset_is_invalid(self, pdf_file) -> None:
        result = validate_pdf(pdf_file(_hybrid_pdf(xref_stm=10**9)))
        assert result.status is StructuralStatus.INVALID
        assert "xref_stream" in result.failed_checks

    def test_broken_prev_is_invalid(self, pdf_file) -> None:
        result = validate_pdf(pdf_file(_incremental_pdf(prev=10**9)))
        assert result.status is StructuralStatus.INVALID
        assert "xref_prev_chain" in result.failed_checks

    def test_cyclic_prev_is_invalid(self, pdf_file) -> None:
        result = validate_pdf(pdf_file(_incremental_pdf(prev="self")))
        assert result.status is StructuralStatus.INVALID
        evidence = next(c.evidence for c in result.checks if c.name == "xref_prev_chain")
        assert "cycle" in evidence

    def test_unsupported_filter_is_indeterminate_not_validated(self, pdf_file) -> None:
        data = _stream_pdf(compress=False, filter_value=b"/LZWDecode")
        result = validate_pdf(pdf_file(data))
        assert result.status is StructuralStatus.INDETERMINATE
        assert not result.downstream_eligible
        assert result.reason is not None
        assert "LZWDecode" in result.reason

    def test_decompression_limit_is_indeterminate_not_validated(
        self, pdf_file, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr("malguard.validation.pdf._MAX_XREF_STREAM_BYTES", 128)

        def entries(_offsets: dict[int, int]) -> list[Entry]:
            return [(0, 0, 0, 65535)]

        data = _stream_pdf(
            size=1,
            index=[0, 1],
            entry_factory=entries,
            data=zlib.compress(b"\x00" * 1024, 9),
        )
        result = validate_pdf(pdf_file(data))
        assert result.status is StructuralStatus.INDETERMINATE
        assert result.reason is not None

    def test_oversized_size_is_indeterminate_not_validated(self, pdf_file) -> None:
        def entries(_offsets: dict[int, int]) -> list[Entry]:
            return [(0, 0, 0, 65535)]

        data = _stream_pdf(
            size=10_000_001,
            index=[0, 1],
            entry_factory=entries,
        )
        result = validate_pdf(pdf_file(data))
        assert result.status is StructuralStatus.INDETERMINATE
        assert result.reason is not None


@pytest.mark.skipif(not SAMPLE.exists(), reason="known hybrid-reference sample unavailable")
def test_known_hybrid_sample_when_available() -> None:
    digest = hashlib.sha256(SAMPLE.read_bytes()).hexdigest()
    if digest != SAMPLE_SHA256:
        pytest.skip("known sample hash differs; refusing to substitute another file")

    result = validate_pdf(SAMPLE)
    assert result.status is StructuralStatus.VALIDATED
    evidence = " ".join(check.evidence for check in result.checks)
    assert "decoded 536 entries" in evidence
    assert "443 object-stream reference(s) range-checked only" in evidence
