"""Bounded structural validation for PDF files (M10 WS-B).

The project has no external PDF parser (no pypdf/pdfminer/PyPDF2); the
effective "parser" everywhere else in the code base is this repo's own
bounded byte scanning (see ``malguard.analyzers.pdf.features`` and the
shared ``ANALYSIS_WINDOW``). This validator follows the same approach and
the same honesty rules:

* checks are bounded (head window = ``ANALYSIS_WINDOW``, tail window = 1 MiB,
  bounded xref-entry validation) -- they enforce resource limits, they do
  not silently succeed;
* the classic cross-reference table *and* the cross-reference *stream* form
  (PDF 1.5+) are both supported; stream entries are decoded with a bounded
  Flate decoder and optional PNG predictor, and their types, ranges and
  in-use object headers are checked, while unsupported filters or predictor
  variants are reported as INDETERMINATE rather than validated;
  free-list-head validation applies only where the
  format requires it (a subsection starting at object 0), so incremental
  updates (multiple ``startxref`` sections) are handled by validating the last
  one without rejecting legitimate mid-file subsections;
* a bounded run that cannot see enough of the file reports a partial
  (``complete=False``) run instead of guessing;
* structural validity is not a benignness statement, and an internal error
  becomes ``INDETERMINATE``, never a quiet pass.
"""

from __future__ import annotations

import re
import zlib
from pathlib import Path
from typing import Any, NamedTuple

from malguard.ml.document_features import ANALYSIS_WINDOW
from malguard.validation.result import (
    MAX_EVIDENCE_LENGTH,
    CheckOutcome,
    StructuralStatus,
    StructuralValidationResult,
)

VALIDATOR_NAME = "pdf_structural"
VALIDATOR_VERSION = "1"

#: Passing check recorded when a trailer or xref-stream dictionary declares
#: ``/Encrypt``. Structural validity and content inspection are different
#: questions, so this note is what downstream outcome logic reads to tell them
#: apart.
ENCRYPTION_DECLARED_CHECK = "encryption_declared"

#: What declared encryption means for this decrypt-free pipeline: string
#: values and stream bodies are ciphertext, so a static byte scan cannot
#: inspect them even when the document opens without a password.
ENCRYPTED_CONTENT_GAP = (
    "the document declares /Encrypt, so encrypted strings and stream data "
    "were not inspected"
)

#: Evidence text for :data:`ENCRYPTION_DECLARED_CHECK`. It states the
#: inspection limit instead of implying the encrypted content was read.
_ENCRYPTION_EVIDENCE = (
    "document declares /Encrypt; encrypted strings and stream data were not "
    "inspected"
)


def content_coverage_gap(structural: Any) -> str | None:
    """Return the inspection gap the structural evidence proves, or ``None``.

    Accepts either the serialized ``as_dict`` form (what the worker sends) or
    a :class:`StructuralValidationResult`. Only a *passing* encryption-
    declaration note qualifies: an absent or failed check says nothing about
    content coverage, and the absence of a gap here is not a claim that every
    byte was parsed.
    """
    if structural is None:
        return None
    checks = (
        structural.get("checks")
        if isinstance(structural, dict)
        else getattr(structural, "checks", None)
    )
    for check in checks or ():
        if isinstance(check, dict):
            name, passed = check.get("name"), check.get("passed")
        else:
            name, passed = getattr(check, "name", None), getattr(check, "passed", False)
        if name == ENCRYPTION_DECLARED_CHECK and passed is True:
            return ENCRYPTED_CONTENT_GAP
    return None

#: Bytes read from the file end for %%EOF/startxref/trailer checks. Those
#: structures are, by format definition, the tail of the document, so a
#: bounded tail window is sufficient to find them honestly.
_TAIL_WINDOW = 1024 * 1024

#: How far past a leading junk prefix the header may sit. Acrobat tolerates
#: roughly this much junk before ``%PDF-``; rejecting such files would reject
#: legitimate documents, so the search is bounded, not zero.
_HEADER_SEARCH_BYTES = 1024

_MAX_XREF_SUBSECTIONS = 4
_MAX_XREF_ENTRIES_VALIDATED = 2048
_STREAM_DICT_BYTES = 8192

#: Bounds for xref-stream decoding.  These are safety limits, not format
#: limits: a stream beyond them is reported as not fully validated rather
#: than decoded without limit.
_MAX_XREF_STREAM_ENTRIES = 65_536
_MAX_XREF_STREAM_BYTES = 8 * 1024 * 1024
_MAX_XREF_SIZE = 10_000_000
_MAX_XREF_FIELD_WIDTH = 8
_MAX_PREV_DEPTH = 32
_MAX_OBJ_STREAM_INDEX = 2**31 - 1
_MAX_OBJ_HEADER_BYTES = 64
_STREAM_TERMINATOR_BYTES = 256
_PREV_SECTION_WINDOW = 2 * 1024 * 1024

_HEADER_RE = re.compile(rb"%PDF-(\d+\.\d+)")
_STARTXREF_RE = re.compile(rb"startxref[ \t\r\n]+([0-9]+)")
_SUBSECTION_RE = re.compile(rb"([0-9]+)[ \t]+([0-9]+)[ \t]*\r?\n")
_ENTRY_RE = re.compile(rb"([0-9]{10}) ([0-9]{5}) ([fn])(\r\n| \n|\n|\r)")
_OBJ_RE = re.compile(rb"([0-9]+)[ \t]+[0-9]+[ \t]+obj\b")
_OBJ_HEADER_RE = re.compile(rb"([0-9]+)[ \t]+([0-9]+)[ \t]+obj\b")
_STREAM_START_RE = re.compile(rb"(?<!end)stream[ \t]*(?:\r\n|\n|\r)")
_PREV_RE = re.compile(rb"/Prev[ \t\r\n]+([0-9]+)")
_INDIRECT_RE = re.compile(rb"[ \t]+[0-9]+[ \t]+R\b")


def _covered_fully(head_len: int, tail_start: int, file_size: int) -> bool:
    """Whether head+tail windows cover every byte of the file."""
    if file_size <= head_len:
        return True
    return head_len >= tail_start


def _validate_classic_xref(
    handle,
    xref_offset: int,
    checks: list[CheckOutcome],
    *,
    file_size: int,
    xref_stm: int | None = None,
    unsupported: list[str],
) -> None:
    """Validate a classic ``xref`` table at ``xref_offset``. Bounded.

    ``xref_stm`` is a declared ``/XRefStm`` offset from the latest trailer.
    Hybrid-reference files keep a classic section (often ``0 0``) and defer
    the entries to an xref stream; that stream is deeply validated here.
    """
    handle.seek(xref_offset)
    window = handle.read(2 * 1024 * 1024)
    if not window.startswith(b"xref"):
        checks.append(
            CheckOutcome(
                "xref_wellformed",
                False,
                "startxref offset does not point at an xref section",
            )
        )
        return

    def skip_ws(pos: int) -> int:
        # PDF whitespace includes CR/LF/NUL/space/tab; producers pad the
        # keyword and subsections with blank lines.
        while pos < len(window) and window[pos : pos + 1] in b" \t\r\n\x00\x0c":
            pos += 1
        return pos

    pos = skip_ws(len(b"xref"))
    subsections = 0
    validated_entries = 0
    while subsections < _MAX_XREF_SUBSECTIONS:
        pos = skip_ws(pos)
        m = _SUBSECTION_RE.match(window, pos)
        if m is None:
            break
        start, count = int(m.group(1)), int(m.group(2))
        subsections += 1
        pos = m.end()
        scan = min(count, max(_MAX_XREF_ENTRIES_VALIDATED - validated_entries, 0))
        for i in range(scan):
            em = _ENTRY_RE.match(window[pos : pos + 20])
            if em is None:
                checks.append(
                    CheckOutcome(
                        "xref_wellformed",
                        False,
                        f"malformed xref entry at {start + i} in subsection "
                        f"{start}..{start + count - 1}",
                    )
                )
                return
            if start == 0 and i == 0 and em.group(1) != b"0000000000":
                checks.append(
                    CheckOutcome(
                        "xref_wellformed",
                        False,
                        "subsection starting at object 0 must begin with the "
                        "free-list head entry 0000000000 65535 f",
                    )
                )
                return
            pos += 20
        validated_entries += scan
        if count > scan:
            checks.append(
                CheckOutcome(
                    "xref_wellformed",
                    True,
                    f"xref entries well-formed up to the "
                    f"{_MAX_XREF_ENTRIES_VALIDATED}-entry validation bound",
                )
            )
            return
        pos += (count - scan) * 20  # skipped entries stayed inside the bound

    if xref_stm is not None:
        verdict = _validate_xref_stream(handle, xref_stm, file_size)
        if verdict.status == "ok":
            checks.append(
                CheckOutcome(
                    "xref_stream",
                    True,
                    f"hybrid-reference section defers to a decoded xref stream "
                    f"at offset {xref_stm}: {verdict.detail}",
                )
            )
        elif verdict.status == "invalid":
            checks.append(
                CheckOutcome("xref_stream", False, verdict.detail)
            )
            checks.append(
                CheckOutcome(
                    "xref_wellformed",
                    False,
                    f"declared /XRefStm offset {xref_stm} is not a usable "
                    "cross-reference stream",
                )
            )
            return
        else:
            unsupported.append(f"hybrid /XRefStm at offset {xref_stm}: {verdict.detail}")

    if subsections == 0:
        detail = "no well-formed xref subsection follows the xref keyword"
        if xref_stm is not None:
            detail = (
                "xref section declares no subsections; /XRefStm was declared "
                "but the classic section itself is malformed"
            )
        checks.append(CheckOutcome("xref_wellformed", False, detail))
        return
    checks.append(
        CheckOutcome(
            "xref_wellformed",
            True,
            f"{validated_entries} xref entries validated across {subsections} "
            "subsection(s)",
        )
    )


class _XrefStreamVerdict(NamedTuple):
    status: str  # "ok" | "invalid" | "unsupported"
    detail: str
    prev: int | None = None


def _parse_prev(region: bytes) -> int | None:
    match = _PREV_RE.search(region)
    return int(match.group(1)) if match else None


def _direct_int(region: bytes, key: bytes) -> int | None:
    """A direct non-negative integer value for ``/key``, else ``None``."""
    match = re.search(rb"/" + key + rb"[ \t]+([0-9]+)", region)
    if match is None or _INDIRECT_RE.match(region[match.end() :]):
        return None
    return int(match.group(1))


class _PngPredictor(NamedTuple):
    columns: int


def _parse_decode_parms(
    dict_text: bytes,
) -> tuple[str, _PngPredictor | None, str]:
    """Parse direct /DecodeParms, supporting PNG predictors only.

    Returns ``(status, predictor, detail)``; status is ``ok``, ``invalid``
    or ``unsupported``.  TIFF prediction, indirect parameters and colour
    layouts other than one 8-bit component are left unsupported rather
    than guessed.
    """
    match = re.search(rb"/DecodeParms", dict_text)
    if match is None:
        return "ok", None, ""
    rest = dict_text[match.end() :].lstrip(b" \t\r\n")
    if rest.startswith(b"null") and not rest[4:5].isalnum():
        return "ok", None, ""
    if rest.startswith(b"<<"):
        end = rest.find(b">>")
        if end == -1:
            return "invalid", None, "xref stream /DecodeParms is unterminated"
        params = rest[2:end]
    elif rest.startswith(b"["):
        end = rest.find(b"]")
        if end == -1:
            return (
                "invalid",
                None,
                "xref stream /DecodeParms array is unterminated",
            )
        inner = rest[1:end].strip()
        if not (inner.startswith(b"<<") and inner.endswith(b">>")):
            return (
                "unsupported",
                None,
                "xref stream /DecodeParms array does not contain one "
                "dictionary",
            )
        params = inner[2:-2]
    else:
        return (
            "unsupported",
            None,
            "xref stream /DecodeParms is indirect or not a dictionary",
        )

    for key in (b"Predictor", b"Columns", b"Colors", b"BitsPerComponent"):
        if b"/" + key in params and _direct_int(params, key) is None:
            name = key.decode("ascii")
            return (
                "unsupported",
                None,
                f"xref stream /DecodeParms /{name} is indirect or "
                "non-integer",
            )
    predictor = _direct_int(params, b"Predictor")
    if predictor is None or predictor == 1:
        return "ok", None, ""
    if predictor == 2:
        return (
            "unsupported",
            None,
            "TIFF predictor 2 is not supported for xref streams",
        )
    if predictor < 10 or predictor > 15:
        return (
            "unsupported",
            None,
            f"xref stream PNG predictor {predictor} is not supported",
        )
    colors = _direct_int(params, b"Colors")
    bits = _direct_int(params, b"BitsPerComponent")
    if colors not in (None, 1) or bits not in (None, 8):
        return (
            "unsupported",
            None,
            "PNG predictor requires /Colors 1 and /BitsPerComponent 8",
        )
    columns = _direct_int(params, b"Columns")
    if columns is None:
        columns = 1
    if columns < 1:
        return (
            "invalid",
            None,
            "xref stream /DecodeParms /Columns is not positive",
        )
    if columns > _MAX_XREF_STREAM_BYTES:
        return (
            "unsupported",
            None,
            "xref stream /DecodeParms /Columns exceeds the byte bound",
        )
    return "ok", _PngPredictor(columns), ""


def _apply_png_predictor(
    data: bytes, columns: int
) -> tuple[str, str, bytes]:
    """Reverse PNG row prediction, bounded by the decoded input size."""
    out = bytearray()
    previous = bytearray(columns)
    pos = 0
    while pos < len(data):
        if len(data) - pos < columns + 1:
            return "invalid", "PNG predictor row is truncated", b""
        filter_type = data[pos]
        row = bytearray(data[pos + 1 : pos + 1 + columns])
        pos += 1 + columns
        if filter_type == 1:
            for index in range(1, columns):
                row[index] = (row[index] + row[index - 1]) & 0xFF
        elif filter_type == 2:
            for index in range(columns):
                row[index] = (row[index] + previous[index]) & 0xFF
        elif filter_type == 3:
            for index in range(columns):
                left = row[index - 1] if index else 0
                row[index] = (
                    row[index] + ((left + previous[index]) >> 1)
                ) & 0xFF
        elif filter_type == 4:
            for index in range(columns):
                left = row[index - 1] if index else 0
                above = previous[index]
                upper_left = previous[index - 1] if index else 0
                estimate = left + above - upper_left
                distance_left = abs(estimate - left)
                distance_above = abs(estimate - above)
                distance_upper_left = abs(estimate - upper_left)
                if (
                    distance_left <= distance_above
                    and distance_left <= distance_upper_left
                ):
                    predicted = left
                elif distance_above <= distance_upper_left:
                    predicted = above
                else:
                    predicted = upper_left
                row[index] = (row[index] + predicted) & 0xFF
        elif filter_type != 0:
            return (
                "invalid",
                f"PNG predictor row has invalid filter type {filter_type}",
                b"",
            )
        out += row
        previous = row
    return "ok", "", bytes(out)


def _validate_xref_stream(
    handle, offset: int, file_size: int
) -> _XrefStreamVerdict:
    """Decode and validate one xref stream, bounded by explicit limits.

    The dictionary, stream boundaries, filter, entry layout, entry types and
    in-use object offsets are checked.  Type-2 entries are checked as
    references only; object-stream contents are never parsed here.
    """
    if not 0 < offset < file_size:
        return _XrefStreamVerdict(
            "invalid", f"/XRefStm offset {offset} lies outside the file"
        )

    handle.seek(offset)
    region = handle.read(_STREAM_DICT_BYTES)
    if _OBJ_RE.match(region) is None:
        return _XrefStreamVerdict(
            "invalid", f"offset {offset} is not an indirect object header"
        )
    stream_match = _STREAM_START_RE.search(region)
    if stream_match is None:
        return _XrefStreamVerdict(
            "invalid", f"xref stream object at {offset} has no stream keyword"
        )
    dict_text = region[: stream_match.start()]

    if re.search(rb"/Type[ \t]*/XRef\b", dict_text) is None:
        return _XrefStreamVerdict(
            "invalid", f"object at {offset} does not declare /Type /XRef"
        )

    if re.search(rb"/Size[ \t]+[0-9]+[ \t]+[0-9]+[ \t]+R", dict_text):
        return _XrefStreamVerdict(
            "unsupported", "xref stream /Size is an indirect reference"
        )
    size = _direct_int(dict_text, b"Size")
    if size is None:
        return _XrefStreamVerdict("invalid", "xref stream lacks a direct /Size")
    if size < 1:
        return _XrefStreamVerdict(
            "invalid", f"xref stream /Size {size} is not positive"
        )
    if size > _MAX_XREF_SIZE:
        return _XrefStreamVerdict(
            "unsupported",
            f"xref stream /Size {size} exceeds the {_MAX_XREF_SIZE} bound",
        )

    widths_match = re.search(rb"/W[ \t]*\[([^\]]{0,256})\]", dict_text)
    if widths_match is None:
        return _XrefStreamVerdict("invalid", "xref stream lacks a /W array")
    width_tokens = widths_match.group(1).split()
    if len(width_tokens) != 3:
        return _XrefStreamVerdict(
            "invalid", "/W must contain exactly 3 integers"
        )
    if any(not token.isdigit() for token in width_tokens):
        return _XrefStreamVerdict(
            "invalid", "/W values must be non-negative integers"
        )
    widths = tuple(int(token) for token in width_tokens)
    if sum(widths) == 0:
        return _XrefStreamVerdict("invalid", "/W defines zero-width entries")
    if any(width > _MAX_XREF_FIELD_WIDTH for width in widths):
        return _XrefStreamVerdict(
            "unsupported",
            f"/W field width exceeds the {_MAX_XREF_FIELD_WIDTH}-byte bound",
        )

    index_match = re.search(rb"/Index[ \t]*\[([^\]]{0,4096})\]", dict_text)
    if b"/Index" in dict_text and index_match is None:
        return _XrefStreamVerdict(
            "invalid", "xref stream /Index is not a bracket array"
        )
    default_index = index_match is None
    if index_match is None:
        pairs = [(0, size)]
    else:
        index_tokens = index_match.group(1).split()
        if not index_tokens or len(index_tokens) % 2:
            return _XrefStreamVerdict(
                "invalid", "/Index must contain start/count pairs"
            )
        if any(not token.isdigit() for token in index_tokens):
            return _XrefStreamVerdict(
                "invalid", "/Index values must be non-negative integers"
            )
        index_values = [int(token) for token in index_tokens]
        pairs = list(zip(index_values[0::2], index_values[1::2], strict=True))

    total_entries = sum(count for _start, count in pairs)
    if total_entries > _MAX_XREF_STREAM_ENTRIES:
        return _XrefStreamVerdict(
            "unsupported",
            f"/Index describes {total_entries} entries, above the "
            f"{_MAX_XREF_STREAM_ENTRIES}-entry bound",
        )
    covered: set[int] = set()
    for start, count in pairs:
        if start > size or start + count > size:
            return _XrefStreamVerdict(
                "invalid",
                f"/Index range {start}..{start + count - 1} exceeds /Size {size}",
            )
        for num in range(start, start + count):
            if num in covered:
                return _XrefStreamVerdict(
                    "invalid", f"/Index ranges overlap at object {num}"
                )
            covered.add(num)

    filter_match = re.search(
        rb"/Filter[ \t]*(\[[^\]]*\]|/[A-Za-z0-9]+)", dict_text
    )
    if b"/Filter" in dict_text and filter_match is None:
        return _XrefStreamVerdict(
            "invalid", "xref stream /Filter is malformed"
        )
    filters = (
        re.findall(rb"/([A-Za-z0-9]+)", filter_match.group(1))
        if filter_match is not None
        else []
    )
    if filter_match is not None and not filters:
        return _XrefStreamVerdict(
            "invalid", "xref stream /Filter array is empty"
        )
    parms_status, predictor, parms_detail = _parse_decode_parms(dict_text)
    if parms_status != "ok":
        return _XrefStreamVerdict(parms_status, parms_detail)
    if filters and filters != [b"FlateDecode"]:
        names = b", ".join(filters).decode("ascii", "replace")
        return _XrefStreamVerdict(
            "unsupported", f"unsupported xref stream filter chain: {names}"
        )

    if re.search(rb"/Length[ \t]+[0-9]+[ \t]+[0-9]+[ \t]+R", dict_text):
        return _XrefStreamVerdict(
            "unsupported", "xref stream /Length is an indirect reference"
        )
    length = _direct_int(dict_text, b"Length")
    if length is None:
        return _XrefStreamVerdict(
            "invalid", "xref stream lacks a direct /Length"
        )
    if length > _MAX_XREF_STREAM_BYTES:
        return _XrefStreamVerdict(
            "unsupported",
            f"stream /Length {length} exceeds the "
            f"{_MAX_XREF_STREAM_BYTES}-byte bound",
        )
    data_start = offset + stream_match.end()
    if data_start + length > file_size:
        return _XrefStreamVerdict(
            "invalid", "xref stream data extends past end of file"
        )
    handle.seek(data_start)
    payload = handle.read(length)
    if len(payload) != length:
        return _XrefStreamVerdict(
            "invalid", "xref stream data is truncated"
        )
    handle.seek(data_start + length)
    terminator = handle.read(_STREAM_TERMINATOR_BYTES)
    if re.match(rb"[ \t\r\n\x00]*endstream\b", terminator) is None:
        return _XrefStreamVerdict(
            "invalid", "xref stream is not terminated by endstream"
        )

    if filters:
        try:
            decompressor = zlib.decompressobj()
            decoded = decompressor.decompress(
                payload, _MAX_XREF_STREAM_BYTES + 1
            )
            if (
                len(decoded) > _MAX_XREF_STREAM_BYTES
                or decompressor.unconsumed_tail
            ):
                return _XrefStreamVerdict(
                    "unsupported",
                    "decompressed xref stream exceeds the "
                    f"{_MAX_XREF_STREAM_BYTES}-byte bound",
                )
            decoded += decompressor.flush()
        except zlib.error:
            return _XrefStreamVerdict(
                "invalid", "xref stream Flate data does not decompress"
            )
        if len(decoded) > _MAX_XREF_STREAM_BYTES:
            return _XrefStreamVerdict(
                "unsupported",
                "decompressed xref stream exceeds the "
                f"{_MAX_XREF_STREAM_BYTES}-byte bound",
            )
        if not decompressor.eof:
            return _XrefStreamVerdict(
                "invalid", "xref stream Flate data is truncated"
            )
        if decompressor.unused_data.strip(b" \t\r\n\x00"):
            return _XrefStreamVerdict(
                "invalid", "xref stream Flate data has trailing bytes"
            )
    else:
        decoded = payload

    if predictor is not None:
        if not filters:
            return _XrefStreamVerdict(
                "invalid",
                "xref stream declares a predictor without a filter",
            )
        predictor_status, predictor_detail, predicted = (
            _apply_png_predictor(decoded, predictor.columns)
        )
        if predictor_status != "ok":
            return _XrefStreamVerdict(predictor_status, predictor_detail)
        decoded = predicted

    entry_size = sum(widths)
    expected = total_entries * entry_size
    if len(decoded) != expected:
        return _XrefStreamVerdict(
            "invalid",
            f"decoded xref stream has {len(decoded)} bytes, expected "
            f"{expected} for {total_entries} entries",
        )

    entries: dict[int, tuple[int, int, int]] = {}
    cursor = 0
    for start, count in pairs:
        for num in range(start, start + count):
            fields = [0, 0, 0]
            for index, width in enumerate(widths):
                if width:
                    fields[index] = int.from_bytes(
                        decoded[cursor : cursor + width], "big"
                    )
                    cursor += width
            entry_type = fields[0] if widths[0] else 1
            if entry_type not in (0, 1, 2):
                return _XrefStreamVerdict(
                    "invalid",
                    f"invalid xref entry type {entry_type} for object {num}",
                )
            entries[num] = (entry_type, fields[1], fields[2])

    type0 = type1 = type2 = 0
    for num, (entry_type, field2, field3) in entries.items():
        if entry_type == 0:
            type0 += 1
            if field2 >= size:
                return _XrefStreamVerdict(
                    "invalid",
                    f"free entry {num} points past /Size at object {field2}",
                )
            if field3 > 65535:
                return _XrefStreamVerdict(
                    "invalid",
                    f"free entry {num} has generation {field3} above 65535",
                )
            if num == 0:
                if field3 != 65535:
                    return _XrefStreamVerdict(
                        "invalid",
                        "object 0 free entry must have generation 65535",
                    )
            elif field2 == num:
                return _XrefStreamVerdict(
                    "invalid", f"free entry {num} points to itself"
                )
        elif entry_type == 1:
            type1 += 1
            if not 0 < field2 < file_size:
                return _XrefStreamVerdict(
                    "invalid",
                    f"in-use entry {num} offset {field2} lies outside the file",
                )
            if field3 > 65535:
                return _XrefStreamVerdict(
                    "invalid",
                    f"in-use entry {num} has generation {field3} above 65535",
                )
            handle.seek(field2)
            header = handle.read(_MAX_OBJ_HEADER_BYTES)
            header_match = _OBJ_HEADER_RE.match(header)
            if header_match is None:
                return _XrefStreamVerdict(
                    "invalid",
                    f"in-use entry {num} offset {field2} is not an "
                    "indirect object header",
                )
            found_num = int(header_match.group(1))
            found_gen = int(header_match.group(2))
            if found_num != num:
                return _XrefStreamVerdict(
                    "invalid",
                    f"in-use entry {num} points at object {found_num} "
                    f"at offset {field2}",
                )
            if found_gen != field3:
                return _XrefStreamVerdict(
                    "invalid",
                    f"in-use entry {num} generation {field3} does not match "
                    f"header generation {found_gen}",
                )
        else:
            type2 += 1
            if not 0 < field2 < size:
                return _XrefStreamVerdict(
                    "invalid",
                    f"type-2 entry {num} object-stream number {field2} "
                    f"is outside /Size {size}",
                )
            if field2 == num:
                return _XrefStreamVerdict(
                    "invalid", f"type-2 entry {num} references itself"
                )
            if field3 > _MAX_OBJ_STREAM_INDEX:
                return _XrefStreamVerdict(
                    "invalid", f"type-2 entry {num} index {field3} is out of range"
                )
            referenced = entries.get(field2)
            if referenced is not None and referenced[0] != 1:
                return _XrefStreamVerdict(
                    "invalid",
                    f"type-2 entry {num} references object {field2}, which "
                    "is not in use in this section",
                )
            if referenced is not None and referenced[2] != 0:
                return _XrefStreamVerdict(
                    "invalid",
                    f"type-2 entry {num} references object stream {field2} "
                    "with a non-zero generation",
                )

    if default_index:
        index_note = f"default /Index [0 {size}]"
    else:
        index_note = "declared /Index [" + " ".join(
            str(value) for pair in pairs for value in pair
        ) + "]"
        if len(index_note) > 200:
            index_note = "declared /Index ranges"
    detail = (
        f"decoded {total_entries} entries ({type1} in-use offsets verified, "
        f"{type2} object-stream reference(s) range-checked only, "
        f"{type0} free entries field-checked); {index_note}"
    )
    return _XrefStreamVerdict("ok", detail, _parse_prev(dict_text))


def _xref_section_prev(
    handle, offset: int, file_size: int
) -> tuple[str | None, int | None]:
    """Resolve one ``/Prev`` target to a section kind and its own ``/Prev``."""
    if not 0 < offset < file_size:
        return None, None
    handle.seek(offset)
    window = handle.read(_PREV_SECTION_WINDOW)
    full_window = len(window) == _PREV_SECTION_WINDOW
    if window.startswith(b"xref"):
        trailer_pos = window.find(b"trailer")
        if trailer_pos == -1:
            return ("unsupported", None) if full_window else (None, None)
        startxref_pos = window.find(b"startxref", trailer_pos)
        if startxref_pos == -1 and full_window:
            return "unsupported", None
        end = (
            startxref_pos
            if startxref_pos != -1
            else min(len(window), trailer_pos + 4096)
        )
        return "classic", _parse_prev(window[trailer_pos:end])
    if _OBJ_RE.match(window) is None:
        return None, None
    stream_match = _STREAM_START_RE.search(window)
    if stream_match is None:
        return ("unsupported", None) if full_window else (None, None)
    dict_text = window[: stream_match.start()]
    if re.search(rb"/Type[ \t]*/XRef\b", dict_text) is None:
        return None, None
    return "stream", _parse_prev(dict_text)


def _check_prev_chain(
    handle,
    first_prev: int | None,
    latest_offset: int,
    file_size: int,
    checks: list[CheckOutcome],
    unsupported: list[str],
) -> None:
    """Walk the bounded ``/Prev`` chain, rejecting broken links and cycles."""
    if first_prev is None:
        return
    seen = {latest_offset}
    offset: int | None = first_prev
    depth = 0
    while offset is not None:
        if offset in seen:
            checks.append(
                CheckOutcome(
                    "xref_prev_chain",
                    False,
                    f"/Prev chain cycles back to offset {offset}",
                )
            )
            return
        if depth >= _MAX_PREV_DEPTH:
            unsupported.append(
                f"/Prev chain exceeds the {_MAX_PREV_DEPTH}-section "
                "validation bound"
            )
            return
        if not 0 < offset < file_size:
            checks.append(
                CheckOutcome(
                    "xref_prev_chain",
                    False,
                    f"/Prev offset {offset} lies outside the file",
                )
            )
            return
        seen.add(offset)
        kind, prev = _xref_section_prev(handle, offset, file_size)
        if kind == "unsupported":
            unsupported.append(
                f"/Prev offset {offset} could not be resolved within the "
                f"{_PREV_SECTION_WINDOW}-byte bound"
            )
            return
        if kind is None:
            checks.append(
                CheckOutcome(
                    "xref_prev_chain",
                    False,
                    f"/Prev offset {offset} does not resolve to a "
                    "cross-reference section",
                )
            )
            return
        depth += 1
        offset = prev
    checks.append(
        CheckOutcome(
            "xref_prev_chain",
            True,
            f"{depth} previous cross-reference section(s) resolved; no cycles",
        )
    )


def _stream_dict_checks(
    handle,
    xref_offset: int,
    checks: list[CheckOutcome],
    root_obj: list[int | None],
    *,
    file_size: int,
    unsupported: list[str],
) -> int | None:
    """Validate a cross-reference *stream* object's dict and entries."""
    handle.seek(xref_offset)
    region = handle.read(_STREAM_DICT_BYTES + 64)
    obj_match = _OBJ_RE.match(region)
    if obj_match is None:
        checks.append(
            CheckOutcome(
                "trailer_structure",
                False,
                "startxref does not resolve to an xref stream object header",
            )
        )
        return None
    dict_text = region[obj_match.end() :]
    has_size = re.search(rb"/Size[ \t]+[0-9]+", dict_text) is not None
    if not has_size:
        checks.append(
            CheckOutcome(
                "trailer_structure",
                False,
                "cross-reference stream dict lacks /Size",
            )
        )
        return None
    root = re.search(rb"/Root[ \t]+([0-9]+)[ \t]+[0-9]+[ \t]+R", dict_text)
    if root:
        root_obj[0] = int(root.group(1))
    checks.append(
        CheckOutcome(
            "trailer_structure",
            True,
            "cross-reference stream declares /Size"
            + (" and /Root" if root else "; /Root is indirect or absent"),
        )
    )
    if b"/Encrypt" in dict_text:
        checks.append(
            CheckOutcome(
                ENCRYPTION_DECLARED_CHECK,
                True,
                _ENCRYPTION_EVIDENCE,
            )
        )
    verdict = _validate_xref_stream(handle, xref_offset, file_size)
    if verdict.status == "ok":
        checks.append(CheckOutcome("xref_entries", True, verdict.detail))
    elif verdict.status == "invalid":
        checks.append(CheckOutcome("xref_entries", False, verdict.detail))
    else:
        unsupported.append(verdict.detail)
    return verdict.prev


def _classic_trailer_checks(
    tail: bytes,
    startxref_pos: int,
    checks: list[CheckOutcome],
    root_obj: list[int | None],
) -> None:
    """Validate the classic ``trailer`` dict preceding the last startxref."""
    trailer_pos = tail.rfind(b"trailer", 0, startxref_pos)
    if trailer_pos == -1:
        return  # no classic trailer; the stream-dict path covers PDF 1.5+
    dict_text = tail[trailer_pos + len(b"trailer") : startxref_pos][:4096]
    has_size = re.search(rb"/Size[ \t]+([0-9]+)", dict_text) is not None
    root = re.search(rb"/Root[ \t]+([0-9]+)[ \t]+[0-9]+[ \t]+R", dict_text)
    if not has_size and not root:
        checks.append(
            CheckOutcome(
                "trailer_structure",
                False,
                "trailer declares neither /Size nor /Root",
            )
        )
        return
    missing = []
    if not has_size:
        missing.append("/Size")
    if not root:
        missing.append("/Root")
    if missing:
        checks.append(
            CheckOutcome(
                "trailer_structure",
                False,
                "trailer missing " + ", ".join(missing),
            )
        )
        return
    if root:
        root_obj[0] = int(root.group(1))
    checks.append(
        CheckOutcome(
            "trailer_structure",
            True,
            "trailer declares /Size and /Root",
        )
    )
    if b"/Encrypt" in dict_text:
        checks.append(
            CheckOutcome(
                ENCRYPTION_DECLARED_CHECK,
                True,
                _ENCRYPTION_EVIDENCE,
            )
        )


def _declared_xref_stream(tail: bytes, startxref_pos: int) -> int | None:
    """The /XRefStm offset in the latest trailer, if one is declared."""
    trailer_pos = tail.rfind(b"trailer", 0, startxref_pos)
    if trailer_pos == -1:
        return None
    region = tail[trailer_pos:startxref_pos]
    match = re.search(rb"/XRefStm[ \t\r\n]+([0-9]+)", region)
    if match is None:
        return None
    return int(match.group(1))


def _declared_prev(tail: bytes, startxref_pos: int) -> int | None:
    """The /Prev offset in the latest classic trailer, if declared."""
    trailer_pos = tail.rfind(b"trailer", 0, startxref_pos)
    if trailer_pos == -1:
        return None
    return _parse_prev(tail[trailer_pos:startxref_pos])


def validate_pdf(path: Path) -> StructuralValidationResult:
    """Run bounded structural checks against a PDF file.

    Never raises for file-content problems; internal errors surface as an
    INDETERMINATE result (a parser exception is never a successful pass).
    """
    checks: list[CheckOutcome] = []
    root_obj: list[int | None] = [None]
    unsupported: list[str] = []
    file_size = 0
    tail_start = 0

    try:
        with open(path, "rb") as handle:
            handle.seek(0, 2)
            file_size = handle.tell()

            if file_size == 0:
                checks.append(CheckOutcome("pdf_header", False, "file is empty"))
                return StructuralValidationResult(
                    file_type="pdf",
                    status=StructuralStatus.INVALID,
                    validator=_validator_id(),
                    checks=tuple(checks),
                )

            handle.seek(0)
            head = handle.read(ANALYSIS_WINDOW)
            tail_start = max(0, file_size - _TAIL_WINDOW)
            handle.seek(tail_start)
            tail = handle.read()

            # -- pdf_header ------------------------------------------------
            header_match = _HEADER_RE.search(head[:_HEADER_SEARCH_BYTES])
            if header_match is None:
                checks.append(
                    CheckOutcome("pdf_header", False, "no %PDF- header with a version")
                )
            elif header_match.start() == 0:
                checks.append(
                    CheckOutcome(
                        "pdf_header",
                        True,
                        "header at offset 0, version "
                        + header_match.group(1).decode("ascii", "replace"),
                    )
                )
            else:
                checks.append(
                    CheckOutcome(
                        "pdf_header",
                        True,
                        f"header at offset {header_match.start()} after a junk "
                        "prefix, version "
                        + header_match.group(1).decode("ascii", "replace"),
                    )
                )

            # -- eof_marker --------------------------------------------------
            eof_count = tail.count(b"%%EOF")
            if eof_count == 0:
                checks.append(
                    CheckOutcome(
                        "eof_marker",
                        False,
                        "no %%EOF marker in the trailing part of the file",
                    )
                )
            else:
                ends_clean = tail.rstrip(b" \t\r\n\x00").endswith(b"%%EOF")
                checks.append(
                    CheckOutcome(
                        "eof_marker",
                        True,
                        f"{eof_count} %%EOF marker(s), document ends with an %%EOF "
                        + ("marker" if ends_clean else "followed by trailing data"),
                    )
                )

            # -- startxref / xref / trailer ----------------------------------
            startxref_matches = list(_STARTXREF_RE.finditer(tail))
            if not startxref_matches:
                checks.append(
                    CheckOutcome(
                        "startxref_resolves",
                        False,
                        "no startxref in the trailing part of the file",
                    )
                )
                checks.append(
                    CheckOutcome(
                        "xref_wellformed",
                        False,
                        "no startxref, so no cross-reference section to validate",
                    )
                )
                checks.append(
                    CheckOutcome(
                        "trailer_structure",
                        False,
                        "no startxref, so no trailer or stream dict to validate",
                    )
                )
            else:
                last = startxref_matches[-1]
                xref_offset = int(last.group(1))
                if xref_offset >= file_size:
                    checks.append(
                        CheckOutcome(
                            "startxref_resolves",
                            False,
                            f"startxref offset {xref_offset} lies past EOF "
                            f"(file size {file_size})",
                        )
                    )
                else:
                    handle.seek(xref_offset)
                    resolved = handle.read(64)
                    if _OBJ_RE.match(resolved):
                        checks.append(
                            CheckOutcome(
                                "startxref_resolves",
                                True,
                                f"points at a cross-reference stream object at "
                                f"offset {xref_offset}",
                            )
                        )
                        prev = _stream_dict_checks(
                            handle,
                            xref_offset,
                            checks,
                            root_obj,
                            file_size=file_size,
                            unsupported=unsupported,
                        )
                        _check_prev_chain(
                            handle,
                            prev,
                            xref_offset,
                            file_size,
                            checks,
                            unsupported,
                        )
                    elif resolved.startswith(b"xref"):
                        checks.append(
                            CheckOutcome(
                                "startxref_resolves",
                                True,
                                f"points at a classic xref section at offset {xref_offset}",
                            )
                        )
                        prev = _declared_prev(tail, last.start())
                        _validate_classic_xref(
                            handle,
                            xref_offset,
                            checks,
                            file_size=file_size,
                            xref_stm=_declared_xref_stream(
                                tail, last.start()
                            ),
                            unsupported=unsupported,
                        )
                        _classic_trailer_checks(tail, last.start(), checks, root_obj)
                        _check_prev_chain(
                            handle,
                            prev,
                            xref_offset,
                            file_size,
                            checks,
                            unsupported,
                        )
                    else:
                        checks.append(
                            CheckOutcome(
                                "startxref_resolves",
                                False,
                                f"startxref offset {xref_offset} does not resolve "
                                "to a cross-reference structure",
                            )
                        )

            # An incremental update may inherit /Encrypt from an earlier
            # trailer instead of repeating it in the latest one. The tail
            # window holds every trailer of a bounded file, so one bounded
            # token search closes that gap without guessing at encryption.
            if not any(c.name == ENCRYPTION_DECLARED_CHECK for c in checks):
                if re.search(rb"/Encrypt\b", tail) is not None:
                    checks.append(
                        CheckOutcome(
                            ENCRYPTION_DECLARED_CHECK,
                            True,
                            _ENCRYPTION_EVIDENCE,
                        )
                    )

            # -- catalog_object ------------------------------------------------
            covered = _covered_fully(len(head), tail_start, file_size)
            root = root_obj[0]
            catalog_check_run = False
            if root is not None:
                pattern = re.compile(
                    rb"(?<![0-9])" + str(root).encode() + rb"[ \t]+[0-9]+[ \t]+obj\b"
                )
                found = pattern.search(head) is not None or pattern.search(tail) is not None
                catalog_check_run = True
                if found:
                    checks.append(
                        CheckOutcome(
                            "catalog_object", True, f"root object {root} is present"
                        )
                    )
                elif covered:
                    checks.append(
                        CheckOutcome(
                            "catalog_object",
                            False,
                            f"trailer /Root points at object {root}, which is not "
                            "present in the file",
                        )
                    )
                # else: root object outside the bounded windows -> check not
                # run; the run is reported as partial below.

            # -- status triangulation --------------------------------------------
            failed = [c for c in checks if not c.passed]
            if failed:
                status = StructuralStatus.INVALID
            elif unsupported:
                return StructuralValidationResult(
                    file_type="pdf",
                    status=StructuralStatus.INDETERMINATE,
                    validator=_validator_id(),
                    complete=False,
                    reason="; ".join(unsupported)[:MAX_EVIDENCE_LENGTH],
                    checks=tuple(checks),
                )
            elif not covered and catalog_check_run:
                return StructuralValidationResult(
                    file_type="pdf",
                    status=StructuralStatus.INDETERMINATE,
                    validator=_validator_id(),
                    complete=False,
                    reason="validation did not cover the whole file: the catalog "
                    "object lies beyond the bounded analysis windows",
                    checks=tuple(checks),
                )
            elif not covered:
                return StructuralValidationResult(
                    file_type="pdf",
                    status=StructuralStatus.INDETERMINATE,
                    validator=_validator_id(),
                    complete=False,
                    reason="validation inspected head and tail windows only; the "
                    "file is larger than the bounded coverage",
                    checks=tuple(checks),
                )
            else:
                status = StructuralStatus.VALIDATED
            return StructuralValidationResult(
                file_type="pdf",
                status=status,
                validator=_validator_id(),
                checks=tuple(checks),
            )
    except Exception as exc:  # noqa: BLE001 - honest boundary, never a pass
        return StructuralValidationResult(
            file_type="pdf",
            status=StructuralStatus.INDETERMINATE,
            validator=_validator_id(),
            complete=False,
            reason=f"structural validation could not complete: {type(exc).__name__}",
            checks=tuple(checks),
        )


def _validator_id() -> str:
    return f"{VALIDATOR_NAME}_v{VALIDATOR_VERSION}"
