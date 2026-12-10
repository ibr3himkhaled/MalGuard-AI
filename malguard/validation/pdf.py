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
  (PDF 1.5+) are both supported; free-list-head validation applies only
  where the format requires it (a subsection starting at object 0), so
  incremental updates (multiple ``startxref`` sections) are handled by
  validating the last one without rejecting legitimate mid-file subsections;
* a bounded run that cannot see enough of the file reports a partial
  (``complete=False``) run instead of guessing;
* structural validity is not a benignness statement, and an internal error
  becomes ``INDETERMINATE``, never a quiet pass.
"""

from __future__ import annotations

import re
from pathlib import Path

from malguard.ml.document_features import ANALYSIS_WINDOW
from malguard.validation.result import (
    CheckOutcome,
    StructuralStatus,
    StructuralValidationResult,
)

VALIDATOR_NAME = "pdf_structural"
VALIDATOR_VERSION = "1"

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

_HEADER_RE = re.compile(rb"%PDF-(\d+\.\d+)")
_STARTXREF_RE = re.compile(rb"startxref[ \t\r\n]+([0-9]+)")
_SUBSECTION_RE = re.compile(rb"([0-9]+)[ \t]+([0-9]+)[ \t]*\r?\n")
_ENTRY_RE = re.compile(rb"([0-9]{10}) ([0-9]{5}) ([fn])(\r\n| \n|\n|\r)")
_OBJ_RE = re.compile(rb"([0-9]+)[ \t]+[0-9]+[ \t]+obj\b")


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
    xref_stm: int | None = None,
) -> None:
    """Validate a classic ``xref`` table at ``xref_offset``. Bounded.

    ``xref_stm`` is a declared ``/XRefStm`` offset from the latest trailer.
    Hybrid-reference files keep a classic section (often ``0 0``) and defer
    the entries to an xref stream; that stream is verified here.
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
        verified = _xref_stream_wellformed(handle, xref_stm)
        checks.append(
            CheckOutcome(
                "xref_stream",
                verified,
                (
                    f"hybrid-reference section defers to a well-formed xref "
                    f"stream at offset {xref_stm}"
                    if verified
                    else f"/XRefStm offset {xref_stm} does not resolve to an "
                    "xref stream object with /Type/XRef and /Size"
                ),
            )
        )
        if not verified:
            checks.append(
                CheckOutcome(
                    "xref_wellformed",
                    False,
                    f"declared /XRefStm offset {xref_stm} is not a usable "
                    "cross-reference stream",
                )
            )
            return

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


def _xref_stream_wellformed(handle, offset: int) -> bool:
    """Whether ``offset`` is an xref stream object with the required dict."""
    handle.seek(offset)
    region = handle.read(_STREAM_DICT_BYTES)
    if _OBJ_RE.match(region) is None:
        return False
    return (
        re.search(rb"/Type[ \t]*/XRef\b", region) is not None
        and re.search(rb"/Size[ \t]+[0-9]+", region) is not None
        # PDF's stream keyword carries no leading slash; reject ``endstream``.
        and re.search(rb"(?<!end)stream\b", region) is not None
    )


def _stream_dict_checks(
    handle,
    xref_offset: int,
    checks: list[CheckOutcome],
    root_obj: list[int | None],
) -> None:
    """Validate a cross-reference *stream* object's dict (PDF 1.5+ form)."""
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
        return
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
        return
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
                "encryption_declared",
                True,
                "document declares /Encrypt; content access requires credentials",
            )
        )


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
                "encryption_declared",
                True,
                "document declares /Encrypt; content access requires credentials",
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
    value = int(match.group(1))
    return value if value > 0 else None


def validate_pdf(path: Path) -> StructuralValidationResult:
    """Run bounded structural checks against a PDF file.

    Never raises for file-content problems; internal errors surface as an
    INDETERMINATE result (a parser exception is never a successful pass).
    """
    checks: list[CheckOutcome] = []
    root_obj: list[int | None] = [None]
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
                        _stream_dict_checks(handle, xref_offset, checks, root_obj)
                    elif resolved.startswith(b"xref"):
                        checks.append(
                            CheckOutcome(
                                "startxref_resolves",
                                True,
                                f"points at a classic xref section at offset {xref_offset}",
                            )
                        )
                        _validate_classic_xref(
                            handle,
                            xref_offset,
                            checks,
                            xref_stm=_declared_xref_stream(
                                tail, last.start()
                            ),
                        )
                        _classic_trailer_checks(tail, last.start(), checks, root_obj)
                    else:
                        checks.append(
                            CheckOutcome(
                                "startxref_resolves",
                                False,
                                f"startxref offset {xref_offset} does not resolve "
                                "to a cross-reference structure",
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
