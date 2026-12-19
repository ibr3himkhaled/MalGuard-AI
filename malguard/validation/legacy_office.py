"""Bounded structural validation for legacy OLE Office files (M10).

The validator reuses the analyzer's bounded compound-file inventory
(:func:`malguard.analyzers.legacy_office.package.inspect_cfb_file`) and the
PowerPoint record walker the feature extractor already uses. Nothing is
executed, rendered or converted; every count comes from the directory or a
capped read.

Honesty rules:

* a file that does not start with the OLE compound-file signature is
  ``INVALID`` -- the failed check demonstrates it;
* a directory that cannot be walked is ``INDETERMINATE``: the container is not
  demonstrated invalid, its inventory is simply unverified;
* a legacy family that cannot be resolved, or whose directory markers conflict,
  is ``INDETERMINATE``;
* only a PowerPoint file with a readable Document stream is walked for record
  headers. A non-empty stream with zero readable headers is ``INVALID``; a
  stream body left unread (truncated or bounded) is ``INDETERMINATE``;
* a Word file is validated from its FIB and piece table, not from the CFB
  header: the WordDocument stream must carry the FIB magic, the selected
  ``0Table``/``1Table`` stream must be readable, the FIB's variable arrays must
  fit, and the CLX range the FIB declares must lie inside that table stream and
  parse. A Word 6/95 or otherwise pre-97 FIB is ``INDETERMINATE`` because this
  validator only knows the Word 97+ layout;
* record length anomalies and suspicious record types are recorded as passing
  observations beside the header count. They are not structural defects and
  never a verdict.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from malguard.analyzers.legacy_office.package import inspect_cfb_file
from malguard.ml.powerpoint_features import (
    ANALYSIS_WINDOW,
    _cfb_directory,
    _ppt_record_walk,
    _read_cfb_stream,
)
from malguard.validation.result import (
    CheckOutcome,
    StructuralStatus,
    StructuralValidationResult,
)

VALIDATOR_NAME = "legacy_office_structural"
VALIDATOR_VERSION = "1"

_PPT_DOCUMENT_STREAM = "powerpoint document"
_WORD_DOCUMENT_STREAM = "worddocument"
#: Word FIB magic (``wIdent``) and the ``fWhichTblStm`` bit of ``FibBase.flags``.
_WORD_FIB_MAGIC = 0xA5EC
_WORD_TABLE_STREAM_FLAG = 0x0200
#: First nFib this validator knows: Word 97. Earlier writers use a different
#: FIB layout, which is reported as unverified rather than guessed at.
_WORD_97_NFIB = 0x00C1
#: Index of the ``fcClx``/``lcbClx`` pair in ``FibRgFcLcb97``.
_WORD_CLX_PAIR = 33


def _validator_id() -> str:
    return f"{VALIDATOR_NAME}_v{VALIDATOR_VERSION}"


def _indeterminate(
    reason: str, checks: list[CheckOutcome], *, complete: bool = False
) -> StructuralValidationResult:
    return StructuralValidationResult(
        file_type="legacy_office",
        status=StructuralStatus.INDETERMINATE,
        validator=_validator_id(),
        complete=complete,
        reason=reason,
        checks=tuple(checks),
    )


def _validate_powerpoint_records(
    window: bytes, checks: list[CheckOutcome]
) -> StructuralValidationResult:
    directory = _cfb_directory(window)
    if directory is None:
        return _indeterminate(
            "the compound-file directory could not be re-walked for the "
            "PowerPoint Document stream; its record structure is unverified",
            checks,
        )
    streams, _storages, _starts, sizes, _types = directory
    if _PPT_DOCUMENT_STREAM not in streams:
        checks.append(
            CheckOutcome(
                "powerpoint_document",
                False,
                "the directory declares a PowerPoint family but has no "
                "PowerPoint Document stream",
            )
        )
        return StructuralValidationResult(
            file_type="legacy_office",
            status=StructuralStatus.INVALID,
            validator=_validator_id(),
            checks=tuple(checks),
        )

    expected = sizes[streams.index(_PPT_DOCUMENT_STREAM)]
    body = _read_cfb_stream(window, directory, _PPT_DOCUMENT_STREAM)
    if not body:
        if expected > 0:
            return _indeterminate(
                "the PowerPoint Document stream body could not be read; its "
                "record structure is unverified",
                checks,
            )
        checks.append(
            CheckOutcome(
                "powerpoint_document",
                False,
                "the PowerPoint Document stream is empty",
            )
        )
        return StructuralValidationResult(
            file_type="legacy_office",
            status=StructuralStatus.INVALID,
            validator=_validator_id(),
            checks=tuple(checks),
        )
    if expected > len(body):
        return _indeterminate(
            "the PowerPoint Document stream was not read in full "
            f"({len(body)} of {expected} byte(s) read); its record structure is "
            "only partially verified",
            checks,
        )
    checks.append(
        CheckOutcome(
            "powerpoint_document",
            True,
            f"{len(body)} byte(s) read from the PowerPoint Document stream",
        )
    )

    records, anomalies, suspicious = _ppt_record_walk(body)
    if records == 0:
        checks.append(
            CheckOutcome(
                "record_headers",
                False,
                "the non-empty PowerPoint Document stream carries no readable "
                "record header",
            )
        )
        return StructuralValidationResult(
            file_type="legacy_office",
            status=StructuralStatus.INVALID,
            validator=_validator_id(),
            checks=tuple(checks),
        )
    checks.append(
        CheckOutcome(
            "record_headers",
            True,
            f"{records} record header(s) walked; {anomalies} length "
            f"anomalies and {suspicious} suspicious type hit(s) recorded, "
            "not interpreted",
        )
    )
    return StructuralValidationResult(
        file_type="legacy_office",
        status=StructuralStatus.VALIDATED,
        validator=_validator_id(),
        checks=tuple(checks),
    )


def _invalid(
    check: CheckOutcome, checks: list[CheckOutcome]
) -> StructuralValidationResult:
    checks.append(check)
    return StructuralValidationResult(
        file_type="legacy_office",
        status=StructuralStatus.INVALID,
        validator=_validator_id(),
        checks=tuple(checks),
    )


def _word_clx_check(data: bytes) -> tuple[bool, str]:
    """Whether a bounded CLX parses as ``Prc* Pcdt`` (MS-DOC piece table)."""
    index = 0
    while index < len(data) and data[index] == 0x01:  # Prc
        if index + 3 > len(data):
            return False, "a Prc header is truncated"
        length = int.from_bytes(data[index + 1 : index + 3], "little")
        index += 3 + length
        if index > len(data):
            return False, "a Prc body extends past the declared CLX"
    if index >= len(data):
        return False, "the CLX ends without a Pcdt"
    if data[index] != 0x02:
        return False, f"unexpected CLX token 0x{data[index]:02x}"
    if index + 5 > len(data):
        return False, "the Pcdt length is truncated"
    length = int.from_bytes(data[index + 1 : index + 5], "little")
    if index + 5 + length > len(data):
        return False, "the Pcdt body extends past the declared CLX"
    if length < 4 or (length - 4) % 12 != 0:
        return False, "the Pcdt length is not a whole PlcPcd"
    return True, f"{(length - 4) // 12} piece(s)"


#: The workbook stream's name by BIFF generation: ``Workbook`` from BIFF8 on,
#: ``Book`` in Excel 95 and earlier. Either name identifies the same structure.
#: The directory reader lowercases names, as it does for the other families.
_EXCEL_WORKBOOK_STREAMS: tuple[str, ...] = ("workbook", "book")


def _validate_excel_workbook(
    window: bytes, checks: list[CheckOutcome]
) -> StructuralValidationResult:
    """Check the workbook stream the same way Word and PowerPoint are checked.

    Word and PowerPoint have always required their document stream to exist and
    carry content, so a hollow stub reads invalid. Excel had no equivalent
    check: the subtype resolved from the directory alone and the file was
    stamped validated, which made the same emptiness that fails Word pass
    Excel. A workbook stream that is absent, empty or unreadable is invalid
    here for exactly the same reason.
    """
    directory = _cfb_directory(window)
    if directory is None:
        return _indeterminate(
            "the compound-file directory could not be re-walked for the "
            "workbook stream; its record structure is unverified",
            checks,
        )
    streams, _storages, _starts, sizes, _types = directory
    name = next(
        (candidate for candidate in _EXCEL_WORKBOOK_STREAMS if candidate in streams),
        None,
    )
    if name is None:
        return _invalid(
            CheckOutcome(
                "excel_workbook",
                False,
                "the directory declares an Excel family but has no Workbook or "
                "Book stream",
            ),
            checks,
        )

    expected = sizes[streams.index(name)]
    body = _read_cfb_stream(window, directory, name)
    if not body:
        if expected > 0:
            return _indeterminate(
                "the workbook stream body could not be read; its record "
                "structure is unverified",
                checks,
            )
        return _invalid(
            CheckOutcome("excel_workbook", False, f"the {name} stream is empty"),
            checks,
        )
    if expected > len(body):
        return _indeterminate(
            f"the {name} stream was not read in full "
            f"({len(body)} of {expected} byte(s) read); its record structure is "
            "only partially verified",
            checks,
        )
    checks.append(
        CheckOutcome(
            "excel_workbook",
            True,
            f"{len(body)} byte(s) read from the {name} stream",
        )
    )
    return StructuralValidationResult(
        file_type="legacy_office",
        status=StructuralStatus.VALIDATED,
        validator=_validator_id(),
        checks=tuple(checks),
    )


def _validate_word_structure(
    window: bytes, checks: list[CheckOutcome]
) -> StructuralValidationResult:
    directory = _cfb_directory(window)
    if directory is None:
        return _indeterminate(
            "the compound-file directory could not be re-walked for the "
            "WordDocument stream; its FIB and piece table are unverified",
            checks,
        )
    streams, _storages, _starts, sizes, _types = directory
    if _WORD_DOCUMENT_STREAM not in streams:
        return _invalid(
            CheckOutcome(
                "word_document",
                False,
                "the directory declares a Word family but has no WordDocument "
                "stream",
            ),
            checks,
        )

    expected = sizes[streams.index(_WORD_DOCUMENT_STREAM)]
    body = _read_cfb_stream(window, directory, _WORD_DOCUMENT_STREAM, cap=len(window))
    if not body:
        if expected > 0:
            return _indeterminate(
                "the WordDocument stream body could not be read; its FIB is "
                "unverified",
                checks,
            )
        return _invalid(
            CheckOutcome("word_document", False, "the WordDocument stream is empty"),
            checks,
        )
    if expected > len(body):
        return _indeterminate(
            "the WordDocument stream was not read in full "
            f"({len(body)} of {expected} byte(s) read); its FIB is only "
            "partially verified",
            checks,
        )
    checks.append(
        CheckOutcome(
            "word_document",
            True,
            f"{len(body)} byte(s) read from the WordDocument stream",
        )
    )

    if len(body) < 34:
        return _invalid(
            CheckOutcome(
                "word_fib",
                False,
                "the WordDocument stream is too short to hold a FIB and its "
                "array counts",
            ),
            checks,
        )
    w_ident = int.from_bytes(body[0:2], "little")
    n_fib = int.from_bytes(body[2:4], "little")
    if w_ident != _WORD_FIB_MAGIC:
        return _invalid(
            CheckOutcome(
                "word_fib",
                False,
                f"wIdent is 0x{w_ident:04x}, not the Word FIB magic "
                f"0x{_WORD_FIB_MAGIC:04x}",
            ),
            checks,
        )
    checks.append(
        CheckOutcome(
            "word_fib", True, f"FIB magic present; nFib 0x{n_fib:04x}"
        )
    )
    if n_fib < _WORD_97_NFIB:
        return _indeterminate(
            "the WordDocument stream uses a pre-97 FIB layout "
            f"(nFib 0x{n_fib:04x}); this validator only knows Word 97+",
            checks,
        )

    position = 32
    csw = int.from_bytes(body[position : position + 2], "little")
    position += 2
    if position + csw * 2 > len(body):
        return _invalid(
            CheckOutcome("word_fib_arrays", False, "the FIB csw array is truncated"),
            checks,
        )
    position += csw * 2
    cslw = int.from_bytes(body[position : position + 2], "little")
    position += 2
    if position + cslw * 4 > len(body):
        return _invalid(
            CheckOutcome("word_fib_arrays", False, "the FIB cslw array is truncated"),
            checks,
        )
    position += cslw * 4
    cb = int.from_bytes(body[position : position + 2], "little")
    position += 2
    if position + cb * 8 > len(body):
        return _invalid(
            CheckOutcome(
                "word_fib_arrays",
                False,
                "the FIB rgFcLcb pair array extends past the WordDocument stream",
            ),
            checks,
        )
    checks.append(
        CheckOutcome(
            "word_fib_arrays",
            True,
            f"csw={csw}, cslw={cslw}, cbRgFcLcb={cb}",
        )
    )

    fc_min = int.from_bytes(body[24:28], "little")
    fc_mac = int.from_bytes(body[28:32], "little")
    if not (fc_min <= fc_mac <= len(body)):
        return _invalid(
            CheckOutcome(
                "word_text_range",
                False,
                f"the FIB text range 0x{fc_min:x}-0x{fc_mac:x} lies outside the "
                f"{len(body)}-byte WordDocument stream",
            ),
            checks,
        )
    checks.append(
        CheckOutcome(
            "word_text_range", True, f"text range 0x{fc_min:x}-0x{fc_mac:x}"
        )
    )

    if cb <= _WORD_CLX_PAIR:
        return _invalid(
            CheckOutcome(
                "word_clx",
                False,
                f"the FIB declares {cb} fc/lcb pair(s), so it has no CLX slot",
            ),
            checks,
        )

    table_flag = int.from_bytes(body[10:12], "little") & _WORD_TABLE_STREAM_FLAG
    table_name = "1table" if table_flag else "0table"
    if table_name not in streams:
        return _invalid(
            CheckOutcome(
                "word_table_stream",
                False,
                f"the FIB selects the {table_name} stream, but the directory has "
                "no such stream",
            ),
            checks,
        )
    table_expected = sizes[streams.index(table_name)]
    table = _read_cfb_stream(window, directory, table_name, cap=len(window))
    if not table:
        if table_expected > 0:
            return _indeterminate(
                f"the {table_name} stream body could not be read; the piece "
                "table is unverified",
                checks,
            )
        return _invalid(
            CheckOutcome(
                "word_table_stream", False, f"the {table_name} stream is empty"
            ),
            checks,
        )
    if table_expected > len(table):
        return _indeterminate(
            f"the {table_name} stream was not read in full "
            f"({len(table)} of {table_expected} byte(s) read); the piece table "
            "is only partially verified",
            checks,
        )
    checks.append(
        CheckOutcome(
            "word_table_stream",
            True,
            f"{len(table)} byte(s) read from the {table_name} stream",
        )
    )

    pair = position + _WORD_CLX_PAIR * 8
    fc_clx = int.from_bytes(body[pair : pair + 4], "little")
    lcb_clx = int.from_bytes(body[pair + 4 : pair + 8], "little")
    if lcb_clx == 0:
        checks.append(
            CheckOutcome(
                "word_clx",
                True,
                "the FIB declares no CLX; no piece table to verify",
            )
        )
        return StructuralValidationResult(
            file_type="legacy_office",
            status=StructuralStatus.VALIDATED,
            validator=_validator_id(),
            checks=tuple(checks),
        )
    clx_offset = fc_clx & 0x3FFFFFFF
    if clx_offset + lcb_clx > len(table):
        return _invalid(
            CheckOutcome(
                "word_clx",
                False,
                f"the FIB CLX range 0x{clx_offset:x}+{lcb_clx} lies outside the "
                f"{len(table)}-byte {table_name} stream",
            ),
            checks,
        )
    ok, detail = _word_clx_check(table[clx_offset : clx_offset + lcb_clx])
    if not ok:
        return _invalid(
            CheckOutcome("word_clx", False, f"the CLX does not parse: {detail}"),
            checks,
        )
    checks.append(CheckOutcome("word_clx", True, detail))
    return StructuralValidationResult(
        file_type="legacy_office",
        status=StructuralStatus.VALIDATED,
        validator=_validator_id(),
        checks=tuple(checks),
    )


def validate_legacy_office_structure(
    file_path: Path | str,
    *,
    data: bytes | None = None,
    context: Any = None,
) -> StructuralValidationResult:
    """Validate the compound and format structure of one legacy OLE file.

    ``data`` is the analysis's shared byte snapshot when the worker has one;
    ``context`` is accepted for the validator-call contract and is unused here
    (the CFB walk is a bounded static read).
    """
    checks: list[CheckOutcome] = []
    try:
        path = Path(file_path)
        if data is not None:
            window = data[:ANALYSIS_WINDOW]
        else:
            with path.open("rb") as handle:
                window = handle.read(ANALYSIS_WINDOW)
        summary = inspect_cfb_file(path, data=data)

        if not summary.signature_valid:
            checks.append(
                CheckOutcome(
                    "cfb_signature",
                    False,
                    "the upload does not start with the OLE compound-file "
                    "signature",
                )
            )
            return StructuralValidationResult(
                file_type="legacy_office",
                status=StructuralStatus.INVALID,
                validator=_validator_id(),
                checks=tuple(checks),
            )
        checks.append(
            CheckOutcome(
                "cfb_signature", True, "OLE compound-file signature present"
            )
        )

        if not summary.directory_readable:
            return _indeterminate(
                "the compound-file directory could not be walked; the stream "
                "inventory is unverified",
                checks,
            )
        checks.append(
            CheckOutcome(
                "cfb_directory",
                True,
                f"{len(summary.streams)} stream(s) and "
                f"{len(summary.storages)} storage(s) read from the directory",
            )
        )

        if summary.subtype_conflict:
            return _indeterminate(
                "the directory carries markers for more than one legacy "
                "Office family; the format is ambiguous",
                checks,
            )
        if summary.subtype == "undetermined":
            return _indeterminate(
                "the legacy Office family (Word, Excel or PowerPoint) could "
                "not be determined from the directory",
                checks,
            )
        checks.append(
            CheckOutcome(
                "legacy_subtype",
                True,
                f"legacy family resolved to {summary.subtype} "
                f"({summary.subtype_evidence or 'no marker text'})",
            )
        )

        if summary.subtype == "ppt":
            return _validate_powerpoint_records(window, checks)
        if summary.subtype == "doc":
            return _validate_word_structure(window, checks)
        if summary.subtype == "xls":
            return _validate_excel_workbook(window, checks)

        # No legacy family reaches here without one of the three branches above;
        # an unhandled subtype must not be stamped validated on the strength of
        # its directory entry alone.
        return _indeterminate(
            "the legacy family resolved to "
            f"{summary.subtype!r}, which this validator has no structure check "
            "for; its contents are unverified",
            checks,
        )
    except Exception as exc:  # noqa: BLE001 - honest boundary, never a pass
        return StructuralValidationResult(
            file_type="legacy_office",
            status=StructuralStatus.INDETERMINATE,
            validator=_validator_id(),
            complete=False,
            reason=(
                "structural validation could not complete: "
                f"{type(exc).__name__}"
            ),
            checks=tuple(checks),
        )


__all__ = [
    "VALIDATOR_NAME",
    "VALIDATOR_VERSION",
    "content_coverage_gap",
    "validate_legacy_office_structure",
]


def content_coverage_gap(
    structural: Any, deobfuscation: Any = None
) -> str | None:
    """Name the legacy-Office inspection gap the recorded evidence proves.

    Structural validity is not inspection coverage: a compound file whose
    directory or Document stream could not be read was not inspected, so a low
    static score over it is not evidence of a clean file. A VBA project that is
    present but could not be inspected is the same kind of gap. Only evidence
    of an incomplete run qualifies -- a passing or demonstrated-invalid
    structure is a completed inspection and is not a gap.

    Accepts either the serialized ``as_dict`` form (what the worker sends) or a
    :class:`StructuralValidationResult`.
    """
    status = (
        structural.get("status")
        if isinstance(structural, dict)
        else getattr(structural, "status", None)
    )
    status = getattr(status, "value", status)
    if status in ("indeterminate", "unsupported", "not_checked"):
        reason = (
            structural.get("reason")
            if isinstance(structural, dict)
            else getattr(structural, "reason", None)
        )
        return (
            "the legacy Office structure was not fully verified "
            f"({status}): {reason or 'no reason recorded'}"
        )

    if isinstance(deobfuscation, dict):
        inspection = str(deobfuscation.get("vba_inspection") or "")
        if inspection == "malformed":
            return "the compound-file directory could not be read; VBA presence is unverified"
        if inspection in ("parser_unavailable", "incomplete"):
            return (
                "a VBA project is present but its source could not be "
                "inspected"
            )
        status = str(deobfuscation.get("status") or "")
        if status in ("failed", "error"):
            for error in deobfuscation.get("errors") or ():
                text = str(error)
                if "inspection incomplete" in text or "could not be inspected" in text:
                    return (
                        "a VBA project is present but its source could not be "
                        "inspected"
                    )
    return None

