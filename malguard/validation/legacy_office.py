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
    path: Path, checks: list[CheckOutcome]
) -> StructuralValidationResult:
    with path.open("rb") as handle:
        window = handle.read(ANALYSIS_WINDOW)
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


def validate_legacy_office_structure(
    file_path: Path | str,
) -> StructuralValidationResult:
    """Validate the CFB structure of one legacy OLE Office file."""
    checks: list[CheckOutcome] = []
    try:
        path = Path(file_path)
        summary = inspect_cfb_file(path)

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
            return _validate_powerpoint_records(path, checks)

        return StructuralValidationResult(
            file_type="legacy_office",
            status=StructuralStatus.VALIDATED,
            validator=_validator_id(),
            checks=tuple(checks),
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

