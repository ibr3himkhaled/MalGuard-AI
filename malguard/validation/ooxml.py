"""Bounded structural validation for Office Open XML (OPC) packages (M10).

The validator reuses the analyzer's bounded package walk
(:func:`malguard.analyzers.ooxml.package.inspect_package`): nothing is
executed, rendered or converted, and every count comes from the central
directory or a capped read.

Honesty rules:

* a package that cannot be opened as a ZIP/OPC container is ``INVALID`` --
  invalidity is demonstrated by the failed check, never inferred;
* a walk truncated at a budget, encrypted members, unreadable members or
  relationship XML that did not parse is ``INDETERMINATE`` with
  ``complete=False``: the validator did not see the whole package and must
  not claim it did;
* macro presence is recorded as a passing observation. It is not a structural
  defect and is not a verdict.
"""

from __future__ import annotations

from pathlib import Path

from malguard.analyzers.ooxml.package import inspect_package
from malguard.validation.result import (
    CheckOutcome,
    StructuralStatus,
    StructuralValidationResult,
)

VALIDATOR_NAME = "ooxml_structural"
VALIDATOR_VERSION = "1"


def _validator_id() -> str:
    return f"{VALIDATOR_NAME}_v{VALIDATOR_VERSION}"


def validate_ooxml_structure(file_path: Path | str) -> StructuralValidationResult:
    """Validate the OPC structure of one Office Open XML package."""
    checks: list[CheckOutcome] = []
    try:
        summary = inspect_package(Path(file_path))

        if summary.limits_truncated:
            return StructuralValidationResult(
                file_type="ooxml",
                status=StructuralStatus.INDETERMINATE,
                validator=_validator_id(),
                complete=False,
                reason=(
                    "package inspection was truncated at a bounded budget "
                    f"({summary.truncated_reason or 'unknown reason'}); the "
                    "whole structure was not read"
                ),
            )

        if not summary.package_readable:
            checks.append(
                CheckOutcome(
                    "package_readable",
                    False,
                    "the upload could not be opened as an OPC/ZIP container",
                )
            )
            return StructuralValidationResult(
                file_type="ooxml",
                status=StructuralStatus.INVALID,
                validator=_validator_id(),
                checks=tuple(checks),
            )
        checks.append(
            CheckOutcome("package_readable", True, "OPC/ZIP container opened")
        )

        if not summary.has_content_types:
            checks.append(
                CheckOutcome(
                    "content_types",
                    False,
                    "the package has no [Content_Types].xml declaration",
                )
            )
            return StructuralValidationResult(
                file_type="ooxml",
                status=StructuralStatus.INVALID,
                validator=_validator_id(),
                checks=tuple(checks),
            )
        if not summary.content_types_readable:
            # The member exists but could not be read (ZIP-level encryption
            # or a truncated member). The container is not demonstrated
            # invalid; the declaration is simply unverified.
            return StructuralValidationResult(
                file_type="ooxml",
                status=StructuralStatus.INDETERMINATE,
                validator=_validator_id(),
                complete=False,
                reason=(
                    "the [Content_Types].xml declaration could not be read; "
                    "the package declaration is unverified"
                ),
                checks=tuple(checks),
            )
        checks.append(
            CheckOutcome(
                "content_types", True, "[Content_Types].xml declaration read"
            )
        )

        if not summary.root_part_present:
            if summary.family is None:
                # Nothing declares Word, Excel or PowerPoint: this is an OPC
                # container the product cannot structurally classify, not a
                # demonstrated defect.
                return StructuralValidationResult(
                    file_type="ooxml",
                    status=StructuralStatus.INDETERMINATE,
                    validator=_validator_id(),
                    complete=False,
                    reason=(
                        "the package's Word/Excel/PowerPoint family could not "
                        "be determined; its main part is unverified"
                    ),
                    checks=tuple(checks),
                )
            checks.append(
                CheckOutcome(
                    "root_part",
                    False,
                    f"the {summary.family} package has no canonical main part",
                )
            )
            return StructuralValidationResult(
                file_type="ooxml",
                status=StructuralStatus.INVALID,
                validator=_validator_id(),
                checks=tuple(checks),
            )
        checks.append(
            CheckOutcome(
                "root_part",
                True,
                f"canonical {summary.family or 'unknown'} main part present",
            )
        )

        if summary.unsafe_paths:
            checks.append(
                CheckOutcome(
                    "member_paths",
                    False,
                    f"{summary.unsafe_paths} member path(s) escape the package "
                    "root",
                )
            )
            return StructuralValidationResult(
                file_type="ooxml",
                status=StructuralStatus.INVALID,
                validator=_validator_id(),
                checks=tuple(checks),
            )
        checks.append(
            CheckOutcome(
                "member_paths", True, "every member path stays inside the package"
            )
        )

        if summary.encrypted_members:
            return StructuralValidationResult(
                file_type="ooxml",
                status=StructuralStatus.INDETERMINATE,
                validator=_validator_id(),
                complete=False,
                reason=(
                    f"{summary.encrypted_members} member(s) are encrypted; the "
                    "structure behind them was not read"
                ),
                checks=tuple(checks),
            )
        if summary.unreadable_members:
            return StructuralValidationResult(
                file_type="ooxml",
                status=StructuralStatus.INDETERMINATE,
                validator=_validator_id(),
                complete=False,
                reason=(
                    f"{summary.unreadable_members} member(s) could not be read; "
                    "the structure is only partially verified"
                ),
                checks=tuple(checks),
            )
        if summary.xml_parse_warnings:
            return StructuralValidationResult(
                file_type="ooxml",
                status=StructuralStatus.INDETERMINATE,
                validator=_validator_id(),
                complete=False,
                reason=(
                    f"{summary.xml_parse_warnings} relationship part(s) did not "
                    "parse; relationship structure is only partially verified"
                ),
                checks=tuple(checks),
            )
        checks.append(
            CheckOutcome(
                "relationship_xml", True, "relationship parts parsed cleanly"
            )
        )

        if summary.has_vba_project:
            checks.append(
                CheckOutcome(
                    "macro_parts",
                    True,
                    f"VBA project present in {summary.macro_part_count} part(s); "
                    "presence recorded, not interpreted",
                )
            )

        return StructuralValidationResult(
            file_type="ooxml",
            status=StructuralStatus.VALIDATED,
            validator=_validator_id(),
            checks=tuple(checks),
        )
    except Exception as exc:  # noqa: BLE001 - honest boundary, never a pass
        return StructuralValidationResult(
            file_type="ooxml",
            status=StructuralStatus.INDETERMINATE,
            validator=_validator_id(),
            complete=False,
            reason=f"structural validation could not complete: {type(exc).__name__}",
            checks=tuple(checks),
        )


__all__ = ["VALIDATOR_NAME", "VALIDATOR_VERSION", "validate_ooxml_structure"]
