"""Bounded structural validation for archive containers (M10).

The validator reuses the analyzer's bounded archive walk
(:func:`malguard.analyzers.archive.features.extract_archive_features`): the
container's headers are enumerated under the shared entry/byte/ratio/time
budget, and no member payload is ever read, decompressed to disk or executed.

Honesty rules:

* a file whose magic bytes are not a supported archive is ``INVALID``;
* a container that cannot be enumerated (parser unavailable, corrupt headers)
  is ``INDETERMINATE`` -- the validator did not see the archive and must not
  claim it did;
* an enumeration cut off by the resource budget is ``INDETERMINATE`` with the
  recorded reason;
* a member path that escapes the archive root is ``INVALID``;
* ``VALIDATED`` means the header walk completed and every enumerated path is
  safe. It says nothing about member payload integrity: payloads (including
  encrypted members) are never opened, so this is not a malware verdict and
  not a cryptographic verification.
"""

from __future__ import annotations

from pathlib import Path

from malguard.analyzers.archive.features import extract_archive_features
from malguard.analyzers.archive.format import detect_archive_format
from malguard.validation.result import (
    CheckOutcome,
    StructuralStatus,
    StructuralValidationResult,
)

VALIDATOR_NAME = "archive_structural"
VALIDATOR_VERSION = "1"


def _validator_id() -> str:
    return f"{VALIDATOR_NAME}_v{VALIDATOR_VERSION}"


def validate_archive_structure(file_path: Path | str) -> StructuralValidationResult:
    """Validate the header structure of one archive container."""
    checks: list[CheckOutcome] = []
    try:
        path = Path(file_path)
        fmt = detect_archive_format(path)
        if fmt is None:
            checks.append(
                CheckOutcome(
                    "archive_identified",
                    False,
                    "the upload's magic bytes are not a supported archive header",
                )
            )
            return StructuralValidationResult(
                file_type="archive",
                status=StructuralStatus.INVALID,
                validator=_validator_id(),
                checks=tuple(checks),
            )
        checks.append(
            CheckOutcome("archive_identified", True, f"{fmt} container header recognized")
        )

        defaults: set[str] = set()
        features = extract_archive_features(path, defaults_out=defaults)
        if "num_files" in defaults:
            return StructuralValidationResult(
                file_type="archive",
                status=StructuralStatus.INDETERMINATE,
                validator=_validator_id(),
                complete=False,
                reason=(
                    "archive headers could not be enumerated; the container's "
                    "member structure is unverified"
                ),
                checks=tuple(checks),
            )
        checks.append(
            CheckOutcome(
                "headers_enumerated",
                True,
                f"{int(features.get('num_files', 0))} file and "
                f"{int(features.get('num_dirs', 0))} directory entries enumerated",
            )
        )

        # A parser that accepts the signature but enumerates nothing cannot
        # distinguish a legitimately empty archive from a corrupt or truncated
        # one. Validating it would mean validating the initial header alone.
        if int(features.get("num_files", 0) or 0) == 0 and int(
            features.get("num_dirs", 0) or 0
        ) == 0:
            return StructuralValidationResult(
                file_type="archive",
                status=StructuralStatus.INDETERMINATE,
                validator=_validator_id(),
                complete=False,
                reason=(
                    "no archive members were enumerated; an empty archive cannot "
                    "be distinguished from a corrupt or truncated one from its "
                    "headers alone"
                ),
                checks=tuple(checks),
            )

        unsafe = int(features.get("unsafe_path_count", 0) or 0)
        if unsafe:
            checks.append(
                CheckOutcome(
                    "member_paths",
                    False,
                    f"{unsafe} member path(s) escape the archive root",
                )
            )
            return StructuralValidationResult(
                file_type="archive",
                status=StructuralStatus.INVALID,
                validator=_validator_id(),
                checks=tuple(checks),
            )
        checks.append(
            CheckOutcome(
                "member_paths", True, "every enumerated member path stays inside the root"
            )
        )

        if features.get("limits_truncated"):
            reason = str(features.get("truncated_reason") or "resource limit")
            return StructuralValidationResult(
                file_type="archive",
                status=StructuralStatus.INDETERMINATE,
                validator=_validator_id(),
                complete=False,
                reason=(
                    f"archive enumeration was truncated at a bounded budget ({reason}); "
                    "the whole member structure was not read"
                ),
                checks=tuple(checks),
            )

        return StructuralValidationResult(
            file_type="archive",
            status=StructuralStatus.VALIDATED,
            validator=_validator_id(),
            checks=tuple(checks),
        )
    except Exception as exc:  # noqa: BLE001 - honest boundary, never a pass
        return StructuralValidationResult(
            file_type="archive",
            status=StructuralStatus.INDETERMINATE,
            validator=_validator_id(),
            complete=False,
            reason=f"structural validation could not complete: {type(exc).__name__}",
            checks=tuple(checks),
        )


__all__ = ["VALIDATOR_NAME", "VALIDATOR_VERSION", "validate_archive_structure"]
