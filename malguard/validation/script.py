"""Bounded structural validation for script files.

Scripts have no binary container to validate, so the structural question is
narrow and honest: can this upload be read as non-empty text at all? A script
that is empty, or whose bytes are not text, cannot meaningfully enter a
script-feature/ML stage. Nothing here executes, imports, or interprets the
content; it only reads a bounded prefix and inspects the bytes.

A text script is ``VALIDATED``. An empty or binary upload is ``INVALID`` with
the failed check recorded. An unreadable file or an internal error is
``INDETERMINATE`` -- never a quiet pass.
"""

from __future__ import annotations

from pathlib import Path

from malguard.validation.result import (
    CheckOutcome,
    StructuralStatus,
    StructuralValidationResult,
)

VALIDATOR_NAME = "script_structural"
VALIDATOR_VERSION = "1"

#: Bounded prefix for the text check. Scripts are small; a larger file still
#: validates on its prefix, and the bound is a resource guarantee, not a
#: statement that the whole file is text.
SCAN_LIMIT_BYTES = 1024 * 1024

#: Control bytes that ordinary script text may legitimately contain.
_TEXT_CONTROLS = frozenset({0x09, 0x0A, 0x0B, 0x0C, 0x0D})


def validate_script_structure(
    path: Path, data: bytes | None = None
) -> StructuralValidationResult:
    """Check that a script upload is readable, non-empty text.

    ``data`` is an optional shared byte snapshot; it is used when supplied so
    the worker does not reread the file. File-content problems never raise:
    an internal error becomes ``INDETERMINATE``.
    """
    checks: list[CheckOutcome] = []
    try:
        if data is None:
            with open(path, "rb") as handle:
                raw = handle.read(SCAN_LIMIT_BYTES)
            file_size = path.stat().st_size
        else:
            raw = bytes(data[:SCAN_LIMIT_BYTES])
            file_size = len(data)

        if file_size == 0:
            return StructuralValidationResult(
                file_type="script",
                status=StructuralStatus.INVALID,
                validator=_validator_id(),
                checks=(
                    CheckOutcome("non_empty", False, "script file is empty"),
                ),
            )

        checks.append(
            CheckOutcome(
                "non_empty",
                True,
                f"{file_size} byte script upload",
            )
        )

        decoded = _decode_text(raw)
        if decoded is None:
            checks.append(
                CheckOutcome(
                    "text_content",
                    False,
                    "bytes are not decodable as script text",
                )
            )
            return StructuralValidationResult(
                file_type="script",
                status=StructuralStatus.INVALID,
                validator=_validator_id(),
                checks=tuple(checks),
            )

        text, encoding = decoded
        if not text.strip():
            checks.append(
                CheckOutcome(
                    "has_content",
                    False,
                    f"decoded as {encoding} but contains only whitespace",
                )
            )
            return StructuralValidationResult(
                file_type="script",
                status=StructuralStatus.INVALID,
                validator=_validator_id(),
                checks=tuple(checks),
            )

        checks.append(
            CheckOutcome("text_content", True, f"decoded as {encoding}")
        )
        checks.append(
            CheckOutcome(
                "has_content",
                True,
                f"{len(text)} decoded characters",
            )
        )
        return StructuralValidationResult(
            file_type="script",
            status=StructuralStatus.VALIDATED,
            validator=_validator_id(),
            checks=tuple(checks),
        )
    except Exception as exc:  # noqa: BLE001 - honest boundary, never a pass
        return StructuralValidationResult(
            file_type="script",
            status=StructuralStatus.INDETERMINATE,
            validator=_validator_id(),
            complete=False,
            reason=f"script structural validation could not complete: {type(exc).__name__}",
            checks=tuple(checks),
        )


def _decode_text(raw: bytes) -> tuple[str, str] | None:
    """Decode script bytes to text, or ``None`` when they are binary.

    BOM-marked UTF-16/32 is accepted because Windows editors produce it. A
    BOM-less byte stream is UTF-8 when valid, else CP1252/Latin-1, but the
    result is rejected when it carries NUL or unrelated control bytes: those
    are the signature of a binary blob, not of script source.
    """
    if raw.startswith((b"\xff\xfe\x00\x00", b"\x00\x00\xfe\xff")):
        candidates = (("utf-32", raw),)
    elif raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        candidates = (("utf-16", raw),)
    elif raw.startswith(b"\xef\xbb\xbf"):
        candidates = (("utf-8-sig", raw),)
    else:
        candidates = (("utf-8", raw), ("cp1252", raw), ("latin-1", raw))

    for encoding, payload in candidates:
        try:
            text = payload.decode(encoding)
        except UnicodeDecodeError:
            continue
        if _looks_like_binary(text):
            continue
        return text, encoding
    return None


def _looks_like_binary(text: str) -> bool:
    if not text:
        return False
    if "\x00" in text:
        return True
    controls = sum(
        1
        for ch in text
        if ord(ch) < 0x20 and ord(ch) not in _TEXT_CONTROLS
    )
    return controls > max(2, len(text) // 100)


def _validator_id() -> str:
    return f"{VALIDATOR_NAME}_v{VALIDATOR_VERSION}"
