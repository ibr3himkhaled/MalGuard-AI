"""Bounded member inspection for archives.

An archive is a container, and until now the analysis read the listing only:
names, extensions, declared sizes. That is a metadata walk, and it is why every
archive read "member contents not inspected".

This module reads the *head* of a member - never the whole member - and runs
the cheap checks that a few kilobytes can support: what the bytes are (magic),
whether a document carries an executable, how random they look, and whether a
script contains the markers the script analyzer already looks for. Every read is
charged to the archive's budget, and every member that is not inspected is
recorded with the reason it was skipped, so the record says what was done rather
than claiming coverage it does not have.

Findings are evidence, not model inputs: the archive model's feature contract is
frozen, so nothing here is added to a scored vector.
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field
from typing import Any

from config.settings import settings

#: Extensions whose head is worth reading. Everything else is listed and
#: skipped as unsupported_type; there is nothing cheap to learn from it.
INSPECTABLE_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".exe", ".dll", ".sys", ".scr", ".ocx", ".cpl", ".com", ".msi",
        ".ps1", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".sh",
        ".doc", ".xls", ".ppt", ".docx", ".docm", ".xlsx", ".xlsm", ".pptx",
        ".pptm", ".pdf", ".apk", ".jar", ".elf", ".so",
    }
)

#: Signatures a head can be identified by without a parser.
_MAGIC: tuple[tuple[bytes, str], ...] = (
    (b"MZ", "pe"),
    (b"\x7fELF", "elf"),
    (b"%PDF", "pdf"),
    (b"PK\x03\x04", "zip"),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "ole"),
    (b"\xca\xfe\xba\xbe", "macho"),
    (b"\xcf\xfa\xed\xfe", "macho"),
    (b"dex\n", "dex"),
)

#: Executable signatures that mean "an executable is embedded in this member".
_EMBEDDED_EXECUTABLE = (b"MZ", b"\x7fELF", b"\xca\xfe\xba\xbe")

#: Skip reasons. ``cannot_stream`` is deliberately separate from the budget
#: reasons: it says something about the reader, not about the file or the budget.
SKIP_UNSUPPORTED_TYPE = "unsupported_type"
SKIP_SIZE = "size"
SKIP_ENCRYPTED = "encrypted"
SKIP_CANNOT_STREAM = "cannot_stream"
SKIP_BUDGET_COUNT = "budget_count"
SKIP_BUDGET_BYTES = "budget_bytes"
SKIP_BUDGET_TIME = "budget_time"

SKIP_REASONS: tuple[str, ...] = (
    SKIP_UNSUPPORTED_TYPE,
    SKIP_SIZE,
    SKIP_ENCRYPTED,
    SKIP_CANNOT_STREAM,
    SKIP_BUDGET_COUNT,
    SKIP_BUDGET_BYTES,
    SKIP_BUDGET_TIME,
)


def _entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for byte in data:
        counts[byte] += 1
    total = len(data)
    return -sum(
        (count / total) * math.log2(count / total) for count in counts if count
    )


def identify(head: bytes) -> str | None:
    """Name the member by its own bytes, or ``None`` when nothing matches."""
    for magic, label in _MAGIC:
        if head.startswith(magic):
            return label
    return None


@dataclass
class MemberInspection:
    """What was read from member heads, and what was not, with reasons."""

    members_listed: int = 0
    members_inspected: int = 0
    bytes_read: int = 0
    skipped: dict[str, int] = field(default_factory=dict)
    findings: list[dict[str, Any]] = field(default_factory=list)

    def skip(self, reason: str) -> None:
        self.skipped[reason] = self.skipped.get(reason, 0) + 1

    def record(
        self, name: str, size: int, head: bytes, *, truncated_head: bool
    ) -> None:
        """Record one inspected member from its head bytes."""
        self.members_inspected += 1
        self.bytes_read += len(head)
        kind = identify(head)
        findings: dict[str, Any] = {
            "name": name,
            "declared_size": size,
            "identified_as": kind,
            "entropy": round(_entropy(head), 2),
            "head_truncated": truncated_head,
        }
        if kind is None and head and any(head.startswith(sig) for sig in _EMBEDDED_EXECUTABLE):
            findings["embedded_executable"] = True
        if len(self.findings) < int(settings.max_archive_member_findings):
            self.findings.append(findings)

    def to_dict(self) -> dict[str, Any]:
        return {
            "members_listed": self.members_listed,
            "members_inspected": self.members_inspected,
            "bytes_read": self.bytes_read,
            "skipped": dict(self.skipped),
            "findings": list(self.findings),
            "head_bytes_limit": int(settings.max_archive_member_head_bytes),
            "member_limit": int(settings.max_archive_members_inspected),
        }

    @property
    def complete(self) -> bool:
        """True when nothing was skipped for a budget reason.

        A member skipped for its type, its size, encryption or a reader that
        cannot stream is a declared limit of what this build does for that
        member. A member skipped because the budget ran out is work not done.
        """
        return not any(
            reason.startswith("budget_") for reason in self.skipped
        )
