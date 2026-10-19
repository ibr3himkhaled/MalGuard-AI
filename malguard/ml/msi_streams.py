"""Windows Installer (MSI) database identity from a CFB directory inventory.

An ``.msi`` is a Compound File Binary container, but so is every legacy
Office document and half the specialist formats on Windows. The shared
bounded CFB walker (``_ole_directory_inventory``) lists the directory's
stream and storage names; this module decides what counts as *MSI database
evidence* from those names alone -- never from the extension, the magic
alone, or the presence of one misleading stream name.

Two real-world stream-name layouts are recognised (the task's "do not
assume one fixed convention" case):

* the plain layout, where the database's system and table streams sit at
  the root with their literal names (``_Tables``, ``_StringPool``,
  ``Property``, ``CustomAction``, ...), and
* the mangled layout, applied by common authoring tools, where those same
  names are encoded into high-code-point form (the ``\\u4840`` prefix); the
  encoded ``_StringPool``/``_StringData`` pair is itself a fixed pattern.

Nothing here reads stream contents: the names come from the project's single
bounded CFB walker and the verdict is a set of counts, so a file with one
misleading stream name can never be confirmed, and a Word/XLS/PPT document
(whose streams answer to other names entirely) is never claimed.
"""

from __future__ import annotations

from dataclasses import dataclass, field

#: MSI system-table stream names (already lower-cased, as the CFB walker
#: returns them at the root of the database).
MSI_SYSTEM_STREAMS: frozenset[str] = frozenset(
    {
        "_stringpool",
        "_stringdata",
        "_tables",
        "_columns",
        "_streams",
        "_validations",
    }
)

#: Recognizable MSI user-table stream names. Presence is an *observation*:
#: ``CustomAction`` or ``InstallExecuteSequence`` in the directory is common
#: in legitimate installers and is never, alone or together, a verdict.
MSI_TABLE_STREAMS: frozenset[str] = frozenset(
    {
        "property",
        "file",
        "component",
        "directory",
        "media",
        "binary",
        "customaction",
        "installexecutesequence",
        "installuisequence",
        "upgrade",
        "condition",
        "launchcondition",
        "registry",
        "environment",
        "icon",
        "shortcut",
        "msifilehash",
        "validation",
    }
)

#: The high-code-point first character mangled table streams start with
#: (the common authoring-tool name mangling).
MSI_MANGLE_PREFIX = "\u4840"

#: Bounded read window for *MSI inspection* (detector confirm and analyzer
#: inventory). Real installer databases routinely exceed the shared 16 MiB
#: analysis window with the directory beyond it -- large official packages
#: embed their cabinets first and the directory lands 20-40 MiB into the
#: file (observed in real-file acceptance). The family's upload cap is
#: 50 MiB (``malguard.security.limits``), so this one-shot read never
#: exceeds an already-accepted body and keeps inspection bounded; only
#: directory-entry *names* inside it are read, never stream bodies.
MSI_INSPECTION_WINDOW = 50 * 1024 * 1024


#: The exact mangled forms of the ``_StringPool`` and ``_StringData`` system
#: streams; their presence identifies the mangled string-pool pair itself.
_MANGLED_STRING_POOL = "\u4840\u3f3f\u4577\u446c\u3e6a\u44b2\u482f"
_MANGLED_STRING_DATA = "\u4840\u3f3f\u4577\u446c\u3b6a\u45e4\u4824"

#: The SummaryInformation property-set stream (rooted, control-character
#: prefix); the DocumentSummaryInformation variant is NOT this stream.
_SUMMARY_INFORMATION_NAME = "summaryinformation"


@dataclass
class MsiIdentity:
    """MSI-database evidence derived from one CFB directory inventory."""

    confirmed: bool
    summary_information_stream: bool
    system_stream_names: list[str] = field(default_factory=list)
    recognized_tables: list[str] = field(default_factory=list)
    mangled_string_pool_present: bool = False
    mangled_table_streams_present: bool = False
    stream_count: int = 0
    storage_count: int = 0
    duplicate_stream_names: int = 0


def _is_plain_summary(name: str) -> bool:
    return name.endswith(_SUMMARY_INFORMATION_NAME) and not name.endswith(
        "documentsummaryinformation"
    )


def msi_identity_from_names(
    streams: list[str], storages: list[str]
) -> MsiIdentity:
    """Decide MSI-database identity from CFB directory names (already lower-cased).

    Multiple structural indicators are required; every branch below needs at
    least either the system-table pair plus a table stream, the mangled
    string-pool pair with corroborating evidence, or two known table streams
    backed by the SummaryInformation property set. A single misleading name
    can never confirm, and legacy Office documents' own stream names match
    none of the branches.
    """
    deduplicated: list[str] = []
    duplicate_count = 0
    for name in streams:
        if name in deduplicated:
            duplicate_count += 1
        else:
            deduplicated.append(name)

    system_matches = sorted(MSI_SYSTEM_STREAMS.intersection(deduplicated))
    table_matches = sorted(MSI_TABLE_STREAMS.intersection(deduplicated))
    summary = any(
        _is_plain_summary(name) and not name.startswith("documentsummary")
        for name in deduplicated
    )
    mangled_pool = any(
        name.startswith(_MANGLED_STRING_POOL) or name.startswith(_MANGLED_STRING_DATA)
        for name in deduplicated
    )
    mangled_tables = any(
        name.startswith(MSI_MANGLE_PREFIX)
        and not name.startswith(_MANGLED_STRING_POOL)
        and not name.startswith(_MANGLED_STRING_DATA)
        for name in deduplicated
    )

    plain_layout = len(system_matches) >= 2 and len(table_matches) >= 1
    mangled_layout = mangled_pool and (summary or mangled_tables)
    mixed_fallback = len(table_matches) >= 2 and summary
    confirmed = plain_layout or mangled_layout or mixed_fallback

    return MsiIdentity(
        confirmed=confirmed,
        summary_information_stream=summary,
        system_stream_names=system_matches[:8],
        recognized_tables=table_matches[:16],
        mangled_string_pool_present=mangled_pool,
        mangled_table_streams_present=mangled_tables,
        stream_count=len(streams),
        storage_count=len(storages),
        duplicate_stream_names=duplicate_count,
    )
