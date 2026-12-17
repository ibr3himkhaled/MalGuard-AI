"""Data-driven per-extension evidence capability matrix.

One row per supported extension, so the evidence explorer can state what the
pipeline can actually observe for the file it was given -- distinct from what a
model might claim. The six questions the matrix answers separately are:

* ``recognition`` -- how the extension becomes a file-type claim (the detector
  still reads content; the extension only opens the gate);
* ``analyzer``    -- which static analyzer produces the feature vector;
* ``parser``      -- what that analyzer actually parses (a bounded scan, an
  object tree, a package inventory, ...);
* ``evidence``    -- which evidence kinds the extracted features carry;
* ``ml_availability`` -- which model route could serve the format;
* ``ml_selection`` / ``ml_enforcement`` -- both are runtime decisions recorded
  on the analysis, never properties of the extension.

Nothing here is asserted about a specific analysis: the per-analysis evidence
record says what was recorded and stays ``not recorded`` when it was not.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

CAPABILITY_VERSION = "1"

_RECOGNITION = "extension gate + content signature (detector)"
_SELECTION = "resolved per analysis by the model router and recorded"
_ENFORCEMENT = "applied by model governance and recorded per analysis"


@dataclass(frozen=True)
class ExtensionCapability:
    extension: str
    family: str
    file_type: str
    analyzer: str
    parser: str
    evidence_kinds: tuple[str, ...]
    evidence_note: str
    #: Central routes permitted to score this file type. Verified against the
    #: route tables by tests; never a hand-written availability claim.
    ml_routes: tuple[str, ...] = ()
    recognition: str = _RECOGNITION
    ml_selection: str = _SELECTION
    ml_enforcement: str = _ENFORCEMENT

    @property
    def ml_availability(self) -> str:
        return f"central model route(s): {', '.join(self.ml_routes)}"

    def as_dict(self) -> dict[str, object]:
        return {
            "capability_version": CAPABILITY_VERSION,
            "extension": self.extension,
            "family": self.family,
            "file_type": self.file_type,
            "recognition": self.recognition,
            "analyzer": self.analyzer,
            "parser": self.parser,
            "evidence": list(self.evidence_kinds),
            "evidence_note": self.evidence_note,
            "ml_availability": self.ml_availability,
            "ml_routes": list(self.ml_routes),
            "ml_selection": self.ml_selection,
            "ml_enforcement": self.ml_enforcement,
        }


_PE = ExtensionCapability(
    extension="",  # filled per row below
    family="windows_pe",
    file_type="pe",
    analyzer="malguard.analyzers.pe",
    parser="LIEF PE header, sections and import table",
    evidence_kinds=("file_entropy", "section_entropy", "imports", "authenticode"),
    evidence_note=(
        "Section and import evidence is recorded; section byte offsets are not "
        "emitted by this extractor and are not invented."
    ),
)

_SCRIPT = ExtensionCapability(
    extension="",
    family="scripts",
    file_type="script",
    analyzer="malguard.analyzers.script",
    parser="bounded static text scan (no execution)",
    evidence_kinds=("text_metrics", "obfuscation", "cmdlet_invocations", "encoding"),
    evidence_note=(
        "Script evidence is text-derived and inert; the file is never executed."
    ),
)

_PDF = ExtensionCapability(
    extension="",
    family="pdf",
    file_type="pdf",
    analyzer="malguard.analyzers.pdf",
    parser="bounded PDF byte scan (objects and streams are counted, not tree-parsed)",
    evidence_kinds=("objects", "streams", "javascript", "actions", "embedded_files", "entropy"),
    evidence_note=(
        "PDF evidence is bounded lexical observation; object bodies are not "
        "decoded and offsets are not recorded."
    ),
)

_OOXML = ExtensionCapability(
    extension="",
    family="modern_office",
    file_type="ooxml",
    analyzer="malguard.analyzers.ooxml",
    parser="ZIP package inventory + relationships/XML part names",
    evidence_kinds=("package_parts", "relationships", "macros", "embedded_objects", "activex"),
    evidence_note=(
        "Macro project parts are observed by package name; macros are never "
        "executed, opened or analysed."
    ),
)

_LEGACY_OFFICE = ExtensionCapability(
    extension="",
    family="legacy_office",
    file_type="legacy_office",
    analyzer="malguard.analyzers.legacy_office",
    parser="OLE/CFB directory inventory and stream names",
    evidence_kinds=("ole_streams", "macros", "embedded_objects", "container_structure"),
    evidence_note=(
        "OLE evidence is directory/stream-name observation within the bounded "
        "window; stream contents are not decoded."
    ),
)

_ELF = ExtensionCapability(
    extension="",
    family="elf",
    file_type="elf",
    analyzer="malguard.analyzers.elf",
    parser="ELF header, section table and dynamic metadata scan",
    evidence_kinds=("sections", "dynamic_dependencies", "interpreters", "string_observations"),
    evidence_note=(
        "ELF observations are bounded header/section/dynamic metadata; byte "
        "offsets beyond the analysis window are reported as unavailable."
    ),
)

_MSI = ExtensionCapability(
    extension="",
    family="msi",
    file_type="msi",
    analyzer="malguard.analyzers.msi",
    parser="CFB MSI stream inventory + decoded tables/actions",
    evidence_kinds=("streams", "tables", "custom_actions", "registry_operations", "services"),
    evidence_note=(
        "MSI table evidence is decoded inventory; each table carries its own "
        "decoded/attempted/absent status and is never assumed."
    ),
)

_ARCHIVE = ExtensionCapability(
    extension="",
    family="archives",
    file_type="archive",
    analyzer="malguard.analyzers.archive",
    parser="archive member enumeration (one inspection level, never unpacked)",
    evidence_kinds=("members", "paths", "nesting", "compression_budget"),
    evidence_note=(
        "Archive evidence is member-name and budget observation; member content "
        "is not scanned recursively."
    ),
)

#: One wording used by the capability matrix, security limitations and report
#: text so archive inspection depth cannot drift between surfaces.
ARCHIVE_MEMBER_CONTENT_LIMITATION = (
    "Archive member contents were not recursively unpacked or scanned as "
    "members; archive evidence covers member names, paths, nesting, and "
    "compression-budget observations only."
)

_APK = ExtensionCapability(
    extension="",
    family="apk",
    file_type="apk",
    analyzer="malguard.analyzers.apk",
    parser="ZIP inventory + AndroidManifest + bounded DEX indicators",
    evidence_kinds=("manifest_permissions", "components", "archive_entries", "dex_indicators"),
    evidence_note=(
        "Permission evidence is a manifest declaration, not a runtime grant; "
        "DEX is inspected for indicators and never executed."
    ),
)


#: The registered model routes permitted to score each extension. This is the
#: same route name the executor passes as ``target_analyzer`` and the contract
#: registry keys on, so the matrix cannot claim a model that does not exist.
ML_ROUTES_BY_EXTENSION: dict[str, tuple[str, ...]] = {
    # PE subtypes resolve through PE_SUBTYPE_ROUTES: win32/.NET -> pe, win64 -> win64.
    ".exe": ("pe", "win64"),
    ".dll": ("pe", "win64"),
    ".sys": ("pe", "win64"),
    ".scr": ("pe", "win64"),
    ".cpl": ("pe", "win64"),
    ".ocx": ("pe", "win64"),
    ".com": ("pe", "win64"),
    ".ps1": ("script",),
    ".bat": ("script",),
    ".cmd": ("script",),
    ".js": ("script",),
    ".jse": ("script",),
    ".vbs": ("script",),
    ".wsf": ("script",),
    ".pdf": ("pdf",),
    ".docx": ("docx_ooxml",),
    ".docm": ("docm_ooxml",),
    ".xlsx": ("xlsx_ooxml",),
    ".xlsm": ("xlsm_ooxml",),
    ".pptx": ("powerpoint_ooxml",),
    ".pptm": ("powerpoint_ooxml",),
    ".doc": ("legacy_word",),
    ".xls": ("legacy_office",),
    ".ppt": ("legacy_powerpoint",),
    ".elf": ("elf",),
    ".so": ("elf",),
    ".msi": ("msi",),
    ".zip": ("zip",),
    ".rar": ("rar",),
    ".7z": ("sevenzip",),
    ".tar": ("tar",),
    ".gz": ("gzip",),
    ".apk": ("apk",),
}


def _rows(spec: ExtensionCapability, extensions: tuple[str, ...]):
    return tuple(
        ExtensionCapability(
            extension=ext,
            family=spec.family,
            file_type=spec.file_type,
            analyzer=spec.analyzer,
            parser=spec.parser,
            evidence_kinds=spec.evidence_kinds,
            evidence_note=spec.evidence_note,
            ml_routes=ML_ROUTES_BY_EXTENSION[ext],
            recognition=spec.recognition,
            ml_selection=spec.ml_selection,
            ml_enforcement=spec.ml_enforcement,
        )
        for ext in extensions
    )


#: One row per supported extension. The tuple is the single source of truth for
#: the 9 families / 33 extensions; tests pin both the count and uniqueness.
EXTENSION_CAPABILITIES: tuple[ExtensionCapability, ...] = (
    *_rows(_PE, (".exe", ".dll", ".sys", ".scr", ".cpl", ".ocx", ".com")),
    *_rows(_SCRIPT, (".ps1", ".bat", ".cmd", ".js", ".jse", ".vbs", ".wsf")),
    *_rows(_PDF, (".pdf",)),
    *_rows(_OOXML, (".docx", ".docm", ".xlsx", ".xlsm", ".pptx", ".pptm")),
    *_rows(_LEGACY_OFFICE, (".doc", ".xls", ".ppt")),
    *_rows(_ELF, (".elf", ".so")),
    *_rows(_MSI, (".msi",)),
    *_rows(_ARCHIVE, (".zip", ".rar", ".7z", ".tar", ".gz")),
    *_rows(_APK, (".apk",)),
)

BY_EXTENSION: dict[str, ExtensionCapability] = {
    entry.extension: entry for entry in EXTENSION_CAPABILITIES
}


def capability_for(file_name: str) -> dict[str, object] | None:
    """The matrix row for ``file_name``'s extension, or ``None`` when unknown.

    Extension resolution is deliberately the only lookup: content detection
    already decided the file type before analysis, and this function must not
    re-classify anything.
    """
    if not isinstance(file_name, str) or not file_name:
        return None
    entry = BY_EXTENSION.get(Path(file_name).suffix.lower())
    return entry.as_dict() if entry is not None else None


def capability_matrix() -> list[dict[str, object]]:
    """Every row as a plain JSON-serializable dict."""
    return [entry.as_dict() for entry in EXTENSION_CAPABILITIES]
