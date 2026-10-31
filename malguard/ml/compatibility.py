"""Explicit model-to-file-type compatibility matrix.

A model may only be handed file types whose feature distribution it was
trained and validated on. Anything outside that population is refused before
any feature vector is built, so a probability can never be invented for a
format the model has never seen.

The matrix is the single source of truth for routing: the API, the dashboard
and :class:`malguard.ml.inference.InferenceService` all read it from here.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from malguard.common.constants import FileType
from malguard.ml.universal_schema import SCHEMA_VERSION

#: The formats the capability contract and the router name. Re-exported from
#: :mod:`malguard.common.constants` rather than redeclared, so a format can never
#: mean one thing to the router and another to the detector.
FileFormat = FileType

#: Every file type MalGuard's detector can return.
KNOWN_FILE_TYPES: tuple[str, ...] = (
    FileType.PE.value,
    FileType.APK.value,
    FileType.PDF.value,
    FileType.SCRIPT.value,
    FileType.ARCHIVE.value,
    FileType.OOXML.value,
    FileType.LEGACY_OFFICE.value,
    FileType.RTF.value,
    FileType.ODF.value,
    FileType.ELF.value,
    FileType.MSI.value,
    FileType.UNKNOWN.value,
)


@dataclass(frozen=True)
class ModelCompatibility:
    """Which file types a model family is allowed to score."""

    target_analyzer: str
    supported_file_types: tuple[str, ...]
    schema_version: str
    rationale: str

    @property
    def unsupported_file_types(self) -> tuple[str, ...]:
        return tuple(ft for ft in KNOWN_FILE_TYPES if ft not in self.supported_file_types)

    def supports(self, file_type: str) -> bool:
        return file_type in self.supported_file_types

    def refusal_reason(self, file_type: str) -> str:
        return (
            f"model {self.target_analyzer!r} (schema {self.schema_version}) was not "
            f"trained on {file_type!r} files; supported file types: "
            f"{', '.join(self.supported_file_types)}"
        )

    def as_dict(self) -> dict[str, Any]:
        return {
            "target_analyzer": self.target_analyzer,
            "schema_version": self.schema_version,
            "supported_file_types": list(self.supported_file_types),
            "unsupported_file_types": list(self.unsupported_file_types),
            "rationale": self.rationale,
        }


UNIVERSAL_RATIONALE = (
    "train_universal.py read EMBER2024 Win32/Win64/.NET, APK, PDF and ELF rows "
    "through the byte-level thrember extractor, so pe, apk and pdf map onto that "
    "population. `script` was never part of the training set, and an archive is "
    "not an ELF, so neither may be scored. `ooxml` packages, `legacy_office` "
    "compound files, `rtf` documents and `odf` packages are analysed statically "
    "only: no Office, RTF or ODF model is trained, registered or active, and "
    "the document candidates stay experimental and inactive. `elf` uploads are "
    "analysed statically only as well: the experimental ELF candidate "
    "(elf_malware_candidate) stays inactive and no ELF model is registered or "
    "active, so a structural verdict must never be mistaken for the ELF "
    "candidate's output. `msi` packages join the static-only families the same "
    "way: no MSI model is trained, registered or active, so an MSI database "
    "inspection never produces a model verdict."
)

ELF_RATIONALE = (
    "ember_elf_candidate trained on EMBER2024 ELF rows through the official "
    "EMBER2024 feature extractor (general, histogram, byteentropy, strings). "
    "Only ELF files are supported. Other formats (pe, apk, pdf, script, archive, "
    "ooxml, legacy_office, rtf, odf, msi, unknown) are not supported by this "
    "model family. The original experimental ELF candidate (elf_malware_candidate) "
    "remains inactive and is not affected by this compatibility record."
)

WIN64_RATIONALE = (
    "win64_candidate v0.3.0 was trained and evaluated on official EMBER2024 "
    "Win64 rows through the 2,568-column EMBER2024 PE Feature Version 3 "
    "extractor. The contract may only score PE uploads, and only the 'win64' "
    "subtype is validated; Win32 and .NET uploads stay with their own models. "
    "The candidate is experimental and inactive, so this record permits routing "
    "to consider it while activation still gates invocation."
)

MODEL_COMPATIBILITY: dict[str, ModelCompatibility] = {
    "universal": ModelCompatibility(
        target_analyzer="universal",
        supported_file_types=(
            FileType.PE.value,
            FileType.APK.value,
            FileType.PDF.value,
        ),
        schema_version=SCHEMA_VERSION,
        rationale=UNIVERSAL_RATIONALE,
    ),
    "elf": ModelCompatibility(
        target_analyzer="elf",
        supported_file_types=(
            FileType.ELF.value,
        ),
        schema_version="0.2.0",
        rationale=ELF_RATIONALE,
    ),
    "win64": ModelCompatibility(
        target_analyzer="win64",
        supported_file_types=(
            FileType.PE.value,
        ),
        schema_version="3.0.0",
        rationale=WIN64_RATIONALE,
    ),
}


def get_compatibility(target_analyzer: str) -> ModelCompatibility | None:
    """Return the compatibility record for ``target_analyzer``, if any."""
    return MODEL_COMPATIBILITY.get(target_analyzer)


def permitted_formats(target_analyzer: str) -> tuple[str, ...]:
    """Formats ``target_analyzer``'s contract is permitted to score.

    The single accessor the capability contract reads, so there is exactly one
    statement of "which formats may this contract serve" and no second copy to
    drift. Returns the empty tuple for an unknown contract, which the capability
    layer maps to *no* permitted formats -- an unlabelled contract serves nothing
    rather than everything.
    """
    record = MODEL_COMPATIBILITY.get(target_analyzer)
    return record.supported_file_types if record else ()


def is_supported(target_analyzer: str, file_type: str) -> bool:
    record = MODEL_COMPATIBILITY.get(target_analyzer)
    return bool(record and record.supports(file_type))


def compatibility_matrix() -> list[dict[str, Any]]:
    """Full matrix, including explicit per-file-type verdicts."""
    rows: list[dict[str, Any]] = []
    for record in MODEL_COMPATIBILITY.values():
        row = record.as_dict()
        row["file_types"] = {
            file_type: ("supported" if record.supports(file_type) else "unsupported")
            for file_type in KNOWN_FILE_TYPES
        }
        rows.append(row)
    return rows
