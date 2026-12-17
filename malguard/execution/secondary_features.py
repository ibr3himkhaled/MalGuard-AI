"""Secondary feature extraction that belongs inside the analysis worker.

The universal analyzer already runs in a supervised worker process. The
format-dedicated models used to re-read the same upload in the API process to
build a second feature vector (and the similarity fingerprinter read it again).
This module builds those values once, beside the analyzer, so the API process
only scores them. Nothing here opens a network socket or executes the sample.
"""

from __future__ import annotations

import io
import zipfile
from pathlib import Path
from typing import Any

#: Legacy PowerPoint family suffixes. Kept equal to the executor's serving gate;
#: the worker only precomputes features for the family that gate accepts.
LEGACY_PPT_SUFFIXES = frozenset({".ppt", ".pps", ".ppa", ".ppam", ".pot"})


def is_presentationml_package(raw: bytes) -> bool:
    """Whether raw bytes are an OPC package that is actually a PowerPoint deck."""
    if not raw.startswith(b"PK\x03\x04"):
        return False
    from malguard.security.limits import inspect_zip_metadata

    if inspect_zip_metadata(raw).truncated:
        return False
    try:
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            names = archive.namelist()
            if "[Content_Types].xml" in names:
                if b"presentationml" in archive.read("[Content_Types].xml"):
                    return True
            return any(name.startswith("ppt/") for name in names)
    except Exception:  # noqa: BLE001 - unreadable packages are withheld, not scored
        return False


def pe_subtype(features: dict[str, Any], file_type: str) -> str | None:
    if file_type != "pe":
        return None
    try:
        from malguard.ml.pe_subtypes import detect_pe_subtype

        return detect_pe_subtype(features).subtype.value
    except Exception:  # noqa: BLE001 - naming must never fail the job
        return None


def _read(path: Path) -> bytes:
    return path.read_bytes()


def _legacy_document(path: Path) -> dict[str, Any]:
    from malguard.ml.document_malware_features import (
        extract_document_malware_features,
    )

    return extract_document_malware_features(_read(path))


def _legacy_ppt(path: Path) -> dict[str, Any]:
    from malguard.ml.powerpoint_features import extract_ppt_features

    return extract_ppt_features(_read(path))


def _ooxml(path: Path) -> dict[str, Any]:
    from malguard.analyzers.ooxml.package import inspect_package
    from malguard.ml.ooxml_document_features import features_from_summary
    from malguard.ml.ooxml_document_schema import TARGET_BY_SUBTYPE

    summary = inspect_package(path)
    subtype = (summary.subtype or "").strip().lower()
    features = (
        features_from_summary(summary, subtype)
        if subtype in TARGET_BY_SUBTYPE
        else None
    )
    presentationml = is_presentationml_package(_read(path))
    return {
        "package_readable": summary.package_readable,
        "subtype": summary.subtype,
        "has_content_types": summary.has_content_types,
        "content_types_readable": summary.content_types_readable,
        "root_part_present": summary.root_part_present,
        # Completeness travels with the section: a package whose central
        # directory walk stopped at a budget must never be scored as though the
        # missing members did not exist.
        "limits_truncated": summary.limits_truncated,
        "truncated_reason": summary.truncated_reason,
        "is_presentationml": presentationml,
        "features": features,
        "pptx_features": _section(_pptx, path) if presentationml else None,
    }


def _pptx(path: Path) -> dict[str, Any]:
    from malguard.ml.powerpoint_features import extract_pptx_features

    return extract_pptx_features(_read(path))


def _msi(path: Path) -> dict[str, Any]:
    from malguard.analyzers.msi.package import inspect_msi_file
    from malguard.ml.msi_document_features import extract_msi_ml_features

    summary = inspect_msi_file(path)
    features = (
        extract_msi_ml_features(path)
        if summary.inventory_readable and summary.confirmed
        else None
    )
    return {
        "inventory_readable": summary.inventory_readable,
        "confirmed": summary.confirmed,
        "features": features,
    }


def _archive(path: Path) -> dict[str, Any]:
    from malguard.analyzers.archive.format import detect_archive_format
    from malguard.ml.archive_7z_features import extract_sevenzip_features_with_status
    from malguard.ml.archive_gzip_features import extract_gzip_features_with_status
    from malguard.ml.archive_rar_features import extract_rar_features_with_status
    from malguard.ml.archive_tar_features import extract_tar_features_with_status
    from malguard.ml.archive_zip_features import extract_zip_features_with_status

    detected = detect_archive_format(path)
    fmt = "sevenzip" if detected == "7z" else detected
    extractors = {
        "zip": extract_zip_features_with_status,
        "rar": extract_rar_features_with_status,
        "sevenzip": extract_sevenzip_features_with_status,
        "tar": extract_tar_features_with_status,
        "gzip": extract_gzip_features_with_status,
    }
    if fmt not in extractors:
        return {
            "format": fmt,
            "features": None,
            "extraction": None,
            "extraction_provenance": None,
        }
    features, status = extractors[fmt](path)
    from malguard.ml.archive_schemas import build_archive_extraction_record

    # The status travels beside the vector: a partial walk must never look
    # like a complete one to the model gate.
    provenance = build_archive_extraction_record(
        fmt,
        features,
        readable=bool(status.readable),
        truncated=bool(status.truncated),
        reason=status.reason,
    )
    return {
        "format": fmt,
        "features": features,
        "extraction": status.to_dict(),
        "extraction_provenance": provenance,
    }


def _fingerprints(
    path: Path, features: dict[str, Any], file_type: str
) -> list[dict[str, Any]]:
    from malguard.forensics.similarity import SimilarityFingerprinter

    fps = SimilarityFingerprinter().fingerprint(
        data=_read(path),
        features=features,
        file_type=file_type,
        file_subtype=pe_subtype(features, file_type),
    )
    return [
        {
            "algorithm": fp.algorithm,
            "algorithm_version": fp.algorithm_version,
            "fingerprint_value": fp.fingerprint_value,
            "similarity_threshold": fp.similarity_threshold,
            "feature_summary": fp.feature_summary,
        }
        for fp in fps
    ]


def _section(fn, *args) -> Any:
    try:
        return fn(*args)
    except Exception as exc:  # noqa: BLE001 - one parser must not stop the rest
        return {"_error": f"{type(exc).__name__}: {exc}"}


def collect_secondary_features(
    path: Path, file_name: str, file_type: str, features: dict[str, Any]
) -> dict[str, Any]:
    """Build every secondary artifact the API would otherwise recompute.

    Each section is independent: one parser's failure is recorded against that
    section and never prevents the others (or the analysis) from completing.
    """
    suffix = Path(file_name or "").suffix.lower()
    sections: dict[str, Any] = {}

    if file_type == "legacy_office":
        if suffix in {".doc", ".xls"}:
            sections["legacy_document"] = _section(_legacy_document, path)
        elif suffix in LEGACY_PPT_SUFFIXES:
            sections["legacy_ppt"] = _section(_legacy_ppt, path)
    elif file_type == "ooxml":
        sections["ooxml"] = _section(_ooxml, path)
    elif file_type == "msi":
        sections["msi"] = _section(_msi, path)
    elif file_type == "archive":
        sections["archive"] = _section(_archive, path)

    try:
        sections["fingerprints"] = _fingerprints(path, features, file_type)
    except Exception as exc:  # noqa: BLE001 - fingerprinting is best-effort
        sections["fingerprints_error"] = f"{type(exc).__name__}: {exc}"

    return sections


def section_error(value: Any) -> str | None:
    """The recorded error for one section, when it is a failure envelope."""
    if isinstance(value, dict):
        error = value.get("_error")
        if isinstance(error, str) and error:
            return error
    return None


def precomputed_section(
    secondary: dict[str, Any] | None, name: str, label: str
) -> tuple[dict[str, Any] | None, str | None]:
    """Resolve one worker-produced section without falling back to a re-parse.

    ``(None, None)`` means no worker bundle was supplied at all (an injected or
    legacy worker), which is the only case where the executor may still parse
    the upload itself. Once a bundle exists, a missing or failed section is an
    explicit unavailability: re-reading the untrusted file in the API process
    after the worker already failed would defeat the isolation boundary.
    """
    if secondary is None:
        return None, None
    bundle_error = section_error(secondary)
    if bundle_error:
        return None, f"{label} features unavailable: {bundle_error}"
    value = secondary.get(name)
    if not isinstance(value, dict):
        return None, f"worker did not provide {label} features"
    error = section_error(value)
    if error:
        return None, f"{label} feature extraction failed: {error}"
    return value, None


def collect_with_errors(*args, **kwargs) -> dict[str, Any]:
    """Collect sections, turning a whole-section failure into an explicit error."""
    try:
        return collect_secondary_features(*args, **kwargs)
    except Exception as exc:  # noqa: BLE001 - the caller records the reason
        return {"_error": f"{type(exc).__name__}: {exc}"}
