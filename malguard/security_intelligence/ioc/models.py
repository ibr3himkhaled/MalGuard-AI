"""IOC (Indicator of Compromise) models for MalGuard.

Represents extracted indicators with full provenance: original source,
file offset, extraction method, normalized value, validation status,
and confidence. Defanging is presentation-only; the normalized original
is always preserved.
"""

from __future__ import annotations

from enum import Enum
from typing import Any


class IndicatorType(str, Enum):
    """Supported IOC indicator types."""

    SHA256 = "sha256"
    SHA1 = "sha1"
    MD5 = "md5"
    IPV4 = "ipv4"
    IPV6 = "ipv6"
    DOMAIN = "domain"
    URL = "url"
    EMAIL = "email"
    CERT_FINGERPRINT = "cert_fingerprint"
    PE_IMPORT_HASH = "pe_import_hash"
    FILE_PATH = "file_path"
    REGISTRY_KEY = "registry_key"
    MUTEX = "mutex"
    NETWORK_ENDPOINT = "network_endpoint"


class ValidationStatus(str, Enum):
    """Validation status of an IOC."""

    VALID = "valid"
    INVALID = "invalid"
    UNVERIFIED = "unverified"
    WARNING_LIST_MATCH = "warning_list_match"


class IOC:
    """One extracted indicator of compromise.

    ``original_value`` is the value exactly as observed in the file.
    ``normalized_value`` is the normalized form used for comparison.
    ``defanged`` is the presentation-safe form (never used for matching).

    ``extraction_method`` describes how the IOC was found (e.g.,
    "pe_import_table", "url_scan", "string_extraction").
    ``context`` is a bounded surrounding string (never the full file).
    """

    def __init__(
        self,
        *,
        indicator_type: IndicatorType | str,
        original_value: str,
        normalized_value: str | None = None,
        defanged: str | None = None,
        source: str = "",
        source_reference: str | None = None,
        extraction_method: str | None = None,
        file_offset: int | None = None,
        file_region: str | None = None,
        context: str | None = None,
        associated_file_hash: str | None = None,
        first_observed: str | None = None,
        validation_status: ValidationStatus | str = ValidationStatus.UNVERIFIED,
        confidence: str = "unverified",
        confidence_basis: str | None = None,
        external_reference: str | None = None,
        related_evidence_ids: list[str] | None = None,
        tags: list[str] | None = None,
        content_origin: str = "original",
        decoding_depth: int | None = None,
        decoding_technique: str | None = None,
        transformation_sequence: list[str] | None = None,
        source_location: str | None = None,
    ):
        from datetime import datetime, timezone

        self.indicator_type = (
            indicator_type.value if isinstance(indicator_type, IndicatorType) else indicator_type
        )
        self.original_value = original_value
        self.normalized_value = normalized_value or original_value
        self.defanged = defanged or original_value
        self.source = source
        self.source_reference = source_reference
        self.extraction_method = extraction_method
        self.file_offset = file_offset
        self.file_region = file_region
        self.context = context
        self.associated_file_hash = associated_file_hash
        self.first_observed = first_observed or datetime.now(timezone.utc).isoformat()
        self.validation_status = (
            validation_status.value if isinstance(validation_status, ValidationStatus) else validation_status
        )
        self.confidence = confidence
        self.confidence_basis = confidence_basis
        self.external_reference = external_reference
        self.related_evidence_ids = related_evidence_ids or []
        self.tags = tags or []
        # Provenance for decoded-content extraction. Original vs decoded IOCs must
        # remain distinguishable; decoded content never contacts external systems.
        self.content_origin = content_origin  # original | decoded
        self.decoding_depth = decoding_depth
        self.decoding_technique = decoding_technique
        self.transformation_sequence = list(transformation_sequence or [])
        self.source_location = source_location

    def to_dict(self) -> dict[str, Any]:
        return {
            "indicator_type": self.indicator_type,
            "original_value": self.original_value,
            "normalized_value": self.normalized_value,
            "defanged": self.defanged,
            "source": self.source,
            "source_reference": self.source_reference,
            "extraction_method": self.extraction_method,
            "file_offset": self.file_offset,
            "file_region": self.file_region,
            "context": self.context,
            "associated_file_hash": self.associated_file_hash,
            "first_observed": self.first_observed,
            "validation_status": self.validation_status,
            "confidence": self.confidence,
            "confidence_basis": self.confidence_basis,
            "external_reference": self.external_reference,
            "related_evidence_ids": self.related_evidence_ids,
            "tags": self.tags,
            "content_origin": getattr(self, "content_origin", "original"),
            "decoding_depth": getattr(self, "decoding_depth", None),
            "decoding_technique": getattr(self, "decoding_technique", None),
            "transformation_sequence": list(getattr(self, "transformation_sequence", [])),
            "source_location": getattr(self, "source_location", None),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "IOC":
        ioc = cls(
            indicator_type=data.get("indicator_type"),
            original_value=data.get("original_value", ""),
            normalized_value=data.get("normalized_value"),
            defanged=data.get("defanged"),
            source=data.get("source", ""),
            source_reference=data.get("source_reference"),
            extraction_method=data.get("extraction_method"),
            file_offset=data.get("file_offset"),
            file_region=data.get("file_region"),
            context=data.get("context"),
            associated_file_hash=data.get("associated_file_hash"),
            first_observed=data.get("first_observed"),
            validation_status=data.get("validation_status") or ValidationStatus.UNVERIFIED,
            confidence=data.get("confidence") or "unverified",
            confidence_basis=data.get("confidence_basis"),
            external_reference=data.get("external_reference"),
            related_evidence_ids=data.get("related_evidence_ids", []),
            tags=data.get("tags", []),
            content_origin=data.get("content_origin", "original"),
            decoding_depth=data.get("decoding_depth"),
            decoding_technique=data.get("decoding_technique"),
            transformation_sequence=data.get("transformation_sequence"),
            source_location=data.get("source_location"),
        )
        return ioc


__all__ = ["IndicatorType", "ValidationStatus", "IOC"]
