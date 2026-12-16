from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any


class DeobfuscationStatus(str, Enum):
    NOT_DETECTED = "not_detected"
    DETECTED = "detected"
    SUCCESS = "success"
    PARTIAL = "partial"
    UNSUPPORTED = "unsupported"
    FAILED = "failed"
    LIMIT_REACHED = "limit_reached"


@dataclass
class DeobfuscationLimits:
    max_depth: int = 4
    max_decoded_bytes: int = 256 * 1024
    max_input_bytes: int = 1024 * 1024
    max_processing_seconds: float = 2.0
    max_extracted_strings: int = 64
    max_decode_attempts: int = 32

    def clamp(self) -> "DeobfuscationLimits":
        # Hard safety caps: config may be stricter, never looser.
        return DeobfuscationLimits(
            max_depth=max(1, min(self.max_depth, 8)),
            max_decoded_bytes=max(1024, min(self.max_decoded_bytes, 1024 * 1024)),
            max_input_bytes=max(1024, min(self.max_input_bytes, 4 * 1024 * 1024)),
            max_processing_seconds=max(0.1, min(self.max_processing_seconds, 5.0)),
            max_extracted_strings=max(1, min(self.max_extracted_strings, 256)),
            max_decode_attempts=max(1, min(self.max_decode_attempts, 128)),
        )


@dataclass
class DecodingLayer:
    technique: str
    status: DeobfuscationStatus
    input_hash: str
    output_hash: str | None = None
    input_size: int = 0
    output_size: int | None = None
    depth: int = 0
    source_location: str | None = None
    details: str | None = None
    warnings: list[str] = field(default_factory=list)
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def to_dict(self) -> dict[str, Any]:
        return {
            "technique": self.technique,
            "status": self.status.value,
            "input_hash": self.input_hash,
            "output_hash": self.output_hash,
            "input_size": self.input_size,
            "output_size": self.output_size,
            "depth": self.depth,
            "source_location": self.source_location,
            "details": self.details,
            "warnings": list(self.warnings),
            "timestamp": self.timestamp,
        }


@dataclass
class DeobfuscationFinding:
    finding_type: str
    severity: str
    description: str
    technique: str | None = None
    status: DeobfuscationStatus = DeobfuscationStatus.DETECTED
    source: str = "original"
    location: str | None = None
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "finding_type": self.finding_type,
            "severity": self.severity,
            "description": self.description,
            "technique": self.technique,
            "status": self.status.value,
            "source": self.source,
            "location": self.location,
            "details": dict(self.details),
        }


@dataclass
class DeobfuscationResult:
    analysis_id: str | None
    file_type: str
    #: Content language of the submitted script (``batch`` for a Batch wrapper
    #: that invokes PowerShell). The decoder-selection language used to be
    #: stored here; it is now :attr:`decoder_language`, so a wrapper's embedded
    #: interpreter can no longer masquerade as the file language.
    detected_language: str | None
    original_hash: str
    #: Alias of :attr:`detected_language` named for the semantic it carries.
    primary_language: str | None = None
    #: Interpreter executables the submitted script verifiably invokes. Empty
    #: means the scan ran and found none; ``None`` means it was not recorded.
    embedded_interpreters: list[str] | None = None
    #: Language whose decoder table was applied (``powershell`` for a Batch
    #: wrapper with a verified PowerShell invocation), or ``None``.
    decoder_language: str | None = None
    #: Language of successfully decoded *usable* text only. Unusable decoded
    #: bytes are a byte-level observation and are never given a language.
    decoded_content_language: str | None = None
    decoded_content_language_reason: str = "no_decode"
    status: DeobfuscationStatus = DeobfuscationStatus.NOT_DETECTED
    #: Explicit account of the VBA inspection, separate from ``status``:
    #: ``absent`` (membership says there is no project), ``inspected`` (the
    #: parser ran), ``parser_unavailable`` (project present, source not read),
    #: ``malformed`` (the package directory could not be read) or ``skipped``.
    vba_inspection: str | None = None
    obfuscation_detected: bool = False
    decoded: bool = False
    #: True when the decoded bytes also look like usable text. ``decoded``
    #: alone only says a transformation produced bytes; a binary blob decoded
    #: as latin-1 is not recovered script text.
    decoded_usable_text: bool = True
    partially_decoded: bool = False
    decoded_content: str | None = None
    decoded_hash: str | None = None
    decoded_size: int | None = None
    depth_reached: int = 0
    techniques_applied: list[str] = field(default_factory=list)
    layers: list[DecodingLayer] = field(default_factory=list)
    findings: list[DeobfuscationFinding] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    limit_reached: str | None = None
    source_location: str | None = None
    transformation_sequence: list[str] = field(default_factory=list)
    extracted_strings_count: int = 0
    decode_attempts: int = 0
    processing_ms: float | None = None
    original_content_preserved: bool = True

    @property
    def has_decoded_content(self) -> bool:
        return bool(self.decoded_content and self.decoded and self.decoded_usable_text)

    def to_dict(self) -> dict[str, Any]:
        return {
            "analysis_id": self.analysis_id,
            "file_type": self.file_type,
            "detected_language": self.detected_language,
            "primary_language": self.primary_language,
            "embedded_interpreters": (
                None
                if self.embedded_interpreters is None
                else list(self.embedded_interpreters)
            ),
            "decoder_language": self.decoder_language,
            "decoded_content_language": self.decoded_content_language,
            "decoded_content_language_reason": self.decoded_content_language_reason,
            "original_hash": self.original_hash,
            "status": self.status.value,
            "vba_inspection": self.vba_inspection,
            "obfuscation_detected": self.obfuscation_detected,
            "decoded": self.decoded,
            "decoded_usable_text": self.decoded_usable_text,
            "partially_decoded": self.partially_decoded,
            "decoded_content": self.decoded_content,
            "decoded_hash": self.decoded_hash,
            "decoded_size": self.decoded_size,
            "depth_reached": self.depth_reached,
            "techniques_applied": list(self.techniques_applied),
            "layers": [layer.to_dict() for layer in self.layers],
            "findings": [f.to_dict() for f in self.findings],
            "warnings": list(self.warnings),
            "errors": list(self.errors),
            "limit_reached": self.limit_reached,
            "source_location": self.source_location,
            "transformation_sequence": list(self.transformation_sequence),
            "extracted_strings_count": self.extracted_strings_count,
            "decode_attempts": self.decode_attempts,
            "processing_ms": self.processing_ms,
            "original_content_preserved": self.original_content_preserved,
        }
