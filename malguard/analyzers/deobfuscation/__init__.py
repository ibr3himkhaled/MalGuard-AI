"""Bounded, static-only deobfuscation for scripts and Office macros.

Decoded content is inert text/bytes. This package never executes code, never
contacts extracted indicators, and never mutates the original upload.
"""

from .engine import DeobfuscationEngine, deobfuscate_content
from .models import (
    DecodingLayer,
    DeobfuscationFinding,
    DeobfuscationLimits,
    DeobfuscationResult,
    DeobfuscationStatus,
)

def run_static_deobfuscation(file_path, *, file_type: str, analysis_id: str | None = None):
    """Bounded static-only deobfuscation. Returns dict or None; never executes content."""
    try:
        from pathlib import Path

        limits = DeobfuscationLimits()
        result = DeobfuscationEngine(limits).deobfuscate_file(
            Path(file_path), file_type=file_type, analysis_id=analysis_id
        )
        return result.to_dict() if result is not None else None
    except Exception:  # noqa: BLE001 - deobfuscation must not fail analysis
        return {
            "analysis_id": analysis_id,
            "file_type": file_type,
            "detected_language": None,
            "original_hash": "",
            "status": DeobfuscationStatus.FAILED.value,
            "vba_inspection": None,
            "obfuscation_detected": False,
            "decoded": False,
            "decoded_usable_text": False,
            "partially_decoded": False,
            "decoded_content": None,
            "warnings": [],
            "errors": ["deobfuscation_failed"],
            "limit_reached": None,
            "original_content_preserved": True,
        }


__all__ = [
    "DeobfuscationEngine",
    "deobfuscate_content",
    "DecodingLayer",
    "DeobfuscationFinding",
    "DeobfuscationLimits",
    "DeobfuscationResult",
    "DeobfuscationStatus",
    "run_static_deobfuscation",
]
