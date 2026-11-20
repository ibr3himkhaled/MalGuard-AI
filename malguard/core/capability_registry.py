"""Unified capability registry for file-type analysis support.

This module is the single source of truth for what the application can actually do.
It consolidates information from the analyzer router, compatibility matrix,
model registry, and validation layer into one queryable interface.

Both the frontend (dashboard) and backend (API/worker) should read from here
rather than maintaining independent hardcoded lists.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from malguard.common.constants import FileType
from malguard.execution.worker import _ALL_ANALYZED_TYPES

__all__ = [
    "AnalysisCapability",
    "CapabilityRegistry",
    "capability_registry",
]


@dataclass(frozen=True)
class AnalysisCapability:
    """What analysis modes are actually supported for a file type.

    Each field answers a specific question. A value of False/None means
    the capability is unavailable; the reason should be documented in
    ``notes`` for operator visibility.
    """

    file_type: str
    display_name: str

    # Static analysis
    has_static_analyzer: bool
    static_features: tuple[str, ...]  # Feature categories produced

    # Dynamic analysis
    has_dynamic_analysis: bool
    dynamic_environment: str | None  # e.g., "windows_sandbox", "android_emulator"
    dynamic_limitations: str | None

    # AI-assisted static scoring
    has_ai_static: bool
    ai_static_model: str | None
    ai_static_evidence_class: str | None

    # AI-assisted dynamic scoring
    has_ai_dynamic: bool
    ai_dynamic_model: str | None

    # Hybrid orchestration
    supports_hybrid: bool
    hybrid_notes: str | None

    # Overall status
    operational: bool
    notes: tuple[str, ...] = ()


class CapabilityRegistry:
    """Queryable registry of per-format analysis capabilities.

    Constructed from the actual implementation state:
    - Analyzer router (which analyzers exist)
    - Compatibility matrix (which models claim which formats)
    - Model registry (which models are active)
    - Worker's _ALL_ANALYZED_TYPES (which formats the worker handles)
    """

    def __init__(self) -> None:
        self._capabilities: dict[str, AnalysisCapability] = {}
        self._build()

    def _build(self) -> None:
        """Build capability records from implementation state."""
        # Static analyzer presence from worker
        analyzed_types = _ALL_ANALYZED_TYPES

        # Define capability records
        records = [
            AnalysisCapability(
                file_type=FileType.PE.value,
                display_name="Windows Executable (PE)",
                has_static_analyzer=FileType.PE.value in analyzed_types,
                static_features=("header", "sections", "imports", "exports", "resources",
                                "universal_ember2024", "pe_contract"),
                has_dynamic_analysis=False,
                dynamic_environment=None,
                dynamic_limitations="No Windows sandbox integration implemented",
                has_ai_static=True,
                ai_static_model=(
                    "win32_candidate v0.3.0 (Win32) + win64_candidate v0.3.0 (Win64) "
                    "+ dotnet_candidate v0.1.0 (.NET, experimental, inactive)"
                ),
                ai_static_evidence_class="A (Win32), A (Win64), A (Dot_Net) per rebaseline",
                has_ai_dynamic=False,
                ai_dynamic_model=None,
                supports_hybrid=False,
                hybrid_notes="Dynamic analysis unavailable; hybrid not possible",
                operational=True,
                notes=("PE analysis fully operational; ML routing by subtype",
                       "Win32: win32_candidate v0.3.0 (active)",
                       "Win64: win64_candidate v0.3.0 (active)",
                       ".NET: dotnet_candidate v0.1.0 (validated, activation-gated)",
                       "Subtype routing gate: ExperimentalCandidateInactive / "
                       "PESubtypeNotValidated / PESubtypeIndeterminate"),
            ),
            AnalysisCapability(
                file_type=FileType.APK.value,
                display_name="Android Package (APK)",
                has_static_analyzer=FileType.APK.value in analyzed_types,
                static_features=("manifest", "permissions", "components", "certificates",
                                "universal_ember2024"),
                has_dynamic_analysis=False,
                dynamic_environment=None,
                dynamic_limitations="No Android emulator/sandbox integration",
                has_ai_static=True,
                ai_static_model="xgboost v0.3.0 (experimental, inactive)",
                ai_static_evidence_class="D (LAMDA temporal test, experimental)",
                has_ai_dynamic=False,
                ai_dynamic_model=None,
                supports_hybrid=False,
                hybrid_notes="Dynamic analysis unavailable; hybrid not possible",
                operational=True,
                notes=("APK static analysis operational; AI scoring via experimental "
                       "v0.3.0 candidate (is_active=false)",
                       "Universal model no longer scores APK; v0.3.0 uses 4,556 LAMDA features"),
            ),
            AnalysisCapability(
                file_type=FileType.PDF.value,
                display_name="PDF Document",
                has_static_analyzer=FileType.PDF.value in analyzed_types,
                static_features=("structure", "objects", "streams", "javascript",
                                "embedded_files", "universal_ember2024"),
                has_dynamic_analysis=False,
                dynamic_environment=None,
                dynamic_limitations="No document sandbox integration",
                has_ai_static=True,
                ai_static_model="xgboost v1.0 (universal)",
                ai_static_evidence_class="A (PDF heldout test, 6k samples, rebaseline)",
                has_ai_dynamic=False,
                ai_dynamic_model=None,
                supports_hybrid=False,
                hybrid_notes="Dynamic analysis unavailable; hybrid not possible",
                operational=True,
                notes=("PDF static + AI scoring operational (M43.1/M44.1)",
                       "Universal model scores PDF via 231-feature contract"),
            ),
            AnalysisCapability(
                file_type=FileType.SCRIPT.value,
                display_name="Script (PowerShell, Batch, JS, VBS, WSF)",
                has_static_analyzer=FileType.SCRIPT.value in analyzed_types,
                static_features=("syntax", "obfuscation", "api_calls", "urls", "strings",
                                "entropy", "risk_indicators"),
                has_dynamic_analysis=False,
                dynamic_environment=None,
                dynamic_limitations="No script execution sandbox",
                has_ai_static=False,
                ai_static_model=None,
                ai_static_evidence_class="None",
                has_ai_dynamic=False,
                ai_dynamic_model=None,
                supports_hybrid=False,
                hybrid_notes="No AI model for scripts; no dynamic environment",
                operational=True,
                notes=("Static analysis only; no ML classification available",
                       "Risk scoring via rule-based engine only"),
            ),
            AnalysisCapability(
                file_type=FileType.ARCHIVE.value,
                display_name="Archive (ZIP, RAR, 7z, TAR, GZ)",
                has_static_analyzer=FileType.ARCHIVE.value in analyzed_types,
                static_features=("listing", "nesting", "compression_ratio", "entropy",
                                "file_types", "executables"),
                has_dynamic_analysis=False,
                dynamic_environment=None,
                dynamic_limitations="No archive extraction sandbox",
                has_ai_static=False,
                ai_static_model=None,
                ai_static_evidence_class="None",
                has_ai_dynamic=False,
                ai_dynamic_model=None,
                supports_hybrid=False,
                hybrid_notes="No AI model for archives; no dynamic environment",
                operational=True,
                notes=("Static analysis only; archives never scored by ML",
                       "Contents can be recursively analyzed if extracted"),
            ),
            AnalysisCapability(
                file_type=FileType.OOXML.value,
                display_name="Office Open XML (.docx, .xlsx, .pptx)",
                has_static_analyzer=FileType.OOXML.value in analyzed_types,
                static_features=("package_structure", "macros", "embedded_objects",
                                "activex", "external_refs", "vba_projects"),
                has_dynamic_analysis=False,
                dynamic_environment=None,
                dynamic_limitations="No Office document sandbox",
                has_ai_static=False,
                ai_static_model=None,
                ai_static_evidence_class="None",
                has_ai_dynamic=False,
                ai_dynamic_model=None,
                supports_hybrid=False,
                hybrid_notes="No AI model for OOXML; no dynamic environment",
                operational=True,
                notes=("Static analysis only; macros and objects counted, never executed",
                       "No ML classification available"),
            ),
            AnalysisCapability(
                file_type=FileType.LEGACY_OFFICE.value,
                display_name="Legacy Office (.doc, .xls, .ppt)",
                has_static_analyzer=FileType.LEGACY_OFFICE.value in analyzed_types,
                static_features=("cfb_directory", "vba_storages", "embedded_objects",
                                "subtype_evidence", "summary_info"),
                has_dynamic_analysis=False,
                dynamic_environment=None,
                dynamic_limitations="No Legacy Office sandbox",
                has_ai_static=False,
                ai_static_model=None,
                ai_static_evidence_class="None",
                has_ai_dynamic=False,
                ai_dynamic_model=None,
                supports_hybrid=False,
                hybrid_notes="No AI model for Legacy Office; no dynamic environment",
                operational=True,
                notes=("Static analysis only; CFB directory inspected by name only",
                       "No stream bodies read, no ML classification"),
            ),
            AnalysisCapability(
                file_type=FileType.RTF.value,
                display_name="Rich Text Format (.rtf)",
                has_static_analyzer=FileType.RTF.value in analyzed_types,
                static_features=("objects", "fields", "images", "binaries", "urls",
                                "obfuscation", "risk_indicators"),
                has_dynamic_analysis=False,
                dynamic_environment=None,
                dynamic_limitations="No RTF rendering sandbox",
                has_ai_static=False,
                ai_static_model=None,
                ai_static_evidence_class="None",
                has_ai_dynamic=False,
                ai_dynamic_model=None,
                supports_hybrid=False,
                hybrid_notes="No AI model for RTF; no dynamic environment",
                operational=True,
                notes=("Static analysis only; markup scanned, objects never opened",
                       "No ML classification available"),
            ),
            AnalysisCapability(
                file_type=FileType.ODF.value,
                display_name="OpenDocument (.odt, .ods, .odp)",
                has_static_analyzer=FileType.ODF.value in analyzed_types,
                static_features=("mimetype", "scripts", "listeners", "embedded_objects",
                                "external_refs", "basic_libraries"),
                has_dynamic_analysis=False,
                dynamic_environment=None,
                dynamic_limitations="No ODF sandbox",
                has_ai_static=False,
                ai_static_model=None,
                ai_static_evidence_class="None",
                has_ai_dynamic=False,
                ai_dynamic_model=None,
                supports_hybrid=False,
                hybrid_notes="No AI model for ODF; no dynamic environment",
                operational=True,
                notes=("Static analysis only; package inspected in-memory",
                       "No ML classification available"),
            ),
            AnalysisCapability(
                file_type=FileType.ELF.value,
                display_name="Linux ELF (.elf, .so)",
                has_static_analyzer=FileType.ELF.value in analyzed_types,
                static_features=("header", "program_headers", "section_headers",
                                "dynamic_tags", "symbols", "strings", "imports"),
                has_dynamic_analysis=False,
                dynamic_environment=None,
                dynamic_limitations="No Linux sandbox/emulator",
                has_ai_static=False,
                ai_static_model="ELF candidate (experimental, inactive)",
                ai_static_evidence_class="None",
                has_ai_dynamic=False,
                ai_dynamic_model=None,
                supports_hybrid=False,
                hybrid_notes="ELF model candidate exists but inactive; no dynamic environment",
                operational=True,
                notes=("Static structural analysis only; ELF model candidate inactive",
                       "Compatibility matrix refuses ELF for universal model"),
            ),
            AnalysisCapability(
                file_type=FileType.MSI.value,
                display_name="Windows Installer (.msi)",
                has_static_analyzer=FileType.MSI.value in analyzed_types,
                static_features=("cfb_directory", "database_streams", "tables",
                                "summary_info", "custom_actions"),
                has_dynamic_analysis=False,
                dynamic_environment=None,
                dynamic_limitations="No MSI execution sandbox",
                has_ai_static=False,
                ai_static_model=None,
                ai_static_evidence_class="None",
                has_ai_dynamic=False,
                ai_dynamic_model=None,
                supports_hybrid=False,
                hybrid_notes="No AI model for MSI; no dynamic environment",
                operational=True,
                notes=("Static analysis only; CFB directory + database streams inspected",
                       "No table rows decoded, no Custom Actions executed, no ML classification"),
            ),
        ]

        for rec in records:
            self._capabilities[rec.file_type] = rec

    def get(self, file_type: str) -> AnalysisCapability | None:
        """Get capability record for a file type."""
        return self._capabilities.get(file_type)

    def all(self) -> tuple[AnalysisCapability, ...]:
        """All capability records."""
        return tuple(self._capabilities.values())

    def operational_types(self) -> tuple[str, ...]:
        """File types with at least static analysis operational."""
        return tuple(
            ft for ft, cap in self._capabilities.items() if cap.operational
        )

    def ai_static_types(self) -> tuple[str, ...]:
        """File types with AI static scoring available."""
        return tuple(
            ft for ft, cap in self._capabilities.items() if cap.has_ai_static
        )

    def to_summary(self) -> list[dict[str, Any]]:
        """JSON-serializable summary for API/frontend."""
        return [
            {
                "file_type": cap.file_type,
                "display_name": cap.display_name,
                "static_analysis": {
                    "available": cap.has_static_analyzer,
                    "features": list(cap.static_features),
                },
                "dynamic_analysis": {
                    "available": cap.has_dynamic_analysis,
                    "environment": cap.dynamic_environment,
                    "limitations": cap.dynamic_limitations,
                },
                "ai_static": {
                    "available": cap.has_ai_static,
                    "model": cap.ai_static_model,
                    "evidence_class": cap.ai_static_evidence_class,
                },
                "ai_dynamic": {
                    "available": cap.has_ai_dynamic,
                    "model": cap.ai_dynamic_model,
                },
                "hybrid": {
                    "available": cap.supports_hybrid,
                    "notes": cap.hybrid_notes,
                },
                "operational": cap.operational,
                "notes": list(cap.notes),
            }
            for cap in self._capabilities.values()
        ]


capability_registry = CapabilityRegistry()
