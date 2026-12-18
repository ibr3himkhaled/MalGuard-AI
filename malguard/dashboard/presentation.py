"""Read-only presentation data derived from MalGuard's production registries."""

from __future__ import annotations

import re
from typing import AbstractSet, Any, Sequence

from malguard.api.routes.health import SERVICE_VERSION
from malguard.common.constants import (
    APK_EXTENSIONS,
    ARCHIVE_EXTENSIONS,
    ELF_EXTENSIONS,
    LEGACY_OFFICE_EXTENSIONS,
    MSI_EXTENSIONS,
    OOXML_EXTENSIONS,
    PDF_EXTENSIONS,
    PE_EXTENSIONS,
    SCRIPT_EXTENSIONS,
    FileType,
)
from malguard.core.capability_registry import capability_registry
from malguard.ml.compatibility import get_compatibility
from malguard.ml.dedicated_inference import dedicated_capabilities
from malguard.ml.model_selection import (
    ROUTE_FILE_TYPES,
    ModelSelectionManager,
)
from malguard.ml.unified_matrix import build_matrix
from malguard.security_intelligence.threat_intelligence.misp import MISPConfig

#: Office document formats surfaced on the upload page as *planned* inputs.
#: Empty today: every Office naming that used to live here has landed its
#: static-analysis capability (.doc/.xls/.ppt, and now .msi) and left this
#: list. The tuple stays so ``PLANNED_UPLOADS`` keeps its shape; it must stay
#: apart from the shared extension sets this list was checked against:
#: ``ALL_EXTENSIONS`` (and therefore the upload sanitizer) only ever reads the
#: shared sets.
#: Display-name mapping for ML candidates shown to users.
#: Keys are internal candidate names (from sidecars / registry / dedicated
#: inference services); values are the user-facing display names. Internal
#: identifiers, artifact filenames, routes, and database records are NOT
#: changed -- this mapping is applied only at the presentation layer.
CANDIDATE_DISPLAY_NAMES: dict[str, str] = {
    "win32_candidate": "windows_candidate_v3.0.0",
    "pdf_xgboost_unified_candidate": "pdf_candidate_v1.0.0",
    "docm_ooxml_lightgbm_unified_candidate": "office documents_candidate_v1.0.0",
    "legacy_office_lightgbm_unified_candidate": "legacy documents_candidate_v1.0.0",
    "elf_random_forest_unified_candidate": "linux_candidate_v1.0.0",
    "msi_candidate": "windows installer_candidate_v2.0.0",
    "gzip_random_forest_unified_candidate": "archives_candidate_v3.0.0",
    # Canonical APK candidate id (sidecar name); the versioned artifact label
    # is kept for records written before the identity was unified.
    "apk_candidate": "android_candidate_v3.0.0",
    "apk_candidate_v0.3.0": "android_candidate_v3.0.0",
}


def display_candidate_name(internal_name: str | None) -> str | None:
    """Return the user-facing display name for an internal candidate name.

    Unmapped names are returned unchanged, so unknown or experimental
    candidates keep their existing display behaviour.
    """
    if internal_name is None:
        return None
    return CANDIDATE_DISPLAY_NAMES.get(internal_name, internal_name)


PLANNED_DOCUMENT_EXTENSIONS: tuple[str, ...] = ()


def _types_in_order(order: Sequence[str], members: AbstractSet[str]) -> tuple[str, ...]:
    """Return ``members`` arranged in ``order``, skipping anything not in it.

    Every extension shown for a currently-accepted type still derives from the
    shared extension sets, so the page cannot drift from what the upload
    sanitizer accepts; the display order is fixed separately for readability.
    """
    return tuple(item for item in order if item in members)


#: Recognised input types presented on the upload page, grouped for readability.
#:
#: The extension groups take their *membership* from the shared extension sets
#: the sanitizer recognises, so the supported groups cannot drift from what the
#: upload pipeline accepts. ELF naming moved to its accepted "Linux ELF
#: (static analysis)" group when the ELF analyzer landed, and ``.msi`` moved to
#: its accepted "Windows Installer (static analysis)" group when the MSI
#: directory-inventory analyzer landed. This is presentation only: it does not
#: change what the upload pipeline accepts or how any file type is analysed.
PLANNED_UPLOADS: tuple[str, ...] = PLANNED_DOCUMENT_EXTENSIONS
UPLOAD_TYPE_GROUPS: tuple[tuple[str, tuple[str, ...]], ...] = (
    (
        "Windows",
        _types_in_order(
            (".exe", ".dll", ".sys", ".scr", ".cpl", ".ocx", ".com"),
            PE_EXTENSIONS,
        ),
    ),
    (
        "Scripts",
        _types_in_order(
            (".ps1", ".bat", ".cmd", ".js", ".jse", ".vbs", ".wsf"),
            SCRIPT_EXTENSIONS,
        ),
    ),
    ("Documents", _types_in_order((".pdf",), PDF_EXTENSIONS)),
    (
        "Office documents (static analysis)",
        _types_in_order(
            (".docx", ".docm", ".xlsx", ".xlsm", ".pptx", ".pptm"),
            OOXML_EXTENSIONS,
        ),
    ),
    (
        "Legacy Office (static analysis)",
        _types_in_order((".doc", ".xls", ".ppt"), LEGACY_OFFICE_EXTENSIONS),
    ),
    (
        "Linux ELF (static analysis)",
        _types_in_order((".elf", ".so"), ELF_EXTENSIONS),
    ),
    (
        "Windows Installer (static analysis)",
        _types_in_order((".msi",), MSI_EXTENSIONS),
    ),
    (
        "Archives",
        _types_in_order(
            (".zip", ".rar", ".7z", ".tar", ".gz"),
            ARCHIVE_EXTENSIONS,
        ),
    ),
    ("Android", _types_in_order((".apk",), APK_EXTENSIONS)),
    #: PLANNED_UPLOADS is empty today (see above), so no planned group is
    #: rendered: a heading with no chips would read as a broken page.
)


PRIMARY_ALGORITHMS = ("Random Forest", "XGBoost", "LightGBM")
REPORT_ONLY_NOTE = (
    "its score is recorded but not enforced; it does not affect the verdict or "
    "the risk score"
)

#: Presentation-only labels. Canonical backend route IDs are never changed.
ROUTE_DISPLAY: dict[str, tuple[str, str]] = {
    "pe": ("Windows PE", "Windows executables"),
    "pdf": ("PDF documents", "Documents"),
    "elf": ("Linux ELF", "Executables"),
    "msi": ("Windows Installer (MSI)", "Windows executables"),
    "legacy_office": ("Legacy Office (generic)", "Legacy Office"),
    "legacy_word": ("Legacy Word (.doc)", "Legacy Office"),
    "legacy_powerpoint": ("Legacy PowerPoint (.ppt)", "Legacy Office"),
    "powerpoint_ooxml": ("PowerPoint OOXML (.pptx/.pptm)", "Office OOXML"),
    "docx_ooxml": ("Word OOXML (.docx)", "Office OOXML"),
    "docm_ooxml": ("Word macro-enabled OOXML (.docm)", "Office OOXML"),
    "xlsx_ooxml": ("Excel OOXML (.xlsx)", "Office OOXML"),
    "xlsm_ooxml": ("Excel macro-enabled OOXML (.xlsm)", "Office OOXML"),
    "zip": ("ZIP archives", "Archives"),
    "rar": ("RAR archives", "Archives"),
    "sevenzip": ("7-Zip archives", "Archives"),
    "tar": ("TAR archives", "Archives"),
    "gzip": ("GZIP archives", "Archives"),
    "win64": ("Windows PE (Win64)", "Windows executables"),
    "apk": ("Android APK", "Mobile"),
    "powershell": ("PowerShell (.ps1)", "Scripts"),
}

_EXTENSION_FILE_TYPES = {
    extension: file_type.value
    for extensions, file_type in (
        (PE_EXTENSIONS, FileType.PE),
        (SCRIPT_EXTENSIONS, FileType.SCRIPT),
        (PDF_EXTENSIONS, FileType.PDF),
        (OOXML_EXTENSIONS, FileType.OOXML),
        (LEGACY_OFFICE_EXTENSIONS, FileType.LEGACY_OFFICE),
        (ELF_EXTENSIONS, FileType.ELF),
        (MSI_EXTENSIONS, FileType.MSI),
        (ARCHIVE_EXTENSIONS, FileType.ARCHIVE),
        (APK_EXTENSIONS, FileType.APK),
    )
    for extension in extensions
}


def _candidate_id(name: str | None, version: str | None) -> str:
    return f"{name or ''}@{version or ''}"


def _display_status(candidate: Any, selected_candidate_id: str) -> str:
    """Map one manager evaluation to the frontend's status vocabulary."""
    candidate_id = _candidate_id(candidate.name, candidate.version)
    if candidate_id == selected_candidate_id:
        return "selected"
    if candidate.eligible:
        return "eligible"
    if candidate.status == "retired":
        return "retired"
    if candidate.status == "inactive_superseded":
        return "historical"
    if candidate.evidence_class == "INSUFFICIENT_EVIDENCE":
        return "insufficient_evidence"
    reason = candidate.ineligible_reason.lower()
    if "capability matrix" in reason or "capability record" in reason:
        return "incompatible"
    return "candidate"


def _route_file_type(route: str) -> str:
    compatibility = get_compatibility(route)
    if compatibility and compatibility.supported_file_types:
        return compatibility.supported_file_types[0]
    return ROUTE_FILE_TYPES.get(route, FileType.UNKNOWN.value)


def _route_display(route: str) -> dict[str, Any]:
    """Clear labels and supported formats without renaming the canonical route."""
    name, family = ROUTE_DISPLAY.get(
        route, (route.replace("_", " ").title(), "Other")
    )
    compatibility = get_compatibility(route)
    file_types = list(compatibility.supported_file_types) if compatibility else []
    if not file_types:
        fallback = ROUTE_FILE_TYPES.get(route)
        file_types = [fallback] if fallback else []
    return {
        "canonical": route,
        "name": name,
        "file_types": file_types,
        "family": family,
    }


def _selection_quality(routes: Sequence[dict[str, Any]]) -> dict[str, int]:
    """Overlapping flags, not a partition: one route can raise several."""
    quality_approved = 0
    provisional = 0
    insufficient = 0
    problems = 0
    for route in routes:
        selected = route["selected_candidate"] is not None
        gates = bool(route["quality_gate_failures"])
        unavailable = route["selection_status"] == "unavailable"
        degraded = route["selection_status"] == "degraded"
        comparable = route["comparison_status"] == "comparable"
        if (
            selected
            and route["selection_tier"] == "quality_pass"
            and not gates
            and comparable
        ):
            quality_approved += 1
        if selected and (
            route["selection_tier"] == "provisional" or degraded
        ):
            provisional += 1
        if selected and not comparable:
            insufficient += 1
        if selected and (
            gates
            or unavailable
            or any(c["display_status"] == "incompatible" for c in route["candidates"])
        ):
            problems += 1
    return {
        "quality_approved": quality_approved,
        "provisional": provisional,
        "insufficient_evidence": insufficient,
        "with_problems": problems,
        "total": len(routes),
    }


def _group_file_type(extensions: Sequence[str]) -> str:
    for extension in extensions:
        file_type = _EXTENSION_FILE_TYPES.get(extension)
        if file_type is not None:
            return file_type
    return FileType.UNKNOWN.value


def _unavailable_note(static_analysis: bool, has_route: bool) -> str:
    if not static_analysis:
        return "No static analysis or ML route is available for this format."
    if has_route:
        return (
            "Static analysis only — no ML candidate has trustworthy evaluation "
            "evidence for this format."
        )
    return (
        "Static analysis only — ML classification is unavailable for this format; "
        "no ML route is available."
    )


def _format_note(
    state: str,
    candidate: str | None,
    enforcement_mode: str | None,
    *,
    report_only: bool = False,
) -> str:
    if state == "selected":
        if enforcement_mode == "report_only":
            return (
                f"ML model {candidate} is selected in report-only mode: "
                f"{REPORT_ONLY_NOTE}."
            )
        return f"ML model {candidate} is selected for this format."
    if state == "eligible":
        return "An eligible ML candidate is available, but no model is selected."
    if state == "candidate" and report_only:
        return (
            "An ML candidate is available in report-only mode: "
            f"{REPORT_ONLY_NOTE}."
        )
    if state == "insufficient_evidence":
        return (
            "Static analysis only — no ML candidate has trustworthy evaluation "
            "evidence for this format."
        )
    if state == "incompatible":
        return "Static analysis only — no ML candidate is compatible with this format."
    if state == "retired":
        return "The available ML candidate is retired; static analysis remains available."
    if state == "historical":
        return "The available ML candidate is historical; static analysis remains available."
    return "ML candidates are available for this format, but no model is selected."


_capabilities_cache: dict[str, Any] | None = None


def build_capabilities() -> dict[str, Any]:
    """One read-only view of what MalGuard can actually analyse."""
    global _capabilities_cache
    if _capabilities_cache is not None:
        return _capabilities_cache
    _capabilities_cache = _build_capabilities_uncached()
    return _capabilities_cache


def _build_capabilities_uncached() -> dict[str, Any]:
    manager = ModelSelectionManager()
    route_inventory = manager.discover_routes()
    # One authoritative matrix feeds both the family counts and the complete
    # route × algorithm table. An algorithm with no candidate still gets a cell.
    matrix_report = build_matrix()
    matrix_cells = [vars(cell) for cell in matrix_report.cells]
    matrix_summary = {
        row["algorithm"]: row for row in matrix_report.summary()
    }
    routes: list[dict[str, Any]] = []

    for route in route_inventory:
        route_selection = manager.evaluate_candidates(route)
        selection = route_selection.selection
        selected_candidate_id = (
            _candidate_id(selection.selected_candidate, selection.version)
            if selection
            else ""
        )
        candidates = [
            {
                "candidate_id": _candidate_id(candidate.name, candidate.version),
                "label": display_candidate_name(candidate.name),
                "name": display_candidate_name(candidate.name),
                "version": candidate.version,
                "algorithm": candidate.algorithm,
                "evidence_class": candidate.evidence_class,
                "eligible": candidate.eligible,
                "is_active": candidate.is_active,
                "validation_metrics": dict(candidate.validation_metrics),
                "ineligible_reason": candidate.ineligible_reason,
                "report_only": candidate.report_only,
                "status": candidate.status,
                "experimental": candidate.experimental,
                "display_status": _display_status(
                    candidate, selected_candidate_id
                ),
            }
            for candidate in route_selection.candidates
        ]
        routes.append(
            {
                "route": route,
                "file_type": route_selection.file_type,
                "selected_candidate": (
                    display_candidate_name(selection.selected_candidate)
                    if selection
                    else None
                ),
                "selected_candidate_id": selected_candidate_id,
                "version": selection.version if selection else None,
                "algorithm": selection.algorithm if selection else None,
                "evidence_class": selection.evidence_class if selection else None,
                "selection_status": (
                    selection.selection_status if selection else "unavailable"
                ),
                "selection_tier": selection.selection_tier if selection else None,
                "quality_gate_failures": (
                    list(selection.quality_gate_failures) if selection else []
                ),
                "comparison_status": selection.comparison_status if selection else None,
                "enforcement_mode": selection.enforcement_mode if selection else None,
                "effective_enforcement_mode": (
                    route_selection.effective_enforcement_mode
                ),
                "enforcement_eligible": route_selection.enforcement_eligible,
                "enforcement_reason": route_selection.enforcement_reason,
                "candidate_count": len(route_selection.candidates),
                "eligible_count": len(route_selection.eligible_candidates),
                "selection_reason": (
                    selection.selection_reason
                    if selection
                    else manager.explain_selection(route)["reason"]
                ),
                "selection_policy_version": (
                    selection.selection_policy_version if selection else None
                ),
                "selected_at": selection.selected_at if selection else None,
                "candidates": candidates,
                "display": _route_display(route),
            }
        )

    algorithms = {
        family: {
            "selected": matrix_summary[family]["selected_routes"],
            "compatible": matrix_summary[family]["compatible_routes"],
            "validated": matrix_summary[family]["validated_routes"],
            "candidate_count": matrix_summary[family]["candidate_records"],
        }
        for family in PRIMARY_ALGORITHMS
    }
    other_algorithms: dict[str, dict[str, Any]] = {}

    # Family counts come only from the matrix; this loop reports non-primary
    # algorithms, which the matrix does not carry.
    for route_data in routes:
        selected_algorithm = route_data["algorithm"]
        if selected_algorithm is not None and selected_algorithm not in algorithms:
            other_algorithms.setdefault(
                selected_algorithm,
                {"selected": 0, "candidate_count": 0, "routes": []},
            )
            other_algorithms[selected_algorithm]["selected"] += 1
            other_algorithms[selected_algorithm]["routes"].append(route_data["route"])

        for candidate in route_data["candidates"]:
            algorithm = candidate["algorithm"]
            if algorithm not in algorithms:
                other_algorithms.setdefault(
                    algorithm,
                    {"selected": 0, "candidate_count": 0, "routes": []},
                )
                other_algorithms[algorithm]["candidate_count"] += 1

    capability_summary = {
        record["file_type"]: record for record in capability_registry.to_summary()
    }
    routes_by_name = {route["route"]: route for route in routes}
    route_by_file_type: dict[str, list[str]] = {}
    for route_name_in_inventory in route_inventory:
        route_by_file_type.setdefault(
            _route_file_type(route_name_in_inventory), []
        ).append(route_name_in_inventory)

    #: Dedicated inference services (APK) are not registry routes, so their
    #: capability is looked up separately and overlaid on the matching format
    #: group without touching PRODUCTION_ROUTES. PowerShell is a central route
    #: now, so its selected state is never overridden by an overlay.
    dedicated_by_file_type: dict[str, DedicatedCapability] = {
        cap.file_type: cap for cap in dedicated_capabilities()
    }

    formats: list[dict[str, Any]] = []
    for category, extensions in UPLOAD_TYPE_GROUPS:
        file_type = _group_file_type(extensions)
        summary = capability_summary.get(file_type) or {}
        static_analysis = bool(
            (summary.get("static_analysis") or {}).get("available", False)
        )
        route_names = route_by_file_type.get(file_type, [])
        route_infos = [
            routes_by_name[name] for name in route_names if name in routes_by_name
        ]
        route_info: dict[str, Any] | None = (
            route_infos[0] if len(route_infos) == 1 else None
        )
        route_name = route_info["route"] if route_info is not None else None
        multi_route = len(route_infos) > 1
        route_summaries = [
            {
                "route": item["route"],
                "file_type": item["file_type"],
                "display_name": item["display"]["name"],
                "selected_candidate": item["selected_candidate"],
                "algorithm": item["algorithm"],
                "version": item["version"],
                "effective_enforcement_mode": item["effective_enforcement_mode"],
                "selection_status": item["selection_status"],
                "candidate_count": item["candidate_count"],
            }
            for item in route_infos
        ]

        dedicated = dedicated_by_file_type.get(file_type)

        state = "unavailable"
        candidate_name: str | None = None
        algorithm_name: str | None = None
        version: str | None = None
        evidence_class: str | None = None
        enforcement_mode: str | None = None
        effective_enforcement_mode: str | None = None
        enforcement_eligible: bool | None = None
        enforcement_reason: str | None = None
        experimental: bool | None = None
        report_only = False
        note: str

        if multi_route:
            selected_routes = [
                item for item in route_infos if item["selected_candidate"] is not None
            ]
            if len(selected_routes) == len(route_infos):
                state = "selected"
            elif selected_routes:
                state = "candidate"
            elif any(item["eligible_count"] > 0 for item in route_infos):
                state = "eligible"
            elif any(item["candidates"] for item in route_infos):
                state = "candidate"
            report_only = bool(selected_routes) and all(
                item["effective_enforcement_mode"] == "report_only"
                for item in selected_routes
            )
            note = (
                f"Format-specific routing selects among {len(route_infos)} ML routes; "
                f"{len(selected_routes)} have a selected candidate. Each candidate is "
                "limited to its compatible subtype. Report-only predictions are advisory "
                "and do not change the static risk score or verdict."
            )
        elif route_info is not None:
            if route_info["selected_candidate"] is not None:
                state = "selected"
                candidate_name = route_info["selected_candidate"]
                algorithm_name = route_info["algorithm"]
                version = route_info["version"]
                evidence_class = route_info["evidence_class"]
                enforcement_mode = route_info["enforcement_mode"]
                effective_enforcement_mode = route_info.get(
                    "effective_enforcement_mode"
                )
                enforcement_eligible = route_info.get("enforcement_eligible")
                enforcement_reason = route_info.get("enforcement_reason")
                selected_cand = next(
                    (
                        c
                        for c in route_info["candidates"]
                        if c["name"] == candidate_name and c["version"] == version
                    ),
                    None,
                )
                experimental = selected_cand["experimental"] if selected_cand else None
            elif route_info["eligible_count"] > 0:
                state = "eligible"
            elif route_info["candidates"]:
                statuses = {
                    candidate["display_status"] for candidate in route_info["candidates"]
                }
                if all(candidate["report_only"] for candidate in route_info["candidates"]):
                    state = "candidate"
                    report_only = True
                elif len(statuses) == 1:
                    state = next(iter(statuses))

        #: Dedicated inference services without a central route are overlaid on
        #: their format group. APK and PowerShell are central routes now, so
        #: their central selection wins and is never overridden here.
        if (
            dedicated is not None
            and dedicated.configured
            and route_info is None
        ):
            state = dedicated.state
            candidate_name = display_candidate_name(dedicated.model_name)
            algorithm_name = dedicated.algorithm
            version = dedicated.model_version
            evidence_class = dedicated.evidence_class
            enforcement_mode = dedicated.configured_enforcement_mode
            effective_enforcement_mode = dedicated.enforcement_mode
            experimental = dedicated.experimental
            report_only = dedicated.report_only
            route_name = None  # no central route for dedicated services

        if multi_route:
            pass
        elif state == "unavailable":
            note = _unavailable_note(static_analysis, bool(route_infos))
        elif dedicated is not None and route_info is None:
            note = dedicated.note
        else:
            note = _format_note(
                state,
                candidate_name,
                effective_enforcement_mode or enforcement_mode,
                report_only=report_only,
            )
        if file_type == FileType.SCRIPT.value and state == "selected":
            note = (
                f"PowerShell ML model {candidate_name} v{version} is selected "
                "centrally; other script extensions remain static-analysis only."
            )

        formats.append(
            {
                "id": re.sub(r"[^a-z0-9]+", "-", category.lower()).strip("-"),
                "label": category,
                "category": category,
                "extensions": list(extensions),
                "static_analysis": static_analysis,
                "ml_route": route_name,
                "ml_route_summaries": route_summaries,
                "ml_state": state,
                "ml_candidate": candidate_name,
                "ml_algorithm": algorithm_name,
                "ml_version": version,
                "evidence_class": evidence_class,
                "enforcement_mode": enforcement_mode,
                "effective_enforcement_mode": effective_enforcement_mode,
                "enforcement_eligible": enforcement_eligible,
                "enforcement_reason": enforcement_reason,
                "experimental": experimental,
                "note": note,
            }
        )

    try:
        misp = MISPConfig.from_env()
        misp_configured = bool(misp.has_credentials())
        misp_enabled = bool(misp.enabled)
    except Exception:
        misp_configured = False
        misp_enabled = False

    return {
        "formats": formats,
        "routes": routes,
        "algorithms": algorithms,
        "other_algorithms": other_algorithms,
        "matrix": matrix_cells,
        "matrix_algorithms": matrix_summary,
        "legacy_baselines": matrix_report.legacy_baselines,
        "policy_version": matrix_report.policy_version,
        "selection_quality": _selection_quality(routes),
        "app": {"version": SERVICE_VERSION},
        "security_intelligence": {
            "misp_configured": misp_configured,
            "misp_enabled": misp_enabled,
        },
    }


__all__ = [
    "PLANNED_DOCUMENT_EXTENSIONS",
    "PLANNED_UPLOADS",
    "UPLOAD_TYPE_GROUPS",
    "build_capabilities",
]
