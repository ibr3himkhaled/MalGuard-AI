"""Security Intelligence API routes for MalGuard.

Endpoints for YARA, IOC extraction, Threat Intelligence (MISP), STIX 2.1,
MITRE ATT&CK, Mandiant capa, digital forensics, and explainable AI.

All endpoints are additive — existing routes and behavior are unchanged.
"""

from __future__ import annotations

import hashlib
import json
import tempfile
import uuid
from pathlib import Path
from typing import Any

from fastapi import APIRouter, HTTPException, Request, UploadFile
from fastapi.responses import JSONResponse

from config.settings import settings
from malguard.api.analysis_store import analysis_store
from malguard.common.redaction import redact_paths
from malguard.common.utils.logger import get_logger
from malguard.core.exceptions import FileTooLarge
from malguard.core.file_type_detector import file_type_detector
from malguard.security.authorization import AuthorizationError, authorize_analysis
from malguard.security.upload_sanitizer import validate_filename_safe
from malguard.security_intelligence import (
    Evidence,
    ExtendedRiskEngine,
    ModelExplainer,
    SecurityExplainer,
)
from malguard.security_intelligence.attack import (
    ATTACKDatasetLoader,
    build_coverage_navigator_layer,
    build_coverage_report,
    build_detector_mappings,
    collect_observed_techniques,
)
from malguard.security_intelligence.capa import CapaRunner
from malguard.security_intelligence.ioc import ExtractionSource, IOCExtractor
from malguard.security_intelligence.stix import STIXBuilder, STIXValidator
from malguard.security_intelligence.threat_intelligence import MISPService
from malguard.security_intelligence.yara import YaraScanner
from malguard.security_intelligence.yara.rules import build_default_rule_manager

ROOT = Path(__file__).resolve().parents[3]

_READ_CHUNK = 1024 * 1024


async def _si_write_upload(
    prefix: str,
    file: UploadFile,
) -> tuple[Path, str, int, str]:
    """Stream an upload to a private temp file while enforcing size and hashing.

    The security-intelligence scanners consume filesystem paths, and IOC
    extraction only needs a bounded prefix. Keeping the upload on disk avoids
    a second full-size in-memory copy for large submissions.
    """
    safe_name = validate_filename_safe(file.filename or "upload.bin")
    directory = Path(tempfile.mkdtemp(prefix=prefix)).resolve()
    path = (directory / f"upload_{uuid.uuid4().hex}{Path(safe_name).suffix}").resolve()
    if path.parent != directory:
        raise RuntimeError("temporary upload escaped its directory")

    limit = settings.max_upload_bytes
    total = 0
    digest = hashlib.sha256()
    try:
        with path.open("wb") as target:
            while True:
                chunk = await file.read(_READ_CHUNK)
                if not chunk:
                    break
                total += len(chunk)
                if total > limit:
                    raise FileTooLarge(total, limit)
                target.write(chunk)
                digest.update(chunk)
        return path, safe_name, total, digest.hexdigest()
    except BaseException:
        _si_cleanup_temp_upload(path)
        raise


def _si_cleanup_temp_upload(path: Path) -> None:
    """Delete only the request-owned upload, then its empty temp directory."""
    directory = path.parent.resolve()
    resolved = path.resolve()
    try:
        if resolved.parent == directory:
            resolved.unlink(missing_ok=True)
    finally:
        try:
            directory.rmdir()
        except OSError:
            pass


logger = get_logger("routes.security_intelligence")

router = APIRouter(tags=["security-intelligence"])

_SI_ERROR_GENERIC = "security intelligence request failed"
_SI_ERROR_UNAVAILABLE = "security intelligence capability unavailable"


def _si_correlation_id(request: Request | None) -> str:
    if request is None:
        return uuid.uuid4().hex
    header = (request.headers.get("x-correlation-id") or "").strip()
    if header:
        return header[:128]
    existing = getattr(request.state, "correlation_id", None)
    if isinstance(existing, str) and existing.strip():
        return existing.strip()[:128]
    return uuid.uuid4().hex


def _si_error_response(
    *,
    status_code: int,
    error_code: str,
    detail: str,
    request: Request | None = None,
    extra: dict[str, Any] | None = None,
) -> JSONResponse:
    payload: dict[str, Any] = {
        "detail": detail,
        "error_code": error_code,
        "correlation_id": _si_correlation_id(request),
    }
    if extra:
        payload.update(extra)
    return JSONResponse(status_code=status_code, content=payload)


def _si_exception(
    exc: Exception,
    *,
    error_code: str,
    request: Request | None = None,
    status_code: int = 500,
    detail: str = _SI_ERROR_GENERIC,
    capability: str | None = None,
) -> JSONResponse:
    cid = _si_correlation_id(request)
    logger.exception(
        "security intelligence error",
        extra={
            "error_code": error_code,
            "correlation_id": cid,
            "capability": capability,
            "exception_type": type(exc).__name__,
        },
    )
    return _si_error_response(
        status_code=status_code,
        error_code=error_code,
        detail=detail,
        request=request,
    )

#: ATT&CK dataset cache (52 MB; loaded at most once per process).
_attack_dataset = None
_attack_dataset_error: str | None = None
_attack_dataset_loaded = False


def _attack_dataset_path() -> Path | None:
    candidates = [
        Path(settings.data_dir) / "enterprise-attack.json",
        Path("experiments/security_intelligence/operational_verification/enterprise-attack.json"),
        Path("data/enterprise-attack.json"),
    ]
    for c in candidates:
        p = c if c.is_absolute() else (ROOT / c)
        if p.exists():
            return p
    return None


def _get_attack_dataset():
    global _attack_dataset, _attack_dataset_error, _attack_dataset_loaded
    if _attack_dataset_loaded:
        return _attack_dataset, _attack_dataset_error
    path = _attack_dataset_path()
    if path is None:
        _attack_dataset_error = "ATT&CK dataset not available"
        _attack_dataset_loaded = True
        return None, _attack_dataset_error
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        loader = ATTACKDatasetLoader()
        _attack_dataset = loader.load_from_stix(
            data, version=str(data.get("spec_version") or "unknown")
        )
        # ensure digest is present for API contract
        if not getattr(_attack_dataset, "digest", None):
            try:
                _attack_dataset.digest = hashlib.sha256(
                    json.dumps(data, sort_keys=True, separators=(",", ":")).encode("utf-8")
                ).hexdigest()
            except Exception:
                _attack_dataset.digest = hashlib.sha256(path.read_bytes()).hexdigest()
        _attack_dataset_error = None
    except Exception:
        logger.exception("failed to load ATT&CK dataset", extra={"path": str(path)})
        _attack_dataset = None
        _attack_dataset_error = "ATT&CK dataset unavailable"
    _attack_dataset_loaded = True
    return _attack_dataset, _attack_dataset_error

#: Module-level service instances (initialized once at import).
_yara_scanner = YaraScanner()
_ioc_extractor = IOCExtractor()
_misp_service = MISPService()
_stix_validator = STIXValidator()
_capa_runner = CapaRunner()
_risk_engine = ExtendedRiskEngine()
_model_explainer = ModelExplainer()
_security_explainer = SecurityExplainer()


# ---------------------------------------------------------------------------
# YARA
# ---------------------------------------------------------------------------


@router.post("/yara/scan")
async def yara_scan(request: Request, file: UploadFile):
    """Scan an uploaded file with YARA rules.

    Read-only: the file is scanned as a binary object. Archive members are
    not recursively extracted.
    """
    try:
        tmp, _safe_name, _file_size, file_sha256 = await _si_write_upload(
            "malguard_yara_", file
        )
    except FileTooLarge as exc:
        return _si_error_response(
            status_code=413,
            error_code="si_file_too_large",
            detail=str(exc),
            request=request,
        )

    analysis_id = str(uuid.uuid4())

    try:
        result = _yara_scanner.scan(
            str(tmp),
            analysis_id=analysis_id,
            file_sha256=file_sha256,
        )
        return JSONResponse(
            content=redact_paths(
                {
                    **result,
                    "evidence": [e.to_dict() for e in result["evidence"]],
                    "correlation_id": _si_correlation_id(request),
                }
            )
        )
    except Exception as exc:
        return _si_exception(
            exc, error_code="si_yara_scan_failed", request=request, capability="yara"
        )
    finally:
        _si_cleanup_temp_upload(tmp)


# ---------------------------------------------------------------------------
# IOC Extraction
# ---------------------------------------------------------------------------


@router.post("/ioc/extract")
async def ioc_extract(request: Request, file: UploadFile):
    """Extract IOCs from an uploaded file.

    Uses bounded string scans — no unbounded regex, no recursive archive
    extraction. Extracted IOCs are never automatically contacted.
    """
    try:
        tmp, safe_name, _file_size, file_sha256 = await _si_write_upload(
            "malguard_ioc_", file
        )
    except FileTooLarge as exc:
        return JSONResponse(
            status_code=413,
            content={"detail": str(exc), "error": "file_too_large"},
        )

    analysis_id = str(uuid.uuid4())

    try:
        # IOC extraction is intentionally bounded to the first 4 MiB. The
        # complete file hash was calculated while streaming the upload to disk.
        with tmp.open("rb") as handle:
            contents = handle.read(4 * 1024 * 1024)

        # Keep the caller's filename as the reference. The temp path is a
        # server implementation detail and must not be disclosed in the API.
        source = ExtractionSource(
            analyzer="file_scanner",
            file_path=safe_name,
            file_sha256=file_sha256,
        )
        iocs = _ioc_extractor.extract_from_bytes(contents, source)
        return JSONResponse(
            content={
                "analysis_id": analysis_id,
                "file_sha256": file_sha256,
                "ioc_count": len(iocs),
                "iocs": [ioc.to_dict() for ioc in iocs],
            }
        )
    finally:
        _si_cleanup_temp_upload(tmp)


# ---------------------------------------------------------------------------
# Threat Intelligence (MISP)
# ---------------------------------------------------------------------------


@router.get("/threat-intel/lookup")
async def threat_intel_lookup(
    request: Request,
    indicator: str,
    indicator_type: str = "sha256",
):
    """Look up an indicator in MISP threat intelligence.

    MISP integration is optional and read-only. If MISP is not configured,
    returns a disabled status ??" never treats unavailability as a clean
    result.
    """
    try:
        # Refresh against current (Settings/env) configuration so a config
        # change is reflected without relying on import-time env only. If the
        # configuration is unchanged, keep the module service instance.
        from malguard.security_intelligence.threat_intelligence.misp import (
            MISPConfig,
        )

        service = _misp_service
        current_config = MISPConfig.from_env()
        if getattr(service, "config", None) != current_config:
            service = MISPService(current_config)
        result = service.lookup_indicator(indicator, indicator_type)
        payload = result.to_dict()
        payload["correlation_id"] = _si_correlation_id(request)
        return JSONResponse(content=payload)
    except Exception as exc:
        return _si_exception(
            exc,
            error_code="si_threat_intel_failed",
            request=request,
            status_code=503,
            detail=_SI_ERROR_UNAVAILABLE,
            capability="threat_intel",
        )


# ---------------------------------------------------------------------------
# STIX 2.1
# ---------------------------------------------------------------------------


@router.post("/stix/export")
async def stix_export(request: Request):
    """Export an investigation as a STIX 2.1 Bundle.

    Request body: { "case_id": "...", "include_sensitive": false }

    Privacy: local usernames, filesystem paths, and email addresses are
    removed unless explicitly included.
    """
    body = await request.json()
    case_id = body.get("case_id")
    analysis_id = body.get("analysis_id")
    include_sensitive = body.get("include_sensitive", False)

    builder = STIXBuilder(organization_name="MalGuard")
    builder.add_identity()
    object_refs: list[str] = []
    indicator_patterns: list[str] = []

    if analysis_id:
        ar = analysis_store.get(analysis_id)
        if ar is None:
            raise HTTPException(status_code=404, detail="analysis not found")
        # Same ownership gate as GET /api/v1/analyze/{id}: an export must not
        # become a cross-user read of file identity and stored IOCs.
        principal = getattr(getattr(request, "state", None), "principal", None)
        try:
            authorize_analysis(
                principal,
                analysis_id,
                owner_id=analysis_store.owner_identity_of(analysis_id),
            )
        except AuthorizationError as exc:
            logger.warning(
                "principal %s refused STIX export of analysis %s: %s",
                getattr(principal, "username", "<anonymous>"),
                analysis_id,
                exc.message,
            )
            raise HTTPException(status_code=404, detail="analysis not found") from exc

        file_ref = builder.add_file(
            ar.sha256,
            file_name=Path(ar.file_name).name,
            file_size=ar.file_size,
        )
        object_refs.append(file_ref)
        indicator_patterns.append(
            f"[file:hashes.'SHA-256' = '{ar.sha256}']"
        )

        si = (ar.analysis_evidence or {}).get("security_intelligence") or {}
        evidence = ((si.get("evidence") or {}).get("evidence") or [])
        seen: set[tuple[str, str]] = set()
        for ev in evidence:
            indicator_type = ev.get("indicator_type")
            indicator_value = ev.get("indicator_value")
            if not indicator_type or not indicator_value:
                continue
            key = (indicator_type, indicator_value)
            if key in seen:
                continue
            seen.add(key)
            escaped = indicator_value.replace("'", "\\'")
            if indicator_type == "domain":
                object_refs.append(builder.add_domain(indicator_value))
                indicator_patterns.append(
                    f"[domain-name:value = '{escaped}']"
                )
            elif indicator_type == "ipv4":
                object_refs.append(builder.add_ipv4(indicator_value))
                indicator_patterns.append(f"[ipv4-addr:value = '{escaped}']")
            elif indicator_type == "ipv6":
                object_refs.append(builder.add_ipv6(indicator_value))
                indicator_patterns.append(f"[ipv6-addr:value = '{escaped}']")
            elif indicator_type == "url":
                object_refs.append(builder.add_url(indicator_value))
                indicator_patterns.append(f"[url:value = '{escaped}']")

        for pattern in indicator_patterns:
            builder.add_indicator(pattern)

        if object_refs:
            builder.add_observed_data(object_refs)

        for mapping in si.get("attack_mappings") or []:
            technique_id = mapping.get("technique_id")
            if not technique_id:
                continue
            builder.add_attack_pattern(
                mapping.get("technique_name") or technique_id,
                technique_id,
            )

    builder.add_report(
        name=f"Investigation Report: {case_id or analysis_id or 'unknown'}"
    )
    bundle = builder.build()

    # Sanitize for export unless the caller explicitly opts in to sensitive data.
    exported = bundle if include_sensitive else _stix_validator.sanitize_for_export(bundle)

    # Validate the exported bundle.
    validation = _stix_validator.validate_bundle(exported)

    return JSONResponse(
        content={
            "stix_bundle": exported,
            "validation": {
                "valid": validation.valid,
                "errors": validation.errors,
                "warnings": validation.warnings,
            },
            "include_sensitive": include_sensitive,
        }
    )


@router.post("/stix/import")
async def stix_import(request: Request):
    """Import and validate a STIX 2.1 Bundle.

    Request body: the STIX Bundle JSON.

    Invalid bundles are rejected safely. Imported data retains external
    provenance ??" never trusted automatically.
    """
    try:
        body = await request.json()
    except Exception as exc:
        return _si_exception(
            exc, error_code="si_stix_invalid_request", request=request,
            status_code=400, detail="invalid JSON body",
        )
    try:
        validation = _stix_validator.validate_bundle(body)
        return JSONResponse(
            content={
                "valid": validation.valid,
                "bundle_id": validation.bundle_id,
                "object_count": validation.object_count,
                "errors": validation.errors,
                "warnings": validation.warnings,
                "correlation_id": _si_correlation_id(request),
            }
        )
    except Exception as exc:
        return _si_exception(
            exc, error_code="si_stix_import_failed", request=request, capability="stix"
        )


# ---------------------------------------------------------------------------
# MITRE ATT&CK
# ---------------------------------------------------------------------------


@router.get("/attck/techniques")
async def attck_techniques(request: Request):
    """List MITRE ATT&CK techniques from the pinned dataset.

    Returns technique IDs, names, tactics, and deprecated/revoked status.
    The 52 MB dataset is loaded once per process, never per request.
    """
    try:
        dataset, error = _get_attack_dataset()
        if dataset is None:
            return _si_error_response(
                status_code=503,
                error_code="si_attck_unavailable",
                detail=_SI_ERROR_UNAVAILABLE,
                request=request,
                extra={
                    "available": False,
                    "domain": "enterprise-attack",
                    "error": error,
                    "techniques": [],
                },
            )

        techniques = [
            {
                "technique_id": t.technique_id,
                "name": t.name,
                "tactic": t.tactic,
                "platforms": t.platforms,
                "deprecated": t.deprecated,
                "revoked": t.revoked,
            }
            for t in sorted(dataset.techniques.values(), key=lambda x: x.technique_id)
            if not t.deprecated and not t.revoked
        ]
        return JSONResponse(
            content={
                "available": True,
                "dataset_version": dataset.version,
                "dataset_digest": dataset.digest,
                "domain": dataset.domain.value,
                "technique_count": len(techniques),
                "tactic_count": len(dataset.tactics),
                "techniques": techniques,
                "correlation_id": _si_correlation_id(request),
            }
        )
    except Exception as exc:
        return _si_exception(
            exc, error_code="si_attck_failed", request=request, status_code=503,
            detail=_SI_ERROR_UNAVAILABLE, capability="attck",
        )


# ---------------------------------------------------------------------------
# Mandiant capa
# ---------------------------------------------------------------------------


@router.post("/capa/scan")
async def capa_scan(request: Request, file: UploadFile):
    """Run Mandiant capa on an uploaded file.

    Only PE and ELF formats are supported. Other formats return
    unsupported_input without attempting execution.
    """
    try:
        tmp, safe_name, _file_size, file_sha256 = await _si_write_upload(
            "malguard_capa_", file
        )
    except FileTooLarge as exc:
        return _si_error_response(
            status_code=413, error_code="si_file_too_large",
            detail=str(exc), request=request,
        )

    analysis_id = str(uuid.uuid4())

    try:
        # The path-based detector reads only the bounded headers required for
        # format confirmation instead of materializing the upload in memory.
        detection = file_type_detector.detect(tmp)
        file_format = detection.file_type

        if not _capa_runner.is_format_supported(file_format):
            return JSONResponse(
                content={
                    "analysis_id": analysis_id,
                    "file_sha256": file_sha256,
                    "file_format": file_format,
                    "status": "unsupported_input",
                    "error": f"capa does not support {file_format}",
                    "correlation_id": _si_correlation_id(request),
                }
            )
        if (
            not getattr(settings, "capa_enabled", True)
            or getattr(_capa_runner, "enabled", True) is False
        ):
            return JSONResponse(
                content={
                    "analysis_id": analysis_id,
                    "file_sha256": file_sha256,
                    "file_format": file_format,
                    "status": "disabled",
                    "error": "CAPA integration is disabled",
                    "correlation_id": _si_correlation_id(request),
                }
            )

        result = _capa_runner.run(str(tmp), file_format, file_sha256)
        return JSONResponse(
            content={
                "analysis_id": analysis_id,
                **result.to_dict(),
                "correlation_id": _si_correlation_id(request),
            }
        )
    except Exception as exc:
        return _si_exception(exc, error_code="si_capa_failed", request=request, capability="capa")
    finally:
        _si_cleanup_temp_upload(tmp)


# ---------------------------------------------------------------------------
# ATT&CK Coverage / Gap Analysis
# ---------------------------------------------------------------------------


def _coverage_filters(request: Request) -> dict[str, Any]:
    qp = request.query_params
    filters: dict[str, Any] = {}
    for key in ("tactic", "coverage_state", "detector_type", "file_type"):
        val = qp.get(key)
        if val:
            filters[key] = val
    if qp.get("observed_only"):
        filters["observed_only"] = qp.get("observed_only", "").lower() in ("1", "true", "yes")
    try:
        filters["max_analyses"] = max(1, min(int(qp.get("max_analyses", "500")), 2000))
    except ValueError:
        filters["max_analyses"] = 500
    return filters


def _build_attack_coverage_report(request: Request) -> dict[str, Any]:
    principal = getattr(getattr(request, "state", None), "principal", None)
    filters = _coverage_filters(request)
    dataset, _ = _get_attack_dataset()

    summaries = analysis_store.list_security_intelligence_summaries(
        limit=int(filters.get("max_analyses", 500)),
        owner_user_id=getattr(principal, "user_id", None),
        include_all=bool(principal and principal.is_admin),
    )
    observed = collect_observed_techniques(
        summaries,
        dataset=dataset,
        max_analyses=int(filters.get("max_analyses", 500)),
    )

    # Detector sources: explicit YARA rule registry + capa capability refs from observed evidence.
    yara_rules = [
        {"rule_id": r.metadata.rule_id, "name": r.metadata.rule_name, "category": r.category.value}
        for r in build_default_rule_manager().list_rules()
    ]
    capa_matches: list[dict[str, Any]] = []
    for s in summaries:
        si = s.get("security_intelligence") or {}
        for ev in ((si.get("evidence") or {}).get("evidence") or []):
            if ev.get("engine") != "capa":
                continue
            refs = [t.split(":", 1)[1] for t in (ev.get("tags") or []) if str(t).startswith("attck:")]
            if not refs and ev.get("attck_technique_id"):
                refs = [ev["attck_technique_id"]]
            if refs:
                capa_matches.append(
                    {
                        "rule_name": ev.get("matched_rule") or ev.get("description") or "capa",
                        "namespace": ev.get("source_reference"),
                        "attck_references": refs,
                    }
                )
    detector_mappings = build_detector_mappings(
        dataset=dataset,
        yara_rules=yara_rules,
        capa_matches=capa_matches,
        capa_available=bool(
            getattr(settings, "capa_enabled", True)
            and getattr(_capa_runner, "enabled", True)
            and _capa_runner.is_available()
        ),
    )
    if filters.get("detector_type"):
        allowed = {s.strip().lower() for s in str(filters["detector_type"]).split(",") if s.strip()}
        detector_mappings = [m for m in detector_mappings if m.detector_type.lower() in allowed]

    report = build_coverage_report(
        dataset=dataset,
        detector_mappings=detector_mappings,
        observed=observed,
        filters=filters,
    )
    report["scanned_analyses"] = observed.get("scanned_analyses", 0)
    report["total_available_analyses"] = len(summaries)
    return report


@router.get("/attck/coverage")
async def attck_coverage(request: Request):
    """ATT&CK detection coverage report for observed and declared techniques."""
    try:
        report = _build_attack_coverage_report(request)
        report["correlation_id"] = _si_correlation_id(request)
        return JSONResponse(content=report)
    except Exception as exc:
        return _si_exception(
            exc, error_code="si_attck_coverage_failed", request=request, capability="attck_coverage"
        )


@router.get("/attck/coverage/techniques")
async def attck_coverage_techniques(request: Request):
    """Technique-level coverage rows with bounded filters."""
    try:
        report = _build_attack_coverage_report(request)
        return JSONResponse(
            content={
                "generated_at": report.get("generated_at"),
                "dataset_version": report.get("dataset_version"),
                "filters": report.get("filters"),
                "metrics": report.get("metrics"),
                "techniques": report.get("techniques", []),
                "correlation_id": _si_correlation_id(request),
            }
        )
    except Exception as exc:
        return _si_exception(
            exc, error_code="si_attck_coverage_techniques_failed", request=request, capability="attck_coverage"
        )


@router.get("/attck/coverage/gaps")
async def attck_coverage_gaps(request: Request):
    """Coverage gaps and evidence-based recommendations."""
    try:
        report = _build_attack_coverage_report(request)
        return JSONResponse(
            content={
                "generated_at": report.get("generated_at"),
                "dataset_version": report.get("dataset_version"),
                "filters": report.get("filters"),
                "metrics": report.get("metrics"),
                "gaps": report.get("gaps", []),
                "recommendations": report.get("recommendations", []),
                "limitations": report.get("limitations", []),
                "correlation_id": _si_correlation_id(request),
            }
        )
    except Exception as exc:
        return _si_exception(
            exc, error_code="si_attck_coverage_gaps_failed", request=request, capability="attck_coverage"
        )


@router.get("/attck/coverage/mappings")
async def attck_coverage_mappings(request: Request):
    """Explicit detector-to-technique mappings with provenance."""
    try:
        report = _build_attack_coverage_report(request)
        mappings = []
        seen = set()
        for row in report.get("techniques", []):
            for det in row.get("detectors", []):
                key = (det.get("detector_type"), det.get("detector_id"), det.get("technique_id"))
                if key in seen:
                    continue
                seen.add(key)
                mappings.append(det)
        return JSONResponse(
            content={
                "generated_at": report.get("generated_at"),
                "dataset_version": report.get("dataset_version"),
                "filters": report.get("filters"),
                "mapping_count": len(mappings),
                "mappings": mappings,
                "correlation_id": _si_correlation_id(request),
            }
        )
    except Exception as exc:
        return _si_exception(
            exc, error_code="si_attck_coverage_mappings_failed", request=request, capability="attck_coverage"
        )


@router.get("/attck/coverage/techniques/{technique_id}")
async def attck_coverage_technique_detail(technique_id: str, request: Request):
    """Coverage detail for one ATT&CK technique."""
    try:
        report = _build_attack_coverage_report(request)
        tid = technique_id.strip().upper()
        row = next((t for t in report.get("techniques", []) if str(t.get("technique_id", "")).upper() == tid), None)
        if row is None:
            return _si_error_response(
                status_code=404,
                error_code="si_attck_coverage_technique_not_found",
                detail="technique not found in coverage scope",
                request=request,
            )
        return JSONResponse(
            content={
                "generated_at": report.get("generated_at"),
                "dataset_version": report.get("dataset_version"),
                "filters": report.get("filters"),
                "technique": row,
                "correlation_id": _si_correlation_id(request),
            }
        )
    except Exception as exc:
        return _si_exception(
            exc, error_code="si_attck_coverage_technique_failed", request=request, capability="attck_coverage"
        )


@router.get("/attck/coverage/export")
async def attck_coverage_export(request: Request):
    """Export coverage report and ATT&CK Navigator layer."""
    try:
        report = _build_attack_coverage_report(request)
        layer = build_coverage_navigator_layer(report)
        return JSONResponse(
            content={
                "report": report,
                "navigator_layer": layer,
                "correlation_id": _si_correlation_id(request),
            }
        )
    except Exception as exc:
        return _si_exception(
            exc, error_code="si_attck_coverage_export_failed", request=request, capability="attck_coverage"
        )


# ---------------------------------------------------------------------------
# Explainable AI
# ---------------------------------------------------------------------------


@router.get("/explain/{analysis_id}")
async def explain_analysis(request: Request, analysis_id: str):
    """Generate a plain-language explanation for an analysis.

    Combines ML feature importance with security intelligence evidence
    to produce analyst-readable findings with references.

    If the analysis has no stored security-intelligence evidence the response
    returns ``security_explanation: null`` ??" the field is absent because the
    evidence is absent, never because it was manufactured as empty.

    The ML explanation is a best-effort layer. A SHAP/runtime failure never
    replaces the stored verdict or risk result, never fails the endpoint, and
    is surfaced as ``model_explanation.available == false`` with a
    human-readable reason.
    """
    ar = analysis_store.get(analysis_id)
    if ar is None:
        return _si_error_response(
            status_code=404, error_code="si_analysis_not_found",
            detail="analysis not found", request=request,
        )
    # Same ownership gate as GET /api/v1/analyze/{id}: explanations expose
    # feature attributions and stored evidence, so they are owner-scoped too.
    principal = getattr(getattr(request, "state", None), "principal", None)
    try:
        authorize_analysis(
            principal,
            analysis_id,
            owner_id=analysis_store.owner_identity_of(analysis_id),
        )
    except AuthorizationError as exc:
        logger.warning(
            "principal %s refused explain of analysis %s: %s",
            getattr(principal, "username", "<anonymous>"),
            analysis_id,
            exc.message,
        )
        return _si_error_response(
            status_code=404, error_code="si_analysis_not_found",
            detail="analysis not found", request=request,
        )

    try:
        try:
            if hasattr(_model_explainer, "explain_or_unavailable"):
                ml_explanation = _model_explainer.explain_or_unavailable(
                    ar.ml_result, features=ar.features
                )
            else:
                ml_explanation = _model_explainer.explain_ml_result(ar.ml_result)
        except Exception as exc:
            from malguard.security_intelligence.explanations import ModelExplanation
            ml_explanation = ModelExplanation(
                model_name=(
                    getattr(ar.ml_result, "model_name", "unknown") if ar.ml_result else "unknown"
                ),
                model_version=(
                    getattr(ar.ml_result, "model_version", "unknown") if ar.ml_result else "unknown"
                ),
                available=False,
                reason=str(exc),
            )

        si = (ar.analysis_evidence or {}).get("security_intelligence")
        security_explanation = None
        if si:
            stored_evidence = [
                Evidence.from_dict(e)
                for e in ((si.get("evidence") or {}).get("evidence", []) or [])
            ]
            if hasattr(_security_explainer, "explain"):
                security_explanation = _security_explainer.explain(stored_evidence)
            else:
                # Prefer the coverage map: it names every applicable engine,
                # including ones that never ran, so the explanation denominator
                # matches the extended-risk coverage instead of counting only
                # the runners that were invoked.
                engine_statuses: dict[str, str] = {}
                states = (
                    ((si.get("extended_risk") or {}).get("coverage") or {})
                    .get("engine_states")
                )
                if isinstance(states, dict) and states:
                    for k, v in states.items():
                        if isinstance(v, str):
                            engine_statuses[str(k)] = v
                else:
                    for k, v in (si.get("engine_verdicts") or {}).items():
                        status = v.get("status") if isinstance(v, dict) else None
                        if isinstance(status, str):
                            engine_statuses[str(k)] = status
                security_explanation = _security_explainer.explain_findings(
                    analysis_id=analysis_id,
                    file_sha256=ar.sha256,
                    evidence_list=stored_evidence,
                    engine_statuses=engine_statuses,
                )

        if ar.risk_result is None:
            risk_payload = None
        elif hasattr(ar.risk_result, "to_dict"):
            risk_payload = ar.risk_result.to_dict()
        else:
            from dataclasses import asdict, is_dataclass
            risk_payload = (
                asdict(ar.risk_result)
                if is_dataclass(ar.risk_result)
                else {"value": str(ar.risk_result)}
            )
        if risk_payload is not None and si and si.get("extended_risk"):
            # The extended assessment is a separate advisory dimension. Its
            # own ``verdict``/``severity`` must never sit where a consumer reads
            # the system verdict, or a low combined score looks like a clean
            # file and contradicts the authoritative ``stored_risk``. Rename on
            # read only; historical records keep their original keys.
            extended = dict(si["extended_risk"])
            if "verdict" in extended:
                extended["advisory_verdict"] = extended.pop("verdict")
            if "severity" in extended:
                extended["advisory_severity"] = extended.pop("severity")
            extended["verdict_dimension"] = "extended_advisory"
            risk_payload = {**extended, "stored_risk": risk_payload}

        response = {
            "analysis_id": analysis_id,
            # The authoritative outcome of the analysis. The extended
            # assessment below is advisory and must not stand in for it.
            "verdict": ar.verdict,
            "model_explanation": ml_explanation.to_dict(),
            "security_explanation": (
                security_explanation.to_dict() if security_explanation else None
            ),
            "risk_assessment": risk_payload,
            "correlation_id": _si_correlation_id(request),
        }
        return JSONResponse(content=redact_paths(response))
    except Exception as exc:
        return _si_exception(
            exc, error_code="si_explain_failed", request=request, capability="explain"
        )
