"""YARA rule management API.

Endpoints:

* ``GET /api/v1/yara/rules`` -- list rules (ownership-scoped, paginated)
* ``POST /api/v1/yara/rules`` -- create a new rule
* ``GET /api/v1/yara/rules/{rule_id}`` -- get one rule
* ``PATCH /api/v1/yara/rules/{rule_id}`` -- update a rule (creates new version)
* ``DELETE /api/v1/yara/rules/{rule_id}`` -- delete a rule (custom rules only)
* ``POST /api/v1/yara/rules/{rule_id}/validate`` -- validate/compile a rule
* ``GET /api/v1/yara/rules/{rule_id}/versions`` -- list rule versions
* ``GET /api/v1/yara/rules/{rule_id}/versions/{version_id}`` -- get one version
* ``POST /api/v1/yara/rules/{rule_id}/test`` -- test a rule against fixtures
* ``GET /api/v1/yara/tests/{test_id}`` -- get one test result
* ``GET /api/v1/yara/ruleset`` -- get the active ruleset
* ``POST /api/v1/yara/rules/{rule_id}/activate`` -- activate a rule
* ``POST /api/v1/yara/rules/{rule_id}/deactivate`` -- deactivate a rule
* ``POST /api/v1/yara/ruleset/rollback`` -- rollback ruleset (not yet implemented)

All endpoints are ownership-scoped: built-in rules are visible to everyone;
custom rules only to their owner and administrators. Activation/deactivation
requires the analyst role or higher.
"""

from __future__ import annotations

import asyncio

from fastapi import APIRouter, HTTPException, Query, Request

from malguard.api.schemas import (
    YaraRuleCreateRequest,
    YaraRuleSchema,
    YaraRuleSetSchema,
    YaraRuleTestRequest,
    YaraRuleTestResponse,
    YaraRuleUpdateRequest,
    YaraRuleValidationRequest,
    YaraRuleValidationResponse,
    YaraRuleVersionSchema,
)
from malguard.common.utils.logger import get_logger
from malguard.db.session import session_scope
from malguard.forensics.yara_rules import yara_rule_store

logger = get_logger("routes.yara_rules")

router = APIRouter(tags=["threat-intel"])


def _principal(request: Request):
    return getattr(getattr(request, "state", None), "principal", None)


def _require_principal(request: Request):
    principal = _principal(request)
    if principal is None:
        raise HTTPException(status_code=401, detail="authentication required")
    return principal


async def _thread(func, *args, **kwargs):
    return await asyncio.to_thread(func, *args, **kwargs)


# ---------------------------------------------------------------- rules

@router.get("/rules", response_model=list[YaraRuleSchema])
async def list_rules(
    request: Request,
    category: str | None = Query(None, description="Filter by rule category"),
    enabled: str | None = Query(None, description="Filter by enabled state"),
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
):
    """List YARA rules visible to the caller."""
    owner = _require_principal(request)
    rules = await _thread(
        yara_rule_store.list_rules,
        owner=owner,
        category=category,
        enabled=enabled,
        limit=limit,
        offset=offset,
    )
    return [
        YaraRuleSchema(
            id=str(r.id),
            name=r.name,
            description=r.description,
            author=r.author,
            category=r.category,
            namespace=r.namespace,
            version=r.version,
            source=r.source,
            source_sha256=r.source_sha256,
            enabled=r.enabled,
            validation_status=r.validation_status,
            validation_errors=r.validation_errors,
            is_builtin=r.is_builtin,
            created_at=r.created_at.isoformat() if r.created_at else "",
            updated_at=r.updated_at.isoformat() if r.updated_at else "",
        )
        for r in rules
    ]


@router.post("/rules", response_model=YaraRuleSchema, status_code=201)
async def create_rule(
    request: Request,
    payload: YaraRuleCreateRequest,
):
    """Create a new YARA rule.

    The rule is created in ``unvalidated`` state and ``disabled``. It must be
    validated and explicitly activated before it participates in scans.
    """
    owner = _require_principal(request)
    try:
        rule = await _thread(
            yara_rule_store.create_rule,
            name=payload.name,
            description=payload.description,
            author=payload.author,
            category=payload.category,
            namespace=payload.namespace,
            version=payload.version,
            source=payload.source,
            owner=owner,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return YaraRuleSchema(
        id=str(rule.id),
        name=rule.name,
        description=rule.description,
        author=rule.author,
        category=rule.category,
        namespace=rule.namespace,
        version=rule.version,
        source=rule.source,
        source_sha256=rule.source_sha256,
        enabled=rule.enabled,
        validation_status=rule.validation_status,
        validation_errors=rule.validation_errors,
        is_builtin=rule.is_builtin,
        created_at=rule.created_at.isoformat() if rule.created_at else "",
        updated_at=rule.updated_at.isoformat() if rule.updated_at else "",
    )


@router.get("/rules/{rule_id}", response_model=YaraRuleSchema)
async def get_rule(
    request: Request,
    rule_id: str,
):
    """Get one YARA rule by id."""
    owner = _require_principal(request)
    rule = await _thread(yara_rule_store.get_rule, rule_id, owner=owner)
    if rule is None:
        raise HTTPException(status_code=404, detail="Rule not found")
    return YaraRuleSchema(
        id=str(rule.id),
        name=rule.name,
        description=rule.description,
        author=rule.author,
        category=rule.category,
        namespace=rule.namespace,
        version=rule.version,
        source=rule.source,
        source_sha256=rule.source_sha256,
        enabled=rule.enabled,
        validation_status=rule.validation_status,
        validation_errors=rule.validation_errors,
        is_builtin=rule.is_builtin,
        created_at=rule.created_at.isoformat() if rule.created_at else "",
        updated_at=rule.updated_at.isoformat() if rule.updated_at else "",
    )


@router.patch("/rules/{rule_id}", response_model=YaraRuleSchema)
async def update_rule(
    request: Request,
    rule_id: str,
    payload: YaraRuleUpdateRequest,
):
    """Create a new version of a rule.

    The previous version is preserved. Returns the updated rule.
    """
    owner = _require_principal(request)
    try:
        rule = await _thread(
            yara_rule_store.update_rule,
            rule_id,
            owner=owner,
            name=payload.name,
            description=payload.description,
            category=payload.category,
            source=payload.source,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if rule is None:
        raise HTTPException(status_code=404, detail="Rule not found")
    return YaraRuleSchema(
        id=str(rule.id),
        name=rule.name,
        description=rule.description,
        author=rule.author,
        category=rule.category,
        namespace=rule.namespace,
        version=rule.version,
        source=rule.source,
        source_sha256=rule.source_sha256,
        enabled=rule.enabled,
        validation_status=rule.validation_status,
        validation_errors=rule.validation_errors,
        is_builtin=rule.is_builtin,
        created_at=rule.created_at.isoformat() if rule.created_at else "",
        updated_at=rule.updated_at.isoformat() if rule.updated_at else "",
    )


@router.delete("/rules/{rule_id}", status_code=204)
async def delete_rule(
    request: Request,
    rule_id: str,
):
    """Delete a rule. Built-in rules cannot be deleted."""
    owner = _require_principal(request)
    try:
        ok = await _thread(yara_rule_store.delete_rule, rule_id, owner=owner)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if not ok:
        raise HTTPException(status_code=404, detail="Rule not found")
    return None


# ------------------------------------------------------------- validation

@router.post("/rules/{rule_id}/validate", response_model=YaraRuleValidationResponse)
async def validate_rule(
    request: Request,
    rule_id: str,
    payload: YaraRuleValidationRequest | None = None,
):
    """Validate (compile) a rule using the YARA engine.

    If ``source`` is provided, the provided source is validated instead of the
    stored rule. This allows testing a rule before saving it.
    """
    owner = _require_principal(request)
    source = payload.source if payload else None
    try:
        result = await _thread(
            _validate_rule_source,
            rule_id=rule_id,
            owner=owner,
            source=source,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return result


def _validate_rule_source(
    *,
    rule_id: str,
    owner,
    source: str | None,
):
    from malguard.forensics.yara_rules import yara_rule_store
    from malguard.security_intelligence.yara.engine import load_yara_engine

    with session_scope() as db:
        rule = yara_rule_store._row_for_owner(db, rule_id, owner)
        if rule is None:
            raise ValueError("Rule not found")

        # When no custom source is provided, validate and persist the result
        # on the stored rule so activation can see a "valid" status.
        if source is None:
            validated = yara_rule_store.validate_rule(rule_id, owner=owner)
            if validated is None:
                raise ValueError("Rule not found")
            return YaraRuleValidationResponse(
                valid=validated.validation_status == "valid",
                rule_count=1 if validated.validation_status == "valid" else 0,
                errors=(
                    [validated.validation_errors]
                    if validated.validation_errors
                    else []
                ),
                warnings=[],
            )

        test_source = source
        engine = load_yara_engine
        try:
            report = engine.compile_rules({rule.namespace: test_source})
        except Exception as exc:  # noqa: BLE001 - reported, never fatal
            logger.exception("YARA compilation failed for rule %s", rule_id)
            report = {
                "loaded": 0,
                "errors": [f"{type(exc).__name__}: {exc}"],
                "warnings": [],
            }
        return YaraRuleValidationResponse(
            valid=not report.get("errors"),
            rule_count=report.get("loaded", 0),
            errors=report.get("errors", []),
            warnings=report.get("warnings", []),
        )


# ------------------------------------------------------------- versions

@router.get("/rules/{rule_id}/versions", response_model=list[YaraRuleVersionSchema])
async def list_rule_versions(
    request: Request,
    rule_id: str,
):
    """List all versions of a rule, newest first."""
    owner = _require_principal(request)
    versions = await _thread(
        yara_rule_store.get_rule_versions, rule_id, owner=owner
    )
    if versions is None:
        raise HTTPException(status_code=404, detail="Rule not found")
    return [
        YaraRuleVersionSchema(
            id=str(v.id),
            rule_id=str(v.rule_id),
            version=v.version,
            source=v.source,
            source_sha256=v.source_sha256,
            validation_status=v.validation_status,
            validation_errors=v.validation_errors,
            created_at=v.created_at.isoformat() if v.created_at else "",
            updated_at=v.updated_at.isoformat() if v.updated_at else "",
        )
        for v in versions
    ]


@router.get("/rules/{rule_id}/versions/{version_id}", response_model=YaraRuleVersionSchema)
async def get_rule_version(
    request: Request,
    rule_id: str,
    version_id: str,
):
    """Get one rule version by id."""
    owner = _require_principal(request)
    version = await _thread(
        yara_rule_store.get_rule_version, version_id, owner=owner
    )
    if version is None:
        raise HTTPException(status_code=404, detail="Rule version not found")
    return YaraRuleVersionSchema(
        id=str(version.id),
        rule_id=str(version.rule_id),
        version=version.version,
        source=version.source,
        source_sha256=version.source_sha256,
        validation_status=version.validation_status,
        validation_errors=version.validation_errors,
        created_at=version.created_at.isoformat() if version.created_at else "",
        updated_at=version.updated_at.isoformat() if version.updated_at else "",
    )


# ------------------------------------------------------------- testing

@router.post("/rules/{rule_id}/test", response_model=YaraRuleTestResponse)
async def test_rule(
    request: Request,
    rule_id: str,
    payload: YaraRuleTestRequest,
):
    """Test a rule against fixtures.

    Currently returns a placeholder result. Full fixture-based testing
    requires test fixture infrastructure that is beyond the scope of this
    phase.
    """
    owner = _require_principal(request)
    try:
        result = await _thread(
            yara_rule_store.test_rule,
            rule_id=rule_id,
            owner=owner,
            fixture_id=payload.fixture_id,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except NotImplementedError as exc:
        raise HTTPException(status_code=501, detail=str(exc)) from exc
    if result is None:
        raise HTTPException(status_code=404, detail="Rule or version not found")
    return YaraRuleTestResponse(
        id=str(result.id),
        rule_version_id=str(result.rule_version_id),
        fixture_id=result.fixture_id,
        files_scanned=result.files_scanned,
        matches=result.matches,
        validation_errors=result.validation_errors,
        duration_ms=result.duration_ms,
        true_positives=result.true_positives,
        false_positives=result.false_positives,
        true_negatives=result.true_negatives,
        false_negatives=result.false_negatives,
        created_at=result.created_at.isoformat() if result.created_at else "",
    )


@router.get("/tests/{test_id}", response_model=YaraRuleTestResponse)
async def get_test(
    request: Request,
    test_id: str,
):
    """Get one test result by id."""
    owner = _require_principal(request)
    test = await _thread(
        yara_rule_store.get_test, test_id, owner=owner
    )
    if test is None:
        raise HTTPException(status_code=404, detail="Test not found")
    return YaraRuleTestResponse(
        id=str(test.id),
        rule_version_id=str(test.rule_version_id),
        fixture_id=test.fixture_id,
        files_scanned=test.files_scanned,
        matches=test.matches,
        validation_errors=test.validation_errors,
        duration_ms=test.duration_ms,
        true_positives=test.true_positives,
        false_positives=test.false_positives,
        true_negatives=test.true_negatives,
        false_negatives=test.false_negatives,
        created_at=test.created_at.isoformat() if test.created_at else "",
    )


# ------------------------------------------------------------- ruleset

@router.get("/ruleset", response_model=YaraRuleSetSchema)
async def get_ruleset(
    request: Request,
):
    """Get the current active ruleset."""
    _require_principal(request)
    ruleset = await _thread(yara_rule_store.get_ruleset)
    if ruleset is None:
        raise HTTPException(status_code=404, detail="No ruleset found")
    return YaraRuleSetSchema(
        id=str(ruleset.id),
        version=ruleset.version,
        manifest_digest=ruleset.manifest_digest,
        rule_count=ruleset.rule_count,
        activated_at=ruleset.activated_at.isoformat() if ruleset.activated_at else "",
        activated_by=ruleset.activated_by,
        created_at=ruleset.created_at.isoformat() if ruleset.created_at else "",
        updated_at=ruleset.updated_at.isoformat() if ruleset.updated_at else "",
    )


@router.post("/rules/{rule_id}/activate", response_model=YaraRuleSchema)
async def activate_rule(
    request: Request,
    rule_id: str,
):
    """Activate a rule (enable it) and rebuild the active ruleset.

    Only validated rules can be activated.
    """
    owner = _require_principal(request)
    try:
        rule = await _thread(
            yara_rule_store.activate_rule, rule_id, owner=owner
        )
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if rule is None:
        raise HTTPException(status_code=404, detail="Rule not found")
    return YaraRuleSchema(
        id=str(rule.id),
        name=rule.name,
        description=rule.description,
        author=rule.author,
        category=rule.category,
        namespace=rule.namespace,
        version=rule.version,
        source=rule.source,
        source_sha256=rule.source_sha256,
        enabled=rule.enabled,
        validation_status=rule.validation_status,
        validation_errors=rule.validation_errors,
        is_builtin=rule.is_builtin,
        created_at=rule.created_at.isoformat() if rule.created_at else "",
        updated_at=rule.updated_at.isoformat() if rule.updated_at else "",
    )


@router.post("/rules/{rule_id}/deactivate", response_model=YaraRuleSchema)
async def deactivate_rule(
    request: Request,
    rule_id: str,
):
    """Deactivate a rule (disable it) and rebuild the active ruleset."""
    owner = _require_principal(request)
    try:
        rule = await _thread(
            yara_rule_store.deactivate_rule, rule_id, owner=owner
        )
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if rule is None:
        raise HTTPException(status_code=404, detail="Rule not found")
    return YaraRuleSchema(
        id=str(rule.id),
        name=rule.name,
        description=rule.description,
        author=rule.author,
        category=rule.category,
        namespace=rule.namespace,
        version=rule.version,
        source=rule.source,
        source_sha256=rule.source_sha256,
        enabled=rule.enabled,
        validation_status=rule.validation_status,
        validation_errors=rule.validation_errors,
        is_builtin=rule.is_builtin,
        created_at=rule.created_at.isoformat() if rule.created_at else "",
        updated_at=rule.updated_at.isoformat() if rule.updated_at else "",
    )


@router.post("/ruleset/rollback", response_model=YaraRuleSetSchema)
async def rollback_ruleset(
    request: Request,
):
    """Request a ruleset rollback; returns 501 until snapshots are implemented."""
    owner = _require_principal(request)
    try:
        ruleset = await _thread(yara_rule_store.rollback_ruleset, owner=owner)
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except NotImplementedError as exc:
        raise HTTPException(status_code=501, detail=str(exc)) from exc
    if ruleset is None:
        raise HTTPException(status_code=404, detail="No ruleset found")
    return YaraRuleSetSchema(
        id=str(ruleset.id),
        version=ruleset.version,
        manifest_digest=ruleset.manifest_digest,
        rule_count=ruleset.rule_count,
        activated_at=ruleset.activated_at.isoformat() if ruleset.activated_at else "",
        activated_by=ruleset.activated_by,
        created_at=ruleset.created_at.isoformat() if ruleset.created_at else "",
        updated_at=ruleset.updated_at.isoformat() if ruleset.updated_at else "",
    )
