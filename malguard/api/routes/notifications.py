"""Notification configuration API.

Endpoints:

* ``GET /api/v1/notifications/config`` -- get notification configuration
* ``POST /api/v1/notifications/config`` -- create/update notification configuration

These are administrative endpoints: only administrators may configure
notifications. Secrets (SMTP password, webhook secret) are never returned
by the API.
"""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, Query, Request
from sqlalchemy import select

from malguard.api.schemas import (
    NotificationConfigCreateRequest,
    NotificationConfigSchema,
)
from malguard.common.utils.logger import get_logger
from malguard.db.models.watchlist_alert import (
    NotificationConfig,
    NotificationConfigSecret,
)
from malguard.db.session import session_scope
from malguard.security.secret_encryption import encrypt_secret

logger = get_logger("routes.notifications")

router = APIRouter(tags=["notifications"])


def _principal(request: Request):
    return getattr(getattr(request, "state", None), "principal", None)


def _require_principal(request: Request):
    principal = _principal(request)
    if principal is None:
        raise HTTPException(status_code=401, detail="authentication required")
    if not principal.is_admin:
        raise HTTPException(status_code=403, detail="administrator role required")
    return principal


def _config_to_schema(row: NotificationConfig) -> NotificationConfigSchema:
    return NotificationConfigSchema(
        id=str(row.id),
        config_type=row.config_type,
        is_enabled=row.is_enabled,
        webhook_url=row.webhook_url,
        smtp_host=row.smtp_host,
        smtp_port=row.smtp_port,
        smtp_username=row.smtp_username,
        from_address=row.from_address,
        to_addresses=list(row.to_addresses or []),
        created_by=row.created_by,
        created_at=row.created_at.isoformat() if row.created_at else "",
        updated_at=row.updated_at.isoformat() if row.updated_at else "",
    )


@router.get("/notifications/config", response_model=NotificationConfigSchema)
async def get_notification_config(
    request: Request,
    config_type: str = Query("webhook", description="webhook or email"),
):
    """Get notification configuration for a channel.

    Secrets are never returned.
    """
    _require_principal(request)
    with session_scope() as db:
        row = (
            db.execute(
                select(NotificationConfig).where(
                    NotificationConfig.config_type == config_type
                )
            )
            .scalars()
            .first()
        )
    if row is None:
        raise HTTPException(status_code=404, detail="Notification config not found")
    return _config_to_schema(row)


@router.post("/notifications/config", response_model=NotificationConfigSchema)
async def create_notification_config(
    request: Request,
    payload: NotificationConfigCreateRequest,
):
    """Create or update notification configuration.

    Only administrators may call this endpoint. Secrets (SMTP password,
    webhook secret) are stored separately and never returned by the API.
    """
    owner = _require_principal(request)
    config_type = payload.config_type
    if config_type not in ("webhook", "email"):
        raise HTTPException(status_code=400, detail="config_type must be webhook or email")

    encrypted_smtp_password: str | None = None
    if payload.smtp_password:
        try:
            encrypted_smtp_password = encrypt_secret(payload.smtp_password)
        except RuntimeError as exc:
            raise HTTPException(
                status_code=503,
                detail=(
                    "SMTP credential storage is unavailable. Configure a stable "
                    "MALGUARD_SECRET_KEY and retry."
                ),
            ) from exc

    with session_scope() as db:
        existing = (
            db.execute(
                select(NotificationConfig).where(
                    NotificationConfig.config_type == config_type
                )
            )
            .scalars()
            .first()
        )
        if existing:
            # Update in place.
            existing.is_enabled = payload.is_enabled
            existing.webhook_url = payload.webhook_url
            existing.smtp_host = payload.smtp_host
            existing.smtp_port = payload.smtp_port
            existing.smtp_username = payload.smtp_username
            existing.from_address = payload.from_address
            existing.to_addresses = list(payload.to_addresses or [])
            # Store secrets separately.
            if encrypted_smtp_password is not None:
                secret = (
                    db.execute(
                        select(NotificationConfigSecret).where(
                            NotificationConfigSecret.config_id == existing.id,
                            NotificationConfigSecret.secret_key == "smtp_password",
                        )
                    )
                    .scalars()
                    .first()
                )
                if secret:
                    secret.encrypted_value = encrypt_secret(payload.smtp_password)
                else:
                    db.add(
                        NotificationConfigSecret(
                            config_id=existing.id,
                            secret_key="smtp_password",
                            encrypted_value=encrypted_smtp_password,
                        )
                    )
            db.flush()
            return _config_to_schema(existing)
        else:
            row = NotificationConfig(
                config_type=config_type,
                is_enabled=payload.is_enabled,
                webhook_url=payload.webhook_url,
                smtp_host=payload.smtp_host,
                smtp_port=payload.smtp_port,
                smtp_username=payload.smtp_username,
                from_address=payload.from_address,
                to_addresses=list(payload.to_addresses or []),
                created_by=owner.username,
            )
            db.add(row)
            db.flush()
            if encrypted_smtp_password is not None:
                db.add(
                    NotificationConfigSecret(
                        config_id=row.id,
                        secret_key="smtp_password",
                        encrypted_value=encrypted_smtp_password,
                    )
                )
            db.flush()
            return _config_to_schema(row)


__all__ = [
    "router",
]
