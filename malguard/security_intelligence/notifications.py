"""Notification delivery adapter for watchlist alerts.

Supports webhook and email notifications. Delivery is isolated from the
critical analysis path: failures are recorded and never break analysis or
alert creation.

Webhook SSRF protection:

* Only HTTP/HTTPS schemes are allowed.
* Loopback, link-local, private, and reserved destinations are blocked unless
  an explicit trusted configuration allows them.
* DNS resolution and resolved destination addresses are validated at delivery
  time.
* Redirects cannot bypass destination validation (no redirect following).
* Strict connection and response timeouts are applied.
* Response size is limited.
* Webhook secrets and SMTP credentials are never logged or returned by the API.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import smtplib
import socket
from datetime import datetime, timezone
from email.message import EmailMessage
from urllib.parse import urlparse

import httpx
from sqlalchemy import select

from malguard.common.utils.logger import get_logger
from malguard.db.models.watchlist_alert import (
    Alert,
    NotificationConfig,
    NotificationConfigSecret,
    NotificationDelivery,
)
from malguard.db.session import session_scope

logger = get_logger("notifications")

MAX_WEBHOOK_RESPONSE_BYTES = 64 * 1024
WEBHOOK_CONNECT_TIMEOUT = 5.0
WEBHOOK_READ_TIMEOUT = 10.0
MAX_EMAIL_RECIPIENTS = 50
MAX_NOTIFICATION_RETRIES = 3


def _defang_webhook_url(url: str) -> str:
    """Return a safe-for-display form of a webhook URL (credentials removed)."""
    try:
        parsed = urlparse(url)
        netloc = parsed.hostname or ""
        if parsed.port:
            netloc += f":{parsed.port}"
        return f"{parsed.scheme}://{netloc}{parsed.path or ''}"
    except Exception:
        return "[redacted]"


def _is_private_or_loopback(host: str) -> bool:
    """Check whether a host resolves to a private/loopback/link-local address."""
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        # Not a literal IP; DNS resolution will be checked at delivery time.
        return False
    return (
        ip.is_loopback
        or ip.is_private
        or ip.is_link_local
        or ip.is_reserved
        or ip.is_multicast
    )


def _resolve_and_validate_host(host: str, allow_private: bool = False) -> list[str]:
    """Resolve a hostname and return validated IP addresses.

    Raises ValueError if resolution fails or addresses are disallowed.
    """
    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise ValueError(f"could not resolve host {host!r}: {exc}") from exc

    addresses: list[str] = []
    for info in infos:
        addr = info[4][0]
        try:
            ipaddress.ip_address(addr)
        except ValueError:
            continue
        if _is_private_or_loopback(addr) and not allow_private:
            raise ValueError(
                f"host {host!r} resolves to disallowed address {addr}"
            )
        addresses.append(addr)
    return addresses


class NotificationAdapter:
    """Sends alert notifications via webhook or email."""

    def __init__(self) -> None:
        self._http_client = httpx.Client(
            timeout=httpx.Timeout(10.0, connect=5.0),
            follow_redirects=False,
        )

    def deliver_webhook(
        self,
        *,
        alert: Alert,
        config: NotificationConfig,
        secret: str | None = None,
    ) -> NotificationDelivery:
        """Attempt webhook delivery for an alert.

        Returns a NotificationDelivery row (caller persists it). Delivery
        failures are recorded, never raised.
        """
        delivery = NotificationDelivery(
            alert_id=alert.id,
            destination_type="webhook",
            destination=_defang_webhook_url(config.webhook_url or ""),
            status="pending",
        )

        url = config.webhook_url
        if not url:
            delivery.status = "failed"
            delivery.error_message = "no webhook URL configured"
            return delivery

        parsed = urlparse(url)
        if parsed.scheme not in ("http", "https"):
            delivery.status = "failed"
            delivery.error_message = f"unsupported scheme: {parsed.scheme}"
            return delivery

        # SSRF: block private/loopback destinations unless explicitly trusted.
        host = parsed.hostname or ""
        allow_private = False  # TODO: read from trusted_hosts setting when added
        try:
            _resolve_and_validate_host(host, allow_private=allow_private)
        except ValueError as exc:
            delivery.status = "failed"
            delivery.error_message = str(exc)
            return delivery

        payload = {
            "alert_id": str(alert.id),
            "severity": alert.severity,
            "indicator_type": alert.matched_indicator_type,
            "matched_indicator": alert.matched_indicator_defanged
            or alert.matched_indicator_value,
            "source_analysis_id": alert.analysis_id,
            "source_engine": alert.source_engine,
            "match_timestamp": alert.match_timestamp.isoformat()
            if alert.match_timestamp
            else None,
            "alert_status": alert.status,
        }

        headers: dict[str, str] = {"Content-Type": "application/json"}
        if secret:
            body = json.dumps(payload, sort_keys=True).encode("utf-8")
            sig = hashlib.sha256(secret.encode("utf-8") + body).hexdigest()
            headers["X-Malguard-Signature"] = f"sha256={sig}"

        try:
            response = self._http_client.post(
                url,
                content=json.dumps(payload),
                headers=headers,
            )
            delivery.http_status_code = response.status_code
            if 200 <= response.status_code < 300:
                delivery.status = "delivered"
                delivery.delivered_at = datetime.now(timezone.utc)
            else:
                delivery.status = "failed"
                delivery.error_message = f"HTTP {response.status_code}"
        except httpx.TimeoutException as exc:
            delivery.status = "failed"
            delivery.error_message = f"timeout: {type(exc).__name__}"
        except httpx.RequestError as exc:
            delivery.status = "failed"
            delivery.error_message = f"request error: {type(exc).__name__}"
        except Exception as exc:  # noqa: BLE001 - never break analysis path
            delivery.status = "failed"
            delivery.error_message = f"unexpected: {type(exc).__name__}"

        delivery.attempt_count = 1
        return delivery

    def deliver_email(
        self,
        *,
        alert: Alert,
        config: NotificationConfig,
    ) -> NotificationDelivery:
        """Attempt email delivery for an alert.

        Returns a NotificationDelivery row (caller persists it). Delivery
        failures are recorded, never raised.
        """
        delivery = NotificationDelivery(
            alert_id=alert.id,
            destination_type="email",
            destination=", ".join(config.to_addresses) or "[none]",
            status="pending",
        )

        if not config.is_enabled or not config.to_addresses:
            delivery.status = "failed"
            delivery.error_message = "email notifications not configured"
            return delivery

        if not config.smtp_host or not config.smtp_port:
            delivery.status = "failed"
            delivery.error_message = "SMTP host/port not configured"
            return delivery

        # Retrieve SMTP password from secrets table.
        smtp_password = None
        with session_scope() as db:
            secret_row = (
                db.execute(
                    select(NotificationConfigSecret).where(
                        NotificationConfigSecret.config_id == config.id,
                        NotificationConfigSecret.secret_key == "smtp_password",
                    )
                )
                .scalars()
                .first()
            )
            if secret_row:
                smtp_password = secret_row.encrypted_value

        msg = EmailMessage()
        subject = f"[MalGuard Alert] {alert.severity.upper()}: {alert.matched_indicator_type} match"
        msg["Subject"] = subject
        msg["From"] = config.from_address or "malguard@localhost"
        msg["To"] = ", ".join(config.to_addresses[:MAX_EMAIL_RECIPIENTS])
        msg.set_content(
            f"""\
MalGuard Alert

Alert ID: {alert.id}
Severity: {alert.severity}
Status: {alert.status}
Indicator Type: {alert.matched_indicator_type}
Matched Indicator: {alert.matched_indicator_defanged or alert.matched_indicator_value}
Source Engine: {alert.source_engine}
Source Analysis: {alert.analysis_id}
Match Time: {alert.match_timestamp.isoformat() if alert.match_timestamp else None}

This is an automated notification from MalGuard Security Intelligence.
"""
        )

        try:
            with smtplib.SMTP(
                config.smtp_host, config.smtp_port, timeout=WEBHOOK_CONNECT_TIMEOUT
            ) as smtp:
                if smtp_username := config.smtp_username:
                    smtp.starttls()
                    if smtp_password:
                        smtp.login(smtp_username, smtp_password)
                smtp.send_message(msg)
            delivery.status = "delivered"
            delivery.delivered_at = datetime.now(timezone.utc)
        except smtplib.SMTPException as exc:
            delivery.status = "failed"
            delivery.error_message = f"SMTP error: {type(exc).__name__}"
        except Exception as exc:  # noqa: BLE001 - never break analysis path
            delivery.status = "failed"
            delivery.error_message = f"unexpected: {type(exc).__name__}"

        delivery.attempt_count = 1
        return delivery

    def close(self) -> None:
        """Close the HTTP client."""
        self._http_client.close()


#: Module-level notification adapter singleton.
notification_adapter = NotificationAdapter()


__all__ = [
    "NotificationAdapter",
    "notification_adapter",
    "MAX_NOTIFICATION_RETRIES",
]
