"""Notification delivery adapter for watchlist alerts.

Supports webhook and email notifications. Delivery is isolated from the
critical analysis path: failures are recorded and never break analysis or
alert creation.

Webhook SSRF protection:

* Only HTTP/HTTPS schemes are allowed.
* Non-global, loopback, link-local, private, and reserved destinations are blocked unless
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
import hmac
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
from malguard.security.secret_encryption import decrypt_secret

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


def _is_non_global_address(host: str) -> bool:
    """Return whether an IP address is not globally routable."""
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        # Not a literal IP; DNS resolution will be checked at delivery time.
        return False
    # IPv4-mapped IPv6 literals must be classified by their mapped IPv4 value;
    # otherwise ::ffff:127.0.0.1 can evade a naïve IPv6-only check.
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    # Webhooks may target globally routable addresses only. This also rejects
    # unspecified, reserved, documentation, multicast and other non-global
    # special-purpose ranges in addition to private and loopback addresses.
    return not ip.is_global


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
        if _is_non_global_address(addr) and not allow_private:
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
            # Do not let ambient HTTP(S)_PROXY variables redirect a request
            # away from the address that passed the SSRF validation below.
            trust_env=False,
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

        # SSRF: reject URL userinfo, malformed ports, and any DNS answer that
        # is private/reserved. Connect to the exact validated IP below instead
        # of resolving the hostname a second time (DNS-rebinding protection).
        host = parsed.hostname or ""
        try:
            if not host or parsed.username is not None or parsed.password is not None:
                raise ValueError("webhook URL must have a hostname and no embedded credentials")
            port = parsed.port
            if port is not None and not 1 <= port <= 65535:
                raise ValueError("webhook URL port is invalid")
            resolved = _resolve_and_validate_host(host, allow_private=False)
            if not resolved:
                raise ValueError("webhook hostname did not resolve to an IP address")
        except ValueError as exc:
            delivery.status = "failed"
            delivery.error_message = str(exc)
            return delivery

        address = resolved[0]
        connect_host = f"[{address}]" if ":" in address else address
        if port is not None:
            connect_host = f"{connect_host}:{port}"
        pinned_url = parsed._replace(netloc=connect_host, fragment="").geturl()

        try:
            host_ip = ipaddress.ip_address(host)
            host_header = f"[{host}]" if host_ip.version == 6 else host
            sni_hostname = None
        except ValueError:
            try:
                host_header = host.encode("idna").decode("ascii")
            except UnicodeError:
                delivery.status = "failed"
                delivery.error_message = "webhook hostname is invalid"
                return delivery
            sni_hostname = host_header
        if port is not None:
            host_header = f"{host_header}:{port}"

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

        body = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        headers: dict[str, str] = {
            "Content-Type": "application/json",
            "Host": host_header,
        }
        if secret:
            sig = hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()
            headers["X-Malguard-Signature"] = f"sha256={sig}"
        extensions = (
            {"sni_hostname": sni_hostname}
            if sni_hostname and parsed.scheme == "https"
            else {}
        )

        try:
            # Stream rather than buffering an arbitrary response body. The URL
            # points at a validated literal IP; Host and TLS SNI retain the
            # configured hostname for virtual hosting and certificate checks.
            with self._http_client.stream(
                "POST",
                pinned_url,
                content=body,
                headers=headers,
                extensions=extensions,
            ) as response:
                response_bytes = 0
                oversized = False
                for chunk in response.iter_bytes(chunk_size=8192):
                    response_bytes += len(chunk)
                    if response_bytes > MAX_WEBHOOK_RESPONSE_BYTES:
                        oversized = True
                        break
                delivery.http_status_code = response.status_code
                if oversized:
                    delivery.status = "failed"
                    delivery.error_message = (
                        f"response exceeded {MAX_WEBHOOK_RESPONSE_BYTES} bytes"
                    )
                elif 200 <= response.status_code < 300:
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
        try:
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
                    smtp_password = decrypt_secret(secret_row.encrypted_value)
        except Exception as exc:  # noqa: BLE001 - never break the analysis path
            logger.warning(
                "SMTP credential unavailable; configure a stable notification "
                "encryption key and re-save or migrate the credential (%s)",
                type(exc).__name__,
            )
            delivery.status = "failed"
            delivery.error_message = "SMTP credential unavailable or cannot be decrypted"
            delivery.attempt_count = 1
            return delivery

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
