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
import hmac
import http.client
import ipaddress
import json
import smtplib
import socket
import ssl
from datetime import datetime, timezone
from email.message import EmailMessage
from urllib.parse import urlparse, urlsplit

from sqlalchemy import select

from config.settings import settings
from malguard.common.utils.logger import get_logger
from malguard.db.models.watchlist_alert import (
    Alert,
    NotificationConfig,
    NotificationConfigSecret,
    NotificationDelivery,
)
from malguard.db.session import session_scope
from malguard.security.secret_encryption import (
    SecretEncryptionError,
    decrypt_secret,
    encrypt_secret,
    is_encrypted_secret,
)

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
    """Return true for any address that is not globally routable."""
    try:
        return not ipaddress.ip_address(host).is_global
    except ValueError:
        return True


def _resolve_and_validate_host(host: str) -> list[str]:
    """Resolve a webhook host and reject the entire answer if any IP is unsafe."""
    if not host:
        raise ValueError("webhook URL has no hostname")
    try:
        literal = ipaddress.ip_address(host)
        addresses = [str(literal)]
    except ValueError:
        try:
            infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
        except socket.gaierror as exc:
            raise ValueError(f"could not resolve webhook host {host!r}") from exc
        addresses = list(dict.fromkeys(str(info[4][0]) for info in infos))
    if not addresses:
        raise ValueError(f"webhook host {host!r} resolved to no addresses")
    for addr in addresses:
        if _is_private_or_loopback(addr):
            raise ValueError(
                f"webhook host {host!r} resolves to a non-public address"
            )
    return addresses


class _PinnedHTTPConnection(http.client.HTTPConnection):
    """HTTP connection that dials a previously validated numeric IP address."""

    def __init__(self, host: str, port: int, address: str, timeout: float) -> None:
        super().__init__(host, port=port, timeout=timeout)
        self._pinned_address = address

    def connect(self) -> None:
        self.sock = socket.create_connection(
            (self._pinned_address, self.port), WEBHOOK_CONNECT_TIMEOUT
        )
        self.sock.settimeout(WEBHOOK_READ_TIMEOUT)


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPS connection pinned to a validated IP while retaining host SNI."""

    def __init__(
        self, host: str, port: int, address: str, timeout: float
    ) -> None:
        self._tls_context = ssl.create_default_context()
        super().__init__(
            host, port=port, timeout=timeout, context=self._tls_context
        )
        self._pinned_address = address

    def connect(self) -> None:
        raw = socket.create_connection(
            (self._pinned_address, self.port), WEBHOOK_CONNECT_TIMEOUT
        )
        try:
            self.sock = self._tls_context.wrap_socket(raw, server_hostname=self.host)
            self.sock.settimeout(WEBHOOK_READ_TIMEOUT)
        except Exception:
            raw.close()
            raise


def _load_notification_secret(config_id: str, secret_key: str) -> str | None:
    """Load a secret and lazily migrate a pre-encryption plaintext row."""
    with session_scope() as db:
        row = (
            db.execute(
                select(NotificationConfigSecret).where(
                    NotificationConfigSecret.config_id == config_id,
                    NotificationConfigSecret.secret_key == secret_key,
                )
            )
            .scalars()
            .first()
        )
        if row is None:
            return None
        row_id = row.id
        stored = row.encrypted_value

    plaintext = decrypt_secret(stored)
    if not is_encrypted_secret(stored):
        # A legacy plaintext is never used for SMTP/webhook delivery until it
        # has been rewritten as ciphertext under the configured independent key.
        ciphertext = encrypt_secret(plaintext)
        with session_scope() as db:
            current = db.get(NotificationConfigSecret, row_id)
            if current is not None and current.encrypted_value == stored:
                current.encrypted_value = ciphertext
    return plaintext


class NotificationAdapter:
    """Sends alert notifications via webhook and email."""

    def __init__(self) -> None:
        pass

    def deliver_webhook(
        self,
        *,
        alert: Alert,
        config: NotificationConfig,
        secret: str | None = None,
    ) -> NotificationDelivery:
        """Deliver a bounded webhook request over a DNS-pinned connection.

        The exact IP checked below is the IP dialled by the socket; no second
        DNS lookup occurs between validation and connect. Redirects are never
        followed, and the response body is capped while streaming from the peer.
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

        try:
            parsed = urlsplit(url)
            if parsed.scheme not in ("http", "https"):
                raise ValueError("webhook URL must use HTTP or HTTPS")
            if settings.env == "production" and parsed.scheme != "https":
                raise ValueError("production webhook URLs must use HTTPS")
            if parsed.username is not None or parsed.password is not None:
                raise ValueError("webhook URL must not contain embedded credentials")
            if parsed.fragment:
                raise ValueError("webhook URL must not contain a fragment")
            host = parsed.hostname or ""
            hostname = host.encode("idna").decode("ascii")
            port = parsed.port or (443 if parsed.scheme == "https" else 80)
            addresses = _resolve_and_validate_host(hostname)
        except (ValueError, UnicodeError) as exc:
            delivery.status = "failed"
            delivery.error_message = str(exc)[:500]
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
        body = json.dumps(
            payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False
        ).encode("utf-8")
        headers: dict[str, str] = {"Content-Type": "application/json"}
        if secret is None:
            try:
                secret = _load_notification_secret(str(config.id), "webhook_secret")
            except SecretEncryptionError:
                delivery.status = "failed"
                delivery.error_message = "webhook secret unavailable or encryption key invalid"
                return delivery
        if secret:
            signature = hmac.new(
                secret.encode("utf-8"), body, hashlib.sha256
            ).hexdigest()
            headers["X-Malguard-Signature"] = f"sha256={signature}"

        default_port = 443 if parsed.scheme == "https" else 80
        host_header = f"[{hostname}]" if ":" in hostname else hostname
        if port != default_port:
            host_header = f"{host_header}:{port}"
        headers["Host"] = host_header
        target = parsed.path or "/"
        if parsed.query:
            target += "?" + parsed.query

        connection: http.client.HTTPConnection | None = None
        try:
            if parsed.scheme == "https":
                connection = _PinnedHTTPSConnection(
                    hostname, port, addresses[0], WEBHOOK_READ_TIMEOUT
                )
            else:
                connection = _PinnedHTTPConnection(
                    hostname, port, addresses[0], WEBHOOK_READ_TIMEOUT
                )
            connection.request("POST", target, body=body, headers=headers)
            response = connection.getresponse()
            delivery.http_status_code = response.status
            # Read at most cap + 1 byte; never buffer an attacker-controlled
            # response in full. Redirects remain ordinary non-2xx failures.
            response_body = response.read(MAX_WEBHOOK_RESPONSE_BYTES + 1)
            if len(response_body) > MAX_WEBHOOK_RESPONSE_BYTES:
                delivery.status = "failed"
                delivery.error_message = (
                    f"webhook response exceeded {MAX_WEBHOOK_RESPONSE_BYTES} bytes"
                )
            elif 200 <= response.status < 300:
                delivery.status = "delivered"
                delivery.delivered_at = datetime.now(timezone.utc)
            else:
                delivery.status = "failed"
                delivery.error_message = f"HTTP {response.status}"
        except (OSError, ssl.SSLError, http.client.HTTPException) as exc:
            delivery.status = "failed"
            delivery.error_message = f"request error: {type(exc).__name__}"
        except Exception as exc:  # noqa: BLE001 - never break analysis path
            delivery.status = "failed"
            delivery.error_message = f"unexpected: {type(exc).__name__}"
        finally:
            if connection is not None:
                connection.close()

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

        # Retrieve and decrypt SMTP password. Legacy plaintext rows are
        # rewritten to ciphertext before the credential is used.
        try:
            smtp_password = _load_notification_secret(
                str(config.id), "smtp_password"
            )
        except SecretEncryptionError:
            delivery.status = "failed"
            delivery.error_message = "SMTP credential unavailable or encryption key invalid"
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
        """Compatibility no-op; pinned connections are closed per delivery."""
        return None


#: Module-level notification adapter singleton.
notification_adapter = NotificationAdapter()


__all__ = [
    "NotificationAdapter",
    "notification_adapter",
    "MAX_NOTIFICATION_RETRIES",
]
