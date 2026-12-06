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

import hmac
import ipaddress
import json
import smtplib
import socket
import ssl
from datetime import datetime, timezone
from email.message import EmailMessage
from urllib.parse import urlsplit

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
        parsed = urlsplit(url)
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
    """Resolve once and reject every non-public address by default."""
    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise ValueError(f"could not resolve host {host!r}: {exc}") from exc
    addresses: list[str] = []
    for info in infos:
        address = info[4][0]
        try:
            ip = ipaddress.ip_address(address)
        except ValueError:
            continue
        if not ip.is_global and not allow_private:
            raise ValueError(f"host {host!r} resolves to disallowed address {address}")
        addresses.append(str(ip))
    if not addresses:
        raise ValueError(f"host {host!r} did not resolve to an IP address")
    return sorted(set(addresses))


def _webhook_signature(secret: str, body: bytes) -> str:
    """Return the interoperable HMAC-SHA256 signature for an exact body."""
    return hmac.new(secret.encode("utf-8"), body, digestmod="sha256").hexdigest()


def _post_webhook_pinned(url: str, body: bytes, headers: dict[str, str]) -> int:
    """POST to a validated IP without a second DNS lookup or unbounded response."""
    if any(ch in url for ch in ("\r", "\n", "\x00")):
        raise ValueError("webhook URL contains control characters")
    parsed = urlsplit(url)
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        raise ValueError(f"unsupported scheme: {parsed.scheme}")
    if not parsed.hostname or parsed.username is not None or parsed.password is not None:
        raise ValueError("webhook URL must include a host and must not contain credentials")
    if parsed.fragment:
        raise ValueError("webhook URL fragments are not allowed")
    try:
        port = parsed.port or (443 if scheme == "https" else 80)
    except ValueError as exc:
        raise ValueError("webhook URL contains an invalid port") from exc
    if not 1 <= port <= 65535:
        raise ValueError("webhook URL contains an invalid port")

    host = parsed.hostname
    addresses = _resolve_and_validate_host(host, allow_private=False)
    target = parsed.path or "/"
    if parsed.query:
        target += "?" + parsed.query
    if not target.startswith("/") or any(ch in target for ch in ("\r", "\n")):
        raise ValueError("webhook request target is invalid")
    try:
        literal = ipaddress.ip_address(host)
        host_for_header = f"[{host}]" if literal.version == 6 else host
    except ValueError:
        host_for_header = host
    default_port = 443 if scheme == "https" else 80
    host_header = host_for_header if port == default_port else f"{host_for_header}:{port}"

    request_headers = {
        "Host": host_header,
        "Connection": "close",
        "Content-Length": str(len(body)),
        "Content-Type": "application/json",
        "Accept-Encoding": "identity",
        "User-Agent": "MalGuard-Webhook/1.0",
    }
    request_headers.update(headers)
    for request_header_name, request_header_value in request_headers.items():
        if any(
            ch in request_header_name + request_header_value
            for ch in ("\r", "\n", "\x00")
        ):
            raise ValueError("webhook request contains an invalid header")
    header_block = "".join(
        f"{name}: {value}\r\n" for name, value in request_headers.items()
    )
    request = (
        f"POST {target} HTTP/1.1\r\n{header_block}\r\n".encode("ascii") + body
    )

    last_error: Exception | None = None
    for address in addresses:
        raw = None
        reader = None
        try:
            # Numeric destination is exactly the address validated above.
            raw = socket.create_connection(
                (address, port), timeout=WEBHOOK_CONNECT_TIMEOUT
            )
            raw.settimeout(WEBHOOK_READ_TIMEOUT)
            if scheme == "https":
                raw = ssl.create_default_context().wrap_socket(
                    raw, server_hostname=host
                )
            raw.sendall(request)
            reader = raw.makefile("rb")

            status_line = reader.readline(8193)
            if not status_line or len(status_line) > 8192:
                raise ValueError("webhook returned an invalid HTTP status line")
            parts = status_line.split(None, 2)
            if len(parts) < 2 or not parts[0].startswith(b"HTTP/"):
                raise ValueError("webhook returned an invalid HTTP status line")
            try:
                status_code = int(parts[1])
            except ValueError as exc:
                raise ValueError("webhook returned an invalid HTTP status code") from exc

            response_headers: dict[str, str] = {}
            total_header_bytes = len(status_line)
            header_count = 0
            while True:
                header_line = reader.readline(8193)
                total_header_bytes += len(header_line)
                if (
                    not header_line
                    or len(header_line) > 8192
                    or total_header_bytes > 16 * 1024
                ):
                    raise ValueError("webhook response headers exceed the 16 KiB size limit")
                if header_line in (b"\r\n", b"\n"):
                    break
                header_count += 1
                if header_count > 100 or b":" not in header_line:
                    raise ValueError("webhook returned too many or malformed response headers")
                header_key, header_value = header_line.split(b":", 1)
                response_header_name = header_key.decode("latin-1").strip().lower()
                if response_header_name in response_headers:
                    raise ValueError("webhook returned a duplicate response header")
                response_headers[response_header_name] = header_value.decode("latin-1").strip()

            length_value = response_headers.get("content-length")
            if length_value is not None:
                try:
                    response_length = int(length_value)
                except ValueError as exc:
                    raise ValueError("webhook returned an invalid Content-Length") from exc
                if response_length < 0 or response_length > MAX_WEBHOOK_RESPONSE_BYTES:
                    raise ValueError("webhook response exceeds the 64 KiB size limit")
                response_body = reader.read(response_length)
                if len(response_body) != response_length:
                    raise ValueError("webhook response body ended before Content-Length")
            else:
                # The request demands Connection: close. Read at most one byte
                # beyond the cap to detect an oversized close-delimited/chunked
                # response, then close the connection without following redirects.
                response_body = reader.read(MAX_WEBHOOK_RESPONSE_BYTES + 1)
                if len(response_body) > MAX_WEBHOOK_RESPONSE_BYTES:
                    raise ValueError("webhook response exceeds the 64 KiB size limit")
            if len(response_body) > MAX_WEBHOOK_RESPONSE_BYTES:
                raise ValueError("webhook response exceeds the 64 KiB size limit")
            return status_code
        except (OSError, ssl.SSLError, ValueError) as exc:
            last_error = exc
            if isinstance(exc, (TimeoutError, socket.timeout, ssl.SSLError, ValueError)):
                raise
        finally:
            if reader is not None:
                reader.close()
            if raw is not None:
                raw.close()
    raise OSError("could not connect to any validated webhook address") from last_error

class NotificationAdapter:
    """Sends alert notifications via webhook or email."""

    def __init__(self) -> None:
        # Webhook connections are short-lived and destination-pinned.
        pass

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
        try:
            parsed = urlsplit(url)
            if parsed.scheme.lower() not in ("http", "https"):
                raise ValueError(f"unsupported scheme: {parsed.scheme}")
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

        body = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        headers: dict[str, str] = {}
        if secret:
            headers["X-Malguard-Signature"] = f"sha256={_webhook_signature(secret, body)}"
        try:
            status_code = _post_webhook_pinned(url, body, headers)
            delivery.http_status_code = status_code
            if 200 <= status_code < 300:
                delivery.status = "delivered"
                delivery.delivered_at = datetime.now(timezone.utc)
            else:
                delivery.status = "failed"
                delivery.error_message = f"HTTP {status_code}"
        except (TimeoutError, socket.timeout) as exc:
            delivery.status = "failed"
            delivery.error_message = f"timeout: {type(exc).__name__}"
        except ValueError as exc:
            delivery.status = "failed"
            message = str(exc).lower()
            if "disallowed address" in message or "private" in message or "loopback" in message:
                delivery.error_message = "destination host is disallowed by SSRF protection"
            elif "could not resolve" in message or "did not resolve" in message:
                delivery.error_message = "destination host could not be resolved"
            else:
                # Validation details can contain hostnames, addresses or
                # attacker-controlled URL text. Keep the public delivery
                # record useful without reflecting those values.
                delivery.error_message = "webhook request was rejected by URL or SSRF validation"
        except Exception as exc:  # noqa: BLE001 - never break analysis path
            delivery.status = "failed"
            delivery.error_message = f"request error: {type(exc).__name__}"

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
                from malguard.security.secret_encryption import (
                    decrypt_secret,
                    encrypt_secret,
                    is_encrypted_secret,
                )
                try:
                    smtp_password = decrypt_secret(secret_row.encrypted_value)
                    if not is_encrypted_secret(secret_row.encrypted_value):
                        secret_row.encrypted_value = encrypt_secret(smtp_password)
                except (ValueError, RuntimeError) as exc:
                    logger.warning(
                        "SMTP credential unavailable; configure a stable "
                        "MALGUARD_SECRET_KEY and re-save or migrate the credential (%s)",
                        type(exc).__name__,
                    )
                    delivery.status = "failed"
                    delivery.error_message = (
                        "SMTP credential unavailable or cannot be decrypted"
                    )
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
            if config.smtp_port == 465:
                smtp_context = ssl.create_default_context()
                with smtplib.SMTP_SSL(
                    config.smtp_host,
                    config.smtp_port,
                    timeout=WEBHOOK_CONNECT_TIMEOUT,
                    context=smtp_context,
                ) as smtp:
                    if (smtp_username := config.smtp_username) and smtp_password:
                        smtp.login(smtp_username, smtp_password)
                    smtp.send_message(msg)
            else:
                with smtplib.SMTP(
                    config.smtp_host,
                    config.smtp_port,
                    timeout=WEBHOOK_CONNECT_TIMEOUT,
                ) as smtp:
                    # Never send credentials or alert content over cleartext.
                    smtp.starttls(context=ssl.create_default_context())
                    if (smtp_username := config.smtp_username) and smtp_password:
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
        """Compatibility no-op; webhook connections close after each request."""
        return None


#: Module-level notification adapter singleton.
notification_adapter = NotificationAdapter()


__all__ = [
    "NotificationAdapter",
    "notification_adapter",
    "MAX_NOTIFICATION_RETRIES",
]
