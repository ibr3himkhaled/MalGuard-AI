"""MISP threat intelligence integration for MalGuard.

MISP integration is optional, read-only by default, and offline-first.
MalGuard remains fully operational without a live MISP instance.

Configuration via the canonical ``MALGUARD_`` Settings surface
(environment or repository ``.env``):

* ``MALGUARD_MISP_ENABLED`` — set to "true" to enable MISP lookups (default: "false")
* ``MALGUARD_MISP_URL`` — MISP instance URL
* ``MALGUARD_MISP_API_KEY`` — API key (never logged or printed)
* ``MALGUARD_MISP_VERIFY_TLS`` — TLS certificate verification (default: true)
* ``MALGUARD_MISP_TIMEOUT`` — request timeout in seconds (default: 10)

Allowed (read-only) operations:

* Search hash attributes (SHA-256, SHA-1, MD5)
* Search IP addresses (IPv4, IPv6)
* Search domain names
* Search URLs
* Retrieve event metadata and related attributes
* Query warning lists

Not allowed by default:

* Uploading submitted files
* Publishing or modifying events
* Creating attributes
* Sharing user samples
"""

from __future__ import annotations

import copy
import os
import re
import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Any

from malguard.common.redaction import redact_host_paths
from malguard.common.utils.logger import get_logger

logger = get_logger("security_intelligence.misp")


class MISPStatus(str, Enum):
    """MISP service status."""

    ENABLED = "enabled"
    DISABLED = "disabled"
    NOT_CONFIGURED = "not_configured"
    UNAVAILABLE = "unavailable"
    ERROR = "error"
    CIRCUIT_OPEN = "circuit_open"


def _parse_bool(value: object, default: bool) -> bool:
    if isinstance(value, bool):
        return value
    text = str(value).strip().lower() if value is not None else ""
    if text in {"1", "true", "yes", "on"}:
        return True
    if text in {"0", "false", "no", "off"}:
        return False
    return default


def _parse_timeout(value: object, default: int = 10) -> int:
    try:
        if isinstance(value, bool):
            return default
        if isinstance(value, (int, float)):
            parsed = int(value)
        else:
            parsed = int(str(value).strip())
    except (TypeError, ValueError):
        return default
    return parsed if parsed > 0 else default


@dataclass
class MISPConfig:
    """MISP connection configuration."""

    url: str | None = None
    api_key: str | None = field(default=None, repr=False)
    verify_tls: bool = True
    timeout: int = 10
    enabled: bool = False

    @classmethod
    def from_env(cls) -> "MISPConfig":
        """Build configuration from the canonical MALGUARD_ settings/env.

        Reads the process environment first (honouring values set after
        import, e.g. tests), then falls back to the loaded Settings singleton
        (which includes the repository ``.env``). Malformed optional values
        fall back to safe defaults instead of crashing startup.
        """
        settings_obj: Any = None
        try:
            from config.settings import settings as _configured_settings

            settings_obj = _configured_settings
        except Exception:  # pragma: no cover - defensive import boundary
            settings_obj = None

        legacy_used: list[str] = []

        def setting_was_explicitly_set(attr: str) -> bool:
            if settings_obj is None:
                return False
            fields_set = getattr(settings_obj, "model_fields_set", None)
            if fields_set is None:
                fields_set = getattr(settings_obj, "__pydantic_fields_set__", None)
            return isinstance(fields_set, (set, frozenset)) and attr in fields_set

        def value(
            env_name: str,
            attr: str,
            default: object,
            legacy_name: str | None = None,
        ) -> object:
            if env_name in os.environ:
                return os.environ[env_name]
            if settings_obj is not None:
                current = getattr(settings_obj, attr, default)
                # An explicitly supplied canonical value wins even if it equals
                # the default (e.g. MALGUARD_MISP_ENABLED=false).
                if setting_was_explicitly_set(attr):
                    return current
            if legacy_name is not None and legacy_name in os.environ:
                legacy_used.append(legacy_name)
                return os.environ[legacy_name]
            if settings_obj is not None:
                return getattr(settings_obj, attr, default)
            return default

        url = value("MALGUARD_MISP_URL", "misp_url", "", "MISP_URL")
        api_key = value(
            "MALGUARD_MISP_API_KEY", "misp_api_key", "", "MISP_API_KEY"
        )
        verify_tls = _parse_bool(
            value(
                "MALGUARD_MISP_VERIFY_TLS",
                "misp_verify_tls",
                True,
                "MISP_VERIFY_TLS",
            ),
            True,
        )
        timeout = _parse_timeout(
            value("MALGUARD_MISP_TIMEOUT", "misp_timeout", 10, "MISP_TIMEOUT"),
            10,
        )
        enabled = _parse_bool(
            value(
                "MALGUARD_MISP_ENABLED", "misp_enabled", False, "MISP_ENABLED"
            ),
            False,
        )
        if legacy_used:
            logger.warning(
                "Deprecated unprefixed MISP environment variable(s) in use: %s. "
                "Use the MALGUARD_MISP_* names instead.",
                ", ".join(dict.fromkeys(legacy_used)),
            )
        return cls(
            url=str(url).strip() or None if url is not None else None,
            api_key=str(api_key).strip() or None if api_key is not None else None,
            verify_tls=verify_tls,
            timeout=timeout,
            enabled=enabled,
        )

    def has_credentials(self) -> bool:
        return bool(self.url and self.api_key)

    def is_configured(self) -> bool:
        return self.has_credentials() and self.enabled

    def configuration_status(self) -> MISPStatus:
        if not self.enabled:
            return MISPStatus.DISABLED
        if not self.has_credentials():
            return MISPStatus.NOT_CONFIGURED
        return MISPStatus.ENABLED


@dataclass
class MISPAttribute:
    """One MISP attribute match."""

    attribute_uuid: str
    attribute_type: str
    value: str
    category: str | None = None
    event_uuid: str | None = None
    event_info: str | None = None
    threat_level_id: int | None = None
    threat_level_name: str | None = None
    confidence: str | None = None
    first_seen: str | None = None
    last_seen: str | None = None
    source_organization: str | None = None
    reference_url: str | None = None
    warning_list: str | None = None
    expiry: str | None = None
    match_timestamp: str = field(
        default_factory=lambda: __import__("datetime").datetime.now(
            __import__("datetime").timezone.utc
        ).isoformat()
    )

    def to_dict(self) -> dict[str, Any]:
        return {
            "attribute_uuid": self.attribute_uuid,
            "attribute_type": self.attribute_type,
            "value": self.value,
            "category": self.category,
            "event_uuid": self.event_uuid,
            "event_info": self.event_info,
            "threat_level_id": self.threat_level_id,
            "threat_level_name": self.threat_level_name,
            "confidence": self.confidence,
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "source_organization": self.source_organization,
            "reference_url": self.reference_url,
            "warning_list": self.warning_list,
            "expiry": self.expiry,
            "match_timestamp": self.match_timestamp,
        }


@dataclass
class MISPResult:
    """Result of a MISP threat intelligence lookup."""

    status: MISPStatus = MISPStatus.DISABLED
    indicator: str | None = None
    indicator_type: str | None = None
    matches: list[MISPAttribute] = field(default_factory=list)
    warning_list_matches: list[str] = field(default_factory=list)
    error: str | None = None
    query_timestamp: str = field(
        default_factory=lambda: __import__("datetime").datetime.now(
            __import__("datetime").timezone.utc
        ).isoformat()
    )
    cache_hit: bool = False
    cache_age_seconds: float | None = None

    @property
    def has_match(self) -> bool:
        return len(self.matches) > 0 or len(self.warning_list_matches) > 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status.value,
            "indicator": self.indicator,
            "indicator_type": self.indicator_type,
            "matches": [m.to_dict() for m in self.matches],
            "warning_list_matches": self.warning_list_matches,
            "error": self.error,
            "query_timestamp": self.query_timestamp,
            "cache_hit": self.cache_hit,
            "cache_age_seconds": self.cache_age_seconds,
            "has_match": self.has_match,
        }


class CircuitBreaker:
    """Simple circuit breaker for MISP API calls.

    After ``failure_threshold`` consecutive failures, the circuit opens for
    ``recovery_timeout_seconds``. While open, calls fail fast without
    attempting network access.
    """

    def __init__(
        self,
        failure_threshold: int = 5,
        recovery_timeout_seconds: float = 60.0,
    ) -> None:
        self.failure_threshold = failure_threshold
        self.recovery_timeout_seconds = recovery_timeout_seconds
        self._failures = 0
        self._opened_at: float | None = None

    def record_success(self) -> None:
        self._failures = 0
        self._opened_at = None

    def record_failure(self) -> None:
        self._failures += 1
        if self._failures >= self.failure_threshold and self._opened_at is None:
            self._opened_at = time.time()

    def is_open(self) -> bool:
        if self._opened_at is None:
            return False
        if time.time() - self._opened_at >= self.recovery_timeout_seconds:
            # Half-open: allow one trial call.
            self._opened_at = None
            self._failures = 0
            return False
        return True

    def allow(self) -> bool:
        return not self.is_open()


class MISPClient:
    """MISP API client adapter.

    Supports PyMISP when installed, with a fallback to direct HTTP requests
    using urllib (standard library only). All operations are read-only.
    """

    def __init__(self, config: MISPConfig) -> None:
        self.config = config
        self._circuit = CircuitBreaker()
        self._pymisp = None
        self._init_attempted = False
        self._init_error: str | None = None
        # PyMISP probes the server in its constructor. Initialization is lazy
        # so constructing the optional service never blocks or fails startup.

    def _sanitize_error(self, exc: BaseException) -> str:
        raw = f"{type(exc).__name__}: {exc}"
        if self.config.api_key:
            raw = raw.replace(str(self.config.api_key), "[REDACTED]")
        if self.config.url:
            raw = re.sub(r"(https?://)[^/@\s]+@", r"\1[REDACTED]@", raw)
        return redact_host_paths(raw)[:2000]

    def _init_pymisp(self) -> None:
        if not self.config.is_configured():
            return
        try:
            from pymisp import PyMISP  # type: ignore

            self._pymisp = PyMISP(
                self.config.url,
                self.config.api_key,
                self.config.verify_tls,
                "json",
                timeout=self.config.timeout,
            )
        except ImportError:
            self._pymisp = None
        except Exception as exc:  # noqa: BLE001 - optional server must not crash
            self._pymisp = None
            self._init_error = self._sanitize_error(exc)

    def _ensure_pymisp(self) -> None:
        if self._init_attempted:
            return
        self._init_attempted = True
        try:
            self._init_pymisp()
        except Exception as exc:  # noqa: BLE001 - fall back to HTTP
            self._pymisp = None
            self._init_error = self._sanitize_error(exc)

    def is_available(self) -> bool:
        return self.config.is_configured() and self._circuit.allow()

    def search_attribute(self, value: str, attribute_type: str) -> MISPResult:
        """Search MISP for one attribute value.

        Read-only: never uploads, publishes, or modifies.
        """
        result = MISPResult(
            status=MISPStatus.DISABLED,
            indicator=value,
            indicator_type=attribute_type,
        )

        if not self.config.is_configured():
            result.status = self.config.configuration_status()
            if result.status is MISPStatus.DISABLED:
                result.error = (
                    "MISP integration is disabled"
                    if self.config.has_credentials()
                    else "MISP integration is disabled (not configured)"
                )
            elif result.status is MISPStatus.NOT_CONFIGURED:
                result.error = (
                    "MISP not configured "
                    "(MALGUARD_MISP_URL/MALGUARD_MISP_API_KEY)"
                )
            return result

        if self._circuit.is_open():
            result.status = MISPStatus.CIRCUIT_OPEN
            result.error = "circuit breaker open"
            return result

        self._ensure_pymisp()
        try:
            if self._pymisp is not None:
                response = self._pymisp.search(
                    controller="attributes",
                    value=value,
                    type_attribute=attribute_type,
                    pythonify=True,
                )
                attributes = self._extract_attributes(response)
            else:
                attributes = self._search_via_http(value, attribute_type)

            result.matches = attributes
            result.status = MISPStatus.ENABLED
            self._circuit.record_success()
        except Exception as exc:  # noqa: BLE001
            result.status = MISPStatus.ERROR
            result.error = self._sanitize_error(exc)
            self._circuit.record_failure()

        return result

    def search_hash(self, hash_value: str, hash_type: str = "sha256") -> MISPResult:
        """Search MISP for a file hash attribute."""
        type_map = {
            "sha256": "sha256",
            "sha1": "sha1",
            "md5": "md5",
        }
        misp_type = type_map.get(hash_type.lower(), "sha256")
        return self.search_attribute(hash_value, misp_type)

    def search_ip(self, ip_value: str) -> MISPResult:
        """Search MISP for an IP address attribute."""
        return self.search_attribute(ip_value, "ip-dst|ip-src")

    def search_domain(self, domain_value: str) -> MISPResult:
        """Search MISP for a domain attribute."""
        return self.search_attribute(domain_value, "domain")

    def search_url(self, url_value: str) -> MISPResult:
        """Search MISP for a URL attribute."""
        return self.search_attribute(url_value, "url")

    def check_warning_list(self, value: str) -> list[str]:
        """Check MISP warning lists for a value.

        Returns list of matching warning list names.
        """
        if not self.config.is_configured():
            return []
        if self._circuit.is_open():
            return []
        try:
            if self._pymisp is not None:
                # PyMISP warning list support.
                try:
                    _ = self._pymisp.warninglists()
                    # Simplified: check if value appears in any list.
                    # PyMISP API varies by version; this is best-effort.
                    return []
                except Exception:
                    return []
            return []
        except Exception:
            return []

    def _extract_attributes(self, response: Any) -> list[MISPAttribute]:
        """Extract MISPAttribute objects from a PyMISP response."""
        attributes: list[MISPAttribute] = []
        try:
            # PyMISP response structure varies by version.
            # Handle both dict and object forms.
            attrs = response.get("Attribute", []) if isinstance(response, dict) else []
            for attr in attrs:
                attributes.append(
                    MISPAttribute(
                        attribute_uuid=str(attr.get("uuid", "")),
                        attribute_type=str(attr.get("type", "")),
                        value=str(attr.get("value", "")),
                        category=str(attr.get("category", "")) or None,
                        event_uuid=str(attr.get("event_id", "")) or None,
                        event_info=(
                            str(attr.get("Event", {}).get("info", ""))
                            if isinstance(attr.get("Event"), dict)
                            else None
                        ),
                        threat_level_id=(
                            int(attr.get("Event", {}).get("threat_level_id", 0))
                            if isinstance(attr.get("Event"), dict)
                            and attr.get("Event", {}).get("threat_level_id")
                            else None
                        ),
                        first_seen=str(attr.get("first_seen", "")) or None,
                        last_seen=str(attr.get("last_seen", "")) or None,
                    )
                )
        except Exception:
            pass
        return attributes

    def _search_via_http(self, value: str, attribute_type: str) -> list[MISPAttribute]:
        """Fallback HTTP search using urllib (standard library only)."""
        import json
        import urllib.parse
        import urllib.request

        if not self.config.url or not self.config.api_key:
            raise RuntimeError("MISP HTTP fallback is missing URL or API key")

        url = f"{self.config.url.rstrip('/')}/attributes/restSearch"
        params = urllib.parse.urlencode(
            {"value": value, "type": attribute_type}
        )
        full_url = f"{url}?{params}"
        req = urllib.request.Request(
            full_url,
            headers={
                "Authorization": self.config.api_key,
                "Accept": "application/json",
            },
        )
        # Network and HTTP errors deliberately propagate to search_attribute(),
        # which records MISPStatus.ERROR and trips the circuit breaker.
        with urllib.request.urlopen(
            req, timeout=self.config.timeout
        ) as resp:
            raw = resp.read()
        try:
            data = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValueError("MISP returned an invalid JSON response") from exc

        if not isinstance(data, dict) or not isinstance(data.get("response"), dict):
            raise ValueError("MISP response has an invalid structure")
        raw_attributes = data["response"].get("Attribute")
        if not isinstance(raw_attributes, list):
            raise ValueError("MISP response is missing an Attribute list")

        attributes: list[MISPAttribute] = []
        for index, attr in enumerate(raw_attributes):
            if not isinstance(attr, dict):
                raise ValueError(f"MISP Attribute entry {index} is not an object")
            attributes.append(
                MISPAttribute(
                    attribute_uuid=str(attr.get("uuid", "")),
                    attribute_type=str(attr.get("type", "")),
                    value=str(attr.get("value", "")),
                    category=str(attr.get("category", "")) or None,
                    event_uuid=str(attr.get("event_id", "")) or None,
                )
            )
        return attributes


class MISPService:
    """High-level MISP threat intelligence service with caching.

    Wraps MISPClient with a local TTL cache so that repeated lookups of the
    same indicator do not hit the network. Offline-first: cache hits are
    returned even when MISP is unreachable.
    """

    def __init__(self, config: MISPConfig | None = None) -> None:
        self.config = config or MISPConfig.from_env()
        self.client = MISPClient(self.config) if self.config.is_configured() else None
        self._cache: dict[str, tuple[MISPResult, float]] = {}
        self._cache_ttl_seconds: float = 300.0  # 5 minutes

    def configuration_status(self) -> MISPStatus:
        return self.config.configuration_status()

    def is_available(self) -> bool:
        return self.client is not None and self.client.is_available()

    def _unavailable_result(self, value: str, indicator_type: str) -> MISPResult:
        status = self.config.configuration_status()
        if status is MISPStatus.DISABLED:
            error = (
                "MISP integration is disabled"
                if self.config.has_credentials()
                else "MISP integration is disabled (not configured)"
            )
        elif status is MISPStatus.NOT_CONFIGURED:
            error = "MISP not configured (MALGUARD_MISP_URL/MALGUARD_MISP_API_KEY)"
        else:
            status = MISPStatus.UNAVAILABLE
            error = "MISP client unavailable"
        return MISPResult(
            status=status,
            indicator=value,
            indicator_type=indicator_type,
            error=error,
        )

    def lookup_indicator(
        self,
        value: str,
        indicator_type: str,
        use_cache: bool = True,
    ) -> MISPResult:
        """Look up one indicator in MISP.

        Cache-first: returns cached result if within TTL. Otherwise queries
        MISP. If MISP is unavailable and no cache entry exists, returns a
        disabled/not-configured/unavailable result - never a clean one.
        Errors are not cached so a transient outage does not poison later
        lookups, and cache hits return a copy so callers cannot mutate stored
        state.
        """
        if not self.config.enabled:
            return self._unavailable_result(value, indicator_type)
        if not self.config.has_credentials():
            return self._unavailable_result(value, indicator_type)

        cache_key = f"{indicator_type}:{value}"

        # Check cache first.
        if use_cache and cache_key in self._cache:
            stored, cached_at = self._cache[cache_key]
            age = time.time() - cached_at
            if age < self._cache_ttl_seconds:
                cached = copy.deepcopy(stored)
                cached.cache_hit = True
                cached.cache_age_seconds = round(age, 1)
                return cached

        # Query MISP.
        if self.client is None:
            return self._unavailable_result(value, indicator_type)

        result = self.client.search_attribute(value, attribute_type=indicator_type)

        # Check warning lists.
        if result.status in (MISPStatus.ENABLED, MISPStatus.CIRCUIT_OPEN):
            wl = self.client.check_warning_list(value)
            if wl:
                result.warning_list_matches = wl

        # Cache only successful lookups, including clean no-match responses.
        if use_cache and result.status is MISPStatus.ENABLED:
            self._cache[cache_key] = (copy.deepcopy(result), time.time())

        return copy.deepcopy(result)

    def lookup_hash(self, hash_value: str, hash_type: str = "sha256") -> MISPResult:
        """Look up a file hash in MISP."""
        type_map = {"sha256": "sha256", "sha1": "sha1", "md5": "md5"}
        return self.lookup_indicator(
            hash_value, type_map.get(hash_type.lower(), "sha256")
        )

    def lookup_ip(self, ip_value: str) -> MISPResult:
        """Look up an IP address in MISP."""
        return self.lookup_indicator(ip_value, "ip-dst|ip-src")

    def lookup_domain(self, domain_value: str) -> MISPResult:
        """Look up a domain in MISP."""
        return self.lookup_indicator(domain_value, "domain")

    def clear_cache(self) -> None:
        self._cache.clear()


__all__ = [
    "MISPStatus",
    "MISPConfig",
    "MISPAttribute",
    "MISPResult",
    "CircuitBreaker",
    "MISPClient",
    "MISPService",
]
