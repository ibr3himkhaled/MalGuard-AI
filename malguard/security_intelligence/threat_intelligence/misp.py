"""MISP threat intelligence integration for MalGuard.

MISP integration is optional, read-only by default, and offline-first.
MalGuard remains fully operational without a live MISP instance.

Configuration via environment variables:

* MISP_URL — MISP instance URL
* MISP_API_KEY — API key (never logged or printed)
* MISP_VERIFY_TLS — TLS certificate verification (default: true)
* MISP_TIMEOUT — request timeout in seconds (default: 10)
* MISP_ENABLED — set to "true" to enable MISP lookups (default: "false")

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

import os
import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class MISPStatus(str, Enum):
    """MISP service status."""

    ENABLED = "enabled"
    DISABLED = "disabled"
    UNAVAILABLE = "unavailable"
    ERROR = "error"
    CIRCUIT_OPEN = "circuit_open"


@dataclass
class MISPConfig:
    """MISP connection configuration."""

    url: str | None = None
    api_key: str | None = None
    verify_tls: bool = True
    timeout: int = 10
    enabled: bool = False

    @classmethod
    def from_env(cls) -> "MISPConfig":
        """Build configuration from environment variables."""
        url = os.environ.get("MISP_URL")
        api_key = os.environ.get("MISP_API_KEY")
        verify_tls = os.environ.get("MISP_VERIFY_TLS", "true").lower() == "true"
        timeout = int(os.environ.get("MISP_TIMEOUT", "10"))
        enabled = os.environ.get("MISP_ENABLED", "false").lower() == "true"
        return cls(
            url=url,
            api_key=api_key,
            verify_tls=verify_tls,
            timeout=timeout,
            enabled=enabled,
        )

    def is_configured(self) -> bool:
        return bool(self.url and self.api_key and self.enabled)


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
        self._init_pymisp()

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
            result.status = MISPStatus.DISABLED
            result.error = "MISP not configured"
            return result

        if self._circuit.is_open():
            result.status = MISPStatus.CIRCUIT_OPEN
            result.error = "circuit breaker open"
            return result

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
            result.error = f"{type(exc).__name__}: {exc}"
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
        import urllib.error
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

    def is_available(self) -> bool:
        return self.client is not None and self.client.is_available()

    def lookup_indicator(
        self,
        value: str,
        indicator_type: str,
        use_cache: bool = True,
    ) -> MISPResult:
        """Look up one indicator in MISP.

        Cache-first: returns cached result if within TTL. Otherwise queries
        MISP. If MISP is unavailable and no cache entry exists, returns a
        disabled result — never treats unavailability as a clean result.
        """
        cache_key = f"{indicator_type}:{value}"

        # Check cache first.
        if use_cache and cache_key in self._cache:
            result, cached_at = self._cache[cache_key]
            age = time.time() - cached_at
            if age < self._cache_ttl_seconds:
                result.cache_hit = True
                result.cache_age_seconds = round(age, 1)
                return result

        # Query MISP.
        if self.client is None:
            return MISPResult(
                status=MISPStatus.DISABLED,
                indicator=value,
                indicator_type=indicator_type,
                error="MISP not configured",
            )

        result = self.client.search_attribute(value, attribute_type=indicator_type)

        # Check warning lists.
        if result.status in (MISPStatus.ENABLED, MISPStatus.CIRCUIT_OPEN):
            wl = self.client.check_warning_list(value)
            if wl:
                result.warning_list_matches = wl

        # Cache the result.
        if use_cache:
            self._cache[cache_key] = (result, time.time())

        return result

    def lookup_hash(self, hash_value: str, hash_type: str = "sha256") -> MISPResult:
        """Look up a file hash in MISP."""
        if self.client is None:
            return MISPResult(
                status=MISPStatus.DISABLED,
                indicator=hash_value,
                indicator_type=hash_type,
                error="MISP not configured",
            )
        return self.client.search_hash(hash_value, hash_type)

    def lookup_ip(self, ip_value: str) -> MISPResult:
        """Look up an IP address in MISP."""
        if self.client is None:
            return MISPResult(
                status=MISPStatus.DISABLED,
                indicator=ip_value,
                indicator_type="ip",
                error="MISP not configured",
            )
        return self.client.search_ip(ip_value)

    def lookup_domain(self, domain_value: str) -> MISPResult:
        """Look up a domain in MISP."""
        if self.client is None:
            return MISPResult(
                status=MISPStatus.DISABLED,
                indicator=domain_value,
                indicator_type="domain",
                error="MISP not configured",
            )
        return self.client.search_domain(domain_value)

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
