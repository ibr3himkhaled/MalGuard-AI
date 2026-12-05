"""IOC normalization for MalGuard.

Normalizes indicators carefully:

* Domain names: lowercased, IDNA-normalized where applicable.
* IPv4/IPv6: parsed and normalized using the standard library.
* URLs: normalized without changing meaning (scheme lowercased, default ports removed).
* Hashes: normalized by algorithm and length (lowercase hex).
* Duplicates removed; original observed value always preserved.

Defanging is presentation-only: ``defang()`` produces safe display forms
while ``normalize()`` preserves the original for matching.
"""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlparse, urlunparse

from malguard.security_intelligence.ioc.models import IOC, IndicatorType

_DOMAIN_RE = re.compile(r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$")
_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_SHA1_RE = re.compile(r"^[0-9a-fA-F]{40}$")
_MD5_RE = re.compile(r"^[0-9a-fA-F]{32}$")


class IOCNormalizer:
    """Normalizes IOC values for comparison while preserving originals."""

    def normalize(self, ioc: IOC) -> IOC:
        """Return a copy of ``ioc`` with normalized values.

        The original IOC is never mutated. ``normalized_value`` is set to
        the canonical form; ``defanged`` is set to the presentation-safe form.
        """
        value = ioc.original_value
        itype = ioc.indicator_type

        if itype == IndicatorType.DOMAIN.value:
            normalized = self._normalize_domain(value)
        elif itype == IndicatorType.IPV4.value:
            normalized = self._normalize_ipv4(value)
        elif itype == IndicatorType.IPV6.value:
            normalized = self._normalize_ipv6(value)
        elif itype == IndicatorType.URL.value:
            normalized = self._normalize_url(value)
        elif itype in (IndicatorType.SHA256.value, IndicatorType.SHA1.value, IndicatorType.MD5.value):
            normalized = self._normalize_hash(value, itype)
        else:
            normalized = value.strip().lower()

        defanged = self.defang(normalized, itype)

        out = IOC(
            indicator_type=itype,
            original_value=value,
            normalized_value=normalized,
            defanged=defanged,
            source=ioc.source,
            source_reference=ioc.source_reference,
            extraction_method=ioc.extraction_method,
            file_offset=ioc.file_offset,
            file_region=ioc.file_region,
            context=ioc.context,
            associated_file_hash=ioc.associated_file_hash,
            first_observed=ioc.first_observed,
            validation_status=ioc.validation_status,
            confidence=ioc.confidence,
            confidence_basis=ioc.confidence_basis,
            external_reference=ioc.external_reference,
            related_evidence_ids=list(ioc.related_evidence_ids),
            tags=list(ioc.tags),
        )
        out.content_origin = getattr(ioc, "content_origin", "original")
        out.decoding_depth = getattr(ioc, "decoding_depth", None)
        out.decoding_technique = getattr(ioc, "decoding_technique", None)
        out.transformation_sequence = list(getattr(ioc, "transformation_sequence", []))
        out.source_location = getattr(ioc, "source_location", None)
        return out

    @staticmethod
    def defang(value: str, indicator_type: str | None = None) -> str:
        """Produce a presentation-safe defanged form.

        Never used for matching; safe to display in UI.
        """
        # Strip any existing [.] notation first to avoid double-defanging.
        v = value.replace("[.]", ".")
        if indicator_type == IndicatorType.DOMAIN.value:
            return v.replace(".", "[.]")
        if indicator_type == IndicatorType.URL.value:
            return (
                v.replace("http://", "hxxp://")
                .replace("https://", "hxxps://")
                .replace(".", "[.]")
            )
        if indicator_type in (IndicatorType.IPV4.value, IndicatorType.IPV6.value):
            return v.replace(".", "[.]")
        return v

    # ------------------------------------------------------------------
    # Internal normalizers
    # ------------------------------------------------------------------

    @staticmethod
    def _normalize_domain(value: str) -> str:
        v = value.strip().lower()
        # IDNA normalization for international domains.
        try:
            v = v.encode("idna").decode("ascii")
        except (UnicodeError, ValueError):
            pass
        return v

    @staticmethod
    def _normalize_ipv4(value: str) -> str:
        try:
            return str(ipaddress.IPv4Address(value.strip()))
        except ValueError:
            return value.strip()

    @staticmethod
    def _normalize_ipv6(value: str) -> str:
        try:
            return str(ipaddress.IPv6Address(value.strip()))
        except ValueError:
            return value.strip()

    @staticmethod
    def _normalize_url(value: str) -> str:
        try:
            parsed = urlparse(value.strip())
            scheme = parsed.scheme.lower()
            netloc = parsed.netloc.lower()
            # Remove default ports.
            if scheme == "http" and netloc.endswith(":80"):
                netloc = netloc[:-3]
            if scheme == "https" and netloc.endswith(":443"):
                netloc = netloc[:-4]
            path = parsed.path or "/"
            return urlunparse((scheme, netloc, path, parsed.params, parsed.query, parsed.fragment))
        except Exception:
            return value.strip()

    @staticmethod
    def _normalize_hash(value: str, indicator_type: str) -> str:
        v = value.strip().lower()
        if indicator_type == IndicatorType.SHA256.value and _SHA256_RE.match(v):
            return v
        if indicator_type == IndicatorType.SHA1.value and _SHA1_RE.match(v):
            return v
        if indicator_type == IndicatorType.MD5.value and _MD5_RE.match(v):
            return v
        return v


def deduplicate_iocs(iocs: list[IOC]) -> list[IOC]:
    """Remove duplicate IOCs by type, normalized value, and content origin.

    Keeps the first occurrence and preserves all original values. Origin is part
    of the key so original-content and decoded-content observations remain
    distinguishable.
    """
    seen: set = set()
    result: list[IOC] = []
    for ioc in iocs:
        key = (
            ioc.indicator_type,
            ioc.normalized_value or ioc.original_value,
            getattr(ioc, "content_origin", "original"),
        )
        if key in seen:
            continue
        seen.add(key)
        result.append(ioc)
    return result


__all__ = ["IOCNormalizer", "deduplicate_iocs"]
