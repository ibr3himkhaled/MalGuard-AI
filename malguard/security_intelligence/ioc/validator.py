"""IOC validation for MalGuard.

Validates indicators by type without making trust decisions:

* SHA-256/SHA-1/MD5: correct length and hex characters.
* IPv4/IPv6: parseable by the standard library.
* Domain: matches a bounded domain pattern.
* URL: parseable with a valid scheme.
* Email: contains exactly one @ with non-empty local and domain parts.

Validation status does not imply maliciousness: a valid IOC is simply
well-formed, not confirmed malicious.
"""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlparse

from malguard.security_intelligence.ioc.models import IOC, IndicatorType, ValidationStatus

_DOMAIN_RE = re.compile(r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$")
_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_SHA1_RE = re.compile(r"^[0-9a-fA-F]{40}$")
_MD5_RE = re.compile(r"^[0-9a-fA-F]{32}$")
_URL_SCHEME_RE = re.compile(r"^(https?|ftp|file)://", re.IGNORECASE)

#: Curated TLD allowlist. A bare ``name.ext`` match is only a domain when
#: ``ext`` is a real (or reserved) TLD; this stops file names such as
#: ``msvcrt.dll`` or ``where.pdb`` from being reported as network indicators.
#: shortcut: curated list, upgrade to the Public Suffix List if full coverage
#: of every IANA TLD is required.
_COMMON_TLDS = frozenset(
    """
    com net org edu gov mil int info biz name pro aero coop museum
    io ai app dev cloud tech online site shop store live news blog
    xyz top club space website fun icu vip work link click
    uk de fr jp cn ru br in au ca nl se no fi pl it es ch at be dk
    cz gr pt ro hu ie il kr mx nz sg za tr ua vn hk tw id my th ph
    ar cl co pe ve uy py bo ec
    us gb eu asia
    me tv cc ws su pw tk
    example invalid test localhost onion
    """.split()
)


class IOCValidator:
    """Validates IOC values by type."""

    def validate(self, ioc: IOC) -> IOC:
        """Return a copy of ``ioc`` with updated ``validation_status``.

        The original IOC is never mutated.
        """
        itype = ioc.indicator_type
        value = ioc.original_value.strip()
        status = self._validate_by_type(itype, value)

        out = IOC(
            indicator_type=itype,
            original_value=ioc.original_value,
            normalized_value=ioc.normalized_value,
            defanged=ioc.defanged,
            source=ioc.source,
            source_reference=ioc.source_reference,
            extraction_method=ioc.extraction_method,
            file_offset=ioc.file_offset,
            file_region=ioc.file_region,
            context=ioc.context,
            associated_file_hash=ioc.associated_file_hash,
            first_observed=ioc.first_observed,
            validation_status=status,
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

    def _validate_by_type(self, indicator_type: str, value: str) -> ValidationStatus:
        if not value:
            return ValidationStatus.INVALID

        if indicator_type == IndicatorType.SHA256.value:
            return ValidationStatus.VALID if _SHA256_RE.match(value) else ValidationStatus.INVALID
        if indicator_type == IndicatorType.SHA1.value:
            return ValidationStatus.VALID if _SHA1_RE.match(value) else ValidationStatus.INVALID
        if indicator_type == IndicatorType.MD5.value:
            return ValidationStatus.VALID if _MD5_RE.match(value) else ValidationStatus.INVALID
        if indicator_type == IndicatorType.IPV4.value:
            try:
                ipaddress.IPv4Address(value)
                return ValidationStatus.VALID
            except ValueError:
                return ValidationStatus.INVALID
        if indicator_type == IndicatorType.IPV6.value:
            try:
                ipaddress.IPv6Address(value)
                return ValidationStatus.VALID
            except ValueError:
                return ValidationStatus.INVALID
        if indicator_type == IndicatorType.DOMAIN.value:
            if not _DOMAIN_RE.match(value):
                return ValidationStatus.INVALID
            tld = value.rsplit(".", 1)[-1].lower()
            return (
                ValidationStatus.VALID
                if tld in _COMMON_TLDS
                else ValidationStatus.INVALID
            )
        if indicator_type == IndicatorType.URL.value:
            try:
                parsed = urlparse(value)
                if parsed.scheme and parsed.netloc:
                    return ValidationStatus.VALID
            except ValueError:
                pass
            return ValidationStatus.INVALID
        if indicator_type == IndicatorType.EMAIL.value:
            parts = value.split("@")
            if len(parts) == 2 and parts[0] and parts[1]:
                return ValidationStatus.VALID
            return ValidationStatus.INVALID
        if indicator_type in (
            IndicatorType.CERT_FINGERPRINT.value,
            IndicatorType.PE_IMPORT_HASH.value,
            IndicatorType.FILE_PATH.value,
            IndicatorType.REGISTRY_KEY.value,
            IndicatorType.MUTEX.value,
            IndicatorType.NETWORK_ENDPOINT.value,
        ):
            # No strict pattern: accept non-empty strings.
            return ValidationStatus.VALID if value else ValidationStatus.INVALID

        return ValidationStatus.UNVERIFIED

    def validate_many(self, iocs: list[IOC]) -> list[IOC]:
        return [self.validate(ioc) for ioc in iocs]


__all__ = ["IOCValidator"]
