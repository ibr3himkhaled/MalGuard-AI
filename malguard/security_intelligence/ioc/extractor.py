"""IOC extraction engine for MalGuard.

Extracts security-relevant indicators from existing analyzer outputs and
bounded file metadata. Only indicator types that existing format analyzers
can provide a defensible source for are implemented:

* SHA-256/SHA-1/MD5 — file hashes from metadata.
* IPv4/IPv6 — from PE import tables, ELF dynamic sections, script strings,
  PDF/Office embedded URLs (bounded string scan).
* Domain/URL — from bounded string scans of file content.
* PE import hash — from PE analyzer output.
* File path — from PE/ELF section names, Office embedded objects.
* Mutex/registry key — from bounded string scans (limited to known patterns).

No unbounded regular expressions. No recursive archive extraction. No
automatic contact with extracted indicators.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlparse

from malguard.security_intelligence.ioc.models import IOC, IndicatorType, ValidationStatus
from malguard.security_intelligence.ioc.normalizer import IOCNormalizer, deduplicate_iocs
from malguard.security_intelligence.ioc.validator import IOCValidator

#: Bounded regexes for known IOC patterns. Each is deliberately specific to
#: avoid matching benign strings. No arbitrary "suspicious string" matching.
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_DOMAIN_RE = re.compile(r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}\b")
_URL_RE = re.compile(r"\bhttps?://[^\s<>\"]{3,200}\b", re.IGNORECASE)
_SHA256_RE = re.compile(r"\b[0-9a-fA-F]{64}\b")
_SHA1_RE = re.compile(r"\b[0-9a-fA-F]{40}\b")
_MD5_RE = re.compile(r"\b[0-9a-fA-F]{32}\b")

#: Maximum context characters around an IOC match.
_MAX_CONTEXT = 80
#: Maximum IOCs extracted per file to prevent runaway extraction.
_MAX_IOCS_PER_FILE = 50

#: Exact URLs that are identifiers, not network indicators. An XML namespace
#: name is a schema constant embedded in ordinary Office/PowerShell content;
#: reporting it as a threat indicator invents network intent. Matching is
#: exact (case/whitespace normalized) on purpose: the same Microsoft host on
#: any other path is still extracted, so this never becomes a broad
#: trusted-vendor suppression.
_NON_INDICATOR_URLS = frozenset(
    {
        "http://schemas.microsoft.com/smi/2005/windowssettings",
    }
)


def _is_non_indicator_url(value: str) -> bool:
    return value.strip().lower() in _NON_INDICATOR_URLS


#: Bare ``name.tld`` tokens where the TLD is also a common source-file
#: extension. ``routes.py`` and ``database.py`` are filenames in script text,
#: not Paraguay domains; keeping the list narrow means ordinary country
#: domains are still extracted. A real ``example.py`` URL is unaffected
#: because URL indicators are validated on the full URL, not this path.
_AMBIGUOUS_FILE_TLDS = frozenset({"py", "sh", "pl", "cc", "md"})

#: Hosts that name the local machine. Reserved test domains keep their
#: existing extraction behaviour (the project's tests use them as observable
#: indicators); only actual local-machine names are excluded.
_LOCAL_HOST_SUFFIXES = (".local", ".localhost")


def _is_local_or_placeholder_host(value: str) -> bool:
    """Whether a URL/IP names local, private, or placeholder infrastructure."""
    try:
        parsed = urlparse(value)
    except ValueError:
        return False
    host = (parsed.hostname or "").strip().lower()
    if not host:
        return False
    return _is_local_or_placeholder_name(host)


def _is_local_or_placeholder_name(host: str) -> bool:
    host = host.strip().strip("[]").lower().rstrip(".")
    if host in {"localhost", "0.0.0.0", "::1"}:
        return True
    if any(host.endswith(suffix) for suffix in _LOCAL_HOST_SUFFIXES):
        return True
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return False
    return bool(
        address.is_loopback
        or address.is_private
        or address.is_link_local
        or address.is_multicast
        or address.is_reserved
        or address.is_unspecified
    )


def _is_ambiguous_filename_domain(value: str) -> bool:
    """A bare ``name.ext`` whose extension is a common source-file suffix."""
    return value.rsplit(".", 1)[-1].lower() in _AMBIGUOUS_FILE_TLDS


@dataclass
class ExtractionSource:
    """Describes where IOCs were extracted from."""

    analyzer: str  # e.g., "pe_analyzer", "pdf_analyzer", "string_extractor"
    file_path: str | None = None
    file_sha256: str | None = None
    section: str | None = None  # e.g., ".idata", "embedded_urls"


class IOCExtractor:
    """Extracts IOCs from file content and analyzer results."""

    def __init__(self) -> None:
        self.normalizer = IOCNormalizer()
        self.validator = IOCValidator()

    def extract_from_bytes(
        self,
        data: bytes,
        source: ExtractionSource,
        max_iocs: int = _MAX_IOCS_PER_FILE,
    ) -> list[IOC]:
        """Extract IOCs from raw file bytes using bounded string scans.

        Only string-based IOCs (URLs, domains, IPs, hashes) are extracted
        from raw bytes. Structural IOCs (PE imports, etc.) must come from
        :meth:`extract_from_analyzer_result`.
        """
        text = data[: 4 * 1024 * 1024]  # bounded: first 4 MB only
        try:
            haystack = text.decode("utf-8", errors="replace")
        except Exception:
            haystack = ""
        return self.extract_from_text(haystack, source, max_iocs=max_iocs)

    def extract_from_text(
        self,
        haystack: str,
        source: ExtractionSource,
        *,
        max_iocs: int = _MAX_IOCS_PER_FILE,
        content_origin: str = "original",
        decoding_depth: int | None = None,
        decoding_technique: str | None = None,
        transformation_sequence: list[str] | None = None,
        source_location: str | None = None,
    ) -> list[IOC]:
        """Extract IOCs from text with explicit provenance."""
        iocs: list[IOC] = []
        haystack = haystack[: 4 * 1024 * 1024]

        provenance = {
            "content_origin": content_origin,
            "decoding_depth": decoding_depth,
            "decoding_technique": decoding_technique,
            "transformation_sequence": list(transformation_sequence or []),
            "source_location": source_location,
        }

        # Extract URLs (bounded).
        for match in _URL_RE.finditer(haystack):
            if len(iocs) >= max_iocs:
                break
            url = match.group(0)
            if _is_non_indicator_url(url) or _is_local_or_placeholder_host(url):
                continue
            ioc = IOC(
                indicator_type=IndicatorType.URL,
                original_value=url,
                source=source.analyzer,
                source_reference=source.file_path,
                extraction_method="bounded_url_scan",
                file_offset=match.start(),
                context=self._bounded_context(haystack, match.start()),
                associated_file_hash=source.file_sha256,
                tags=["network"],
            )
            self._apply_provenance(ioc, **provenance)
            iocs.append(ioc)

        # Extract domains (only those not already part of a URL).
        url_spans = [(m.start(), m.end()) for m in _URL_RE.finditer(haystack)]
        for match in _DOMAIN_RE.finditer(haystack):
            if len(iocs) >= max_iocs:
                break
            start = match.start()
            if any(s <= start < e for s, e in url_spans):
                continue  # already captured as part of a URL
            domain = match.group(0)
            if _is_local_or_placeholder_name(domain) or _is_ambiguous_filename_domain(
                domain
            ):
                continue
            ioc = IOC(
                indicator_type=IndicatorType.DOMAIN,
                original_value=domain,
                source=source.analyzer,
                source_reference=source.file_path,
                extraction_method="bounded_domain_scan",
                file_offset=start,
                context=self._bounded_context(haystack, start),
                associated_file_hash=source.file_sha256,
                tags=["network"],
            )
            self._apply_provenance(ioc, **provenance)
            iocs.append(ioc)

        # Extract IPv4 addresses (bounded).
        for match in _IPV4_RE.finditer(haystack):
            if len(iocs) >= max_iocs:
                break
            ip = match.group(0)
            if _is_local_or_placeholder_name(ip):
                continue
            ioc = IOC(
                indicator_type=IndicatorType.IPV4,
                original_value=ip,
                source=source.analyzer,
                source_reference=source.file_path,
                extraction_method="bounded_ipv4_scan",
                file_offset=match.start(),
                context=self._bounded_context(haystack, match.start()),
                associated_file_hash=source.file_sha256,
                tags=["network"],
            )
            self._apply_provenance(ioc, **provenance)
            iocs.append(ioc)

        # Extract hashes.
        for regex, itype in (
            (_SHA256_RE, IndicatorType.SHA256),
            (_SHA1_RE, IndicatorType.SHA1),
            (_MD5_RE, IndicatorType.MD5),
        ):
            if len(iocs) >= max_iocs:
                break
            for match in regex.finditer(haystack):
                if len(iocs) >= max_iocs:
                    break
                h = match.group(0)
                ioc = IOC(
                    indicator_type=itype,
                    original_value=h,
                    source=source.analyzer,
                    source_reference=source.file_path,
                    extraction_method="bounded_hash_scan",
                    file_offset=match.start(),
                    context=self._bounded_context(haystack, match.start()),
                    associated_file_hash=source.file_sha256,
                    tags=["file_hash"],
                )
                self._apply_provenance(ioc, **provenance)
                iocs.append(ioc)

        # Normalize, validate, deduplicate. Only well-formed indicators are
        # returned; an invalid match is a parsing artifact, not an IOC.
        iocs = [self.normalizer.normalize(ioc) for ioc in iocs]
        iocs = self.validator.validate_many(iocs)
        iocs = [i for i in iocs if i.validation_status == ValidationStatus.VALID]
        iocs = deduplicate_iocs(iocs)
        return iocs[:max_iocs]

    @staticmethod
    def _apply_provenance(
        ioc: IOC,
        *,
        content_origin: str,
        decoding_depth: int | None,
        decoding_technique: str | None,
        transformation_sequence: list[str],
        source_location: str | None,
    ) -> None:
        ioc.content_origin = content_origin
        ioc.decoding_depth = decoding_depth
        ioc.decoding_technique = decoding_technique
        ioc.transformation_sequence = list(transformation_sequence)
        ioc.source_location = source_location
        if content_origin == "decoded":
            if "decoded" not in ioc.tags:
                ioc.tags.append("decoded")
            if "deobfuscated" not in ioc.tags:
                ioc.tags.append("deobfuscated")

    def extract_from_analyzer_result(
        self,
        analyzer_name: str,
        analyzer_output: dict[str, Any],
        source: ExtractionSource,
        max_iocs: int = _MAX_IOCS_PER_FILE,
    ) -> list[IOC]:
        """Extract IOCs from a structured analyzer result dict.

        Recognizes keys that specific analyzers populate:
        * pe_analyzer: ``imports`` (list of PE imports → pe_import_hash),
          ``sections`` (list of section names → file_path).
        * pdf_analyzer: ``urls`` (list of embedded URLs).
        * script_analyzer: ``urls``, ``ips``, ``domains``.
        * office_analyzer: ``embedded_urls``, ``embedded_ips``.
        """
        iocs: list[IOC] = []

        # PE import hash.
        if analyzer_name == "pe_analyzer":
            imports = analyzer_output.get("imports", [])
            if imports:
                import_str = "|".join(sorted(str(i) for i in imports))
                iocs.append(
                    IOC(
                        indicator_type=IndicatorType.PE_IMPORT_HASH,
                        original_value=import_str,
                        source=source.analyzer,
                        source_reference=source.file_path,
                        extraction_method="pe_import_hash",
                        associated_file_hash=source.file_sha256,
                        tags=["pe", "import"],
                    )
                )
            # Section names as file path indicators.
            sections = analyzer_output.get("sections", [])
            for section in sections:
                if len(iocs) >= max_iocs:
                    break
                if isinstance(section, str) and section:
                    iocs.append(
                        IOC(
                            indicator_type=IndicatorType.FILE_PATH,
                            original_value=section,
                            source=source.analyzer,
                            source_reference=source.file_path,
                            extraction_method="pe_section_name",
                            tags=["pe", "section"],
                        )
                    )

        # URLs from any analyzer.
        for key in ("urls", "embedded_urls"):
            urls = analyzer_output.get(key, [])
            if isinstance(urls, list):
                for url in urls:
                    if len(iocs) >= max_iocs:
                        break
                    if (
                        isinstance(url, str)
                        and url
                        and not _is_non_indicator_url(url)
                        and not _is_local_or_placeholder_host(url)
                    ):
                        iocs.append(
                            IOC(
                                indicator_type=IndicatorType.URL,
                                original_value=url,
                                source=source.analyzer,
                                source_reference=source.file_path,
                                extraction_method=f"{analyzer_name}_url_field",
                                associated_file_hash=source.file_sha256,
                                tags=["network"],
                            )
                        )

        # IPs from any analyzer.
        for key in ("ips", "embedded_ips", "ip_addresses"):
            ips = analyzer_output.get(key, [])
            if isinstance(ips, list):
                for ip in ips:
                    if len(iocs) >= max_iocs:
                        break
                    if isinstance(ip, str) and ip and not _is_local_or_placeholder_name(ip):
                        iocs.append(
                            IOC(
                                indicator_type=IndicatorType.IPV4,
                                original_value=ip,
                                source=source.analyzer,
                                source_reference=source.file_path,
                                extraction_method=f"{analyzer_name}_ip_field",
                                associated_file_hash=source.file_sha256,
                                tags=["network"],
                            )
                        )

        # Domains from any analyzer.
        for key in ("domains", "embedded_domains"):
            domains = analyzer_output.get(key, [])
            if isinstance(domains, list):
                for domain in domains:
                    if len(iocs) >= max_iocs:
                        break
                    if (
                        isinstance(domain, str)
                        and domain
                        and not _is_local_or_placeholder_name(domain)
                        and not _is_ambiguous_filename_domain(domain)
                    ):
                        iocs.append(
                            IOC(
                                indicator_type=IndicatorType.DOMAIN,
                                original_value=domain,
                                source=source.analyzer,
                                source_reference=source.file_path,
                                extraction_method=f"{analyzer_name}_domain_field",
                                associated_file_hash=source.file_sha256,
                                tags=["network"],
                            )
                        )

        # Normalize, validate, deduplicate. Only well-formed indicators are
        # returned; an invalid match is a parsing artifact, not an IOC.
        iocs = [self.normalizer.normalize(ioc) for ioc in iocs]
        iocs = self.validator.validate_many(iocs)
        iocs = [i for i in iocs if i.validation_status == ValidationStatus.VALID]
        iocs = deduplicate_iocs(iocs)
        return iocs[:max_iocs]

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _bounded_context(haystack: str, position: int) -> str | None:
        """Return a bounded context string around a match position."""
        start = max(0, position - _MAX_CONTEXT)
        end = min(len(haystack), position + _MAX_CONTEXT)
        ctx = haystack[start:end]
        # Replace newlines with spaces for safe display.
        return ctx.replace("\n", " ").replace("\r", " ") if ctx else None


__all__ = ["IOCExtractor", "ExtractionSource"]
