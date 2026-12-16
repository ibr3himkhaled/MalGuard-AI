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
#: Printable URL characters only. Excludes whitespace, quotes, angle brackets,
#: control bytes and non-ASCII, so a candidate terminates at the first byte
#: that cannot belong to a URL instead of swallowing adjacent binary/resource
#: data. Percent-encoding is included.
_URL_CHARS = r"A-Za-z0-9\-._~:/?#\[\]@!$&'()*+,;=%"
_URL_RE = re.compile(rf"\bhttps?://[{_URL_CHARS}]{{3,200}}", re.IGNORECASE)
_HOST_LABEL_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")

#: Hosts that are XML/schema authorities by definition. A URI on one of these
#: hosts names a namespace identifier, not a network endpoint. This is a
#: structural rule about identifier registries, not a vendor allowlist: any
#: other host (including other Microsoft hosts) is still extracted.
_SCHEMA_HOSTS = frozenset(
    {
        "schemas.openxmlformats.org",
        "schemas.xmlsoap.org",
    }
)

#: Path markers for documentation/legal references. A URL carrying one is an
#: embedded reference, not a network endpoint; it stays an indicator but is
#: tagged ``reference`` (structural path rule, never a domain allowlist).
_REFERENCE_PATH_MARKERS = (
    "/privacy",
    "/terms",
    "/legal",
    "/license",
    "/licence",
    "/eula",
    "/cookie",
    "/about",
    "/contact",
    "/support",
    "/documentation",
)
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


def _is_schema_identifier_url(value: str) -> bool:
    """Whether a well-formed URI is an XML/XAML namespace identifier."""
    try:
        parsed = urlparse(value)
    except ValueError:
        return False
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if host in _SCHEMA_HOSTS:
        return True
    path = (parsed.path or "").lower()
    if host == "www.w3.org" and (
        path.startswith("/xml") or "/xmlschema" in path or path.startswith("/1999/")
    ):
        return True
    # XAML/CLR namespace identifiers on Microsoft hosts. Other paths on the
    # same host (including the exact SMI namespace's /payload variant) remain
    # extractable; only the identifier-structured paths are excluded. The
    # domain boundary is explicit: ``evil-microsoft.com`` must not match.
    on_microsoft = host == "microsoft.com" or host.endswith(".microsoft.com")
    if on_microsoft and re.match(r"^/smi/\d{4}/windows?settings$", path):
        # Windows settings schema identifier (e.g. /SMI/2016/WindowsSettings):
        # a namespace, not a network endpoint.
        return True
    return on_microsoft and (
        "/xaml" in path or "/winfx/" in path or "xmlns" in path
    )


_CERTIFICATE_PATH_MARKERS = (".crl", ".p7c", ".p7b", ".cer", ".crt", ".der", "/cps")
_CERTIFICATE_HOST_PREFIXES = ("crl.", "crt.", "ocsp.")

#: A URL is *confirmed* certificate infrastructure only when its own bytes lie
#: inside the PE SECURITY directory (the embedded certificate table). A host
#: prefix or a filename suffix is a weak hint, never proof: an arbitrary
#: ``.crl`` path on an unrelated host, or an attacker host named ``crl.…``,
#: stays an ordinary network indicator.
_CERTIFICATE_TABLE_REGION = "certificate_table"


def _pe_certificate_range(data: bytes) -> tuple[int, int] | None:
    """Byte range of the PE certificate table, read from the file header.

    This is real source provenance: a byte offset inside the returned range
    came from the embedded PKCS#7 certificate data. The read is bounded and
    returns ``None`` for anything that is not a well-formed PE32/PE32+ header
    with a non-empty SECURITY directory inside the bytes supplied.
    """
    if len(data) < 0x40 or data[:2] != b"MZ":
        return None
    pe_offset = int.from_bytes(data[0x3C:0x40], "little")
    if pe_offset + 24 > len(data) or data[pe_offset:pe_offset + 4] != b"PE\x00\x00":
        return None
    optional = pe_offset + 24
    magic = int.from_bytes(data[optional:optional + 2], "little")
    if magic == 0x10B:  # PE32
        directories = optional + 96
    elif magic == 0x20B:  # PE32+
        directories = optional + 112
    else:
        return None
    entry = directories + 4 * 8  # SECURITY/CERTIFICATE is data-directory index 4
    if entry + 8 > len(data):
        return None
    offset = int.from_bytes(data[entry:entry + 4], "little")
    size = int.from_bytes(data[entry + 4:entry + 8], "little")
    if offset == 0 or size == 0 or offset + size > len(data):
        return None
    return offset, offset + size


def _url_tags(value: str, *, provenance: str | None = None) -> list[str]:
    """Structural tags: reference, certificate infrastructure, or network.

    Confirmed certificate infrastructure requires proven certificate-table
    provenance *and* a certificate-shaped host/path. Without provenance the
    strongest claim is ``potential_certificate_infrastructure`` (informational,
    unverified), and only when both a certificate host prefix and a certificate
    path hint agree. Everything else stays a network indicator.
    """
    try:
        parsed = urlparse(value)
    except ValueError:
        return ["network"]
    host = (parsed.hostname or "").lower()
    path = (parsed.path or "").lower()
    host_hint = host.startswith(_CERTIFICATE_HOST_PREFIXES)
    path_hint = any(marker in path for marker in _CERTIFICATE_PATH_MARKERS)
    if provenance == _CERTIFICATE_TABLE_REGION and (host_hint or path_hint):
        return ["certificate_infrastructure", "informational"]
    if host_hint and path_hint:
        return ["network", "potential_certificate_infrastructure", "informational"]
    if any(marker in path for marker in _REFERENCE_PATH_MARKERS):
        return ["reference"]
    return ["network"]


def _valid_url_candidate(value: str) -> bool:
    """Bounded syntactic validity for an extracted URL candidate."""
    if not value or len(value) > 200:
        return False
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F or ord(ch) > 0x7E for ch in value):
        return False
    try:
        parsed = urlparse(value)
        port = parsed.port
    except ValueError:
        return False
    if parsed.scheme.lower() not in {"http", "https"}:
        return False
    host = (parsed.hostname or "").strip().rstrip(".")
    if not host:
        return False
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        pass
    labels = host.split(".")
    if len(labels) < 2 or not all(_HOST_LABEL_RE.match(label) for label in labels):
        return False
    if not re.fullmatch(r"[A-Za-z]{2,63}", labels[-1]):
        return False
    return port is None or (0 < port <= 65535)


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
        # ``latin-1`` maps one byte to one character, so ``match.start()`` is
        # the exact byte offset preserved on the indicator. URL/host syntax is
        # ASCII, which this decoding preserves; invalid UTF-8 no longer
        # collapses or shifts offsets.
        haystack = text.decode("latin-1")
        iocs = self.extract_from_text(
            haystack,
            source,
            max_iocs=max_iocs,
            certificate_range=_pe_certificate_range(data),
        )
        # A compound file's offsets are only meaningful if the stream they land
        # in is named. Mapping them here keeps every caller's provenance exact;
        # a mini-stream offset stays unmapped rather than being guessed.
        if data.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
            try:
                from malguard.ml.powerpoint_features import cfb_stream_offset

                for ioc in iocs:
                    if ioc.file_offset is None:
                        continue
                    mapped = cfb_stream_offset(text, ioc.file_offset)
                    if mapped is not None:
                        ioc.file_region = f"{mapped[0]} +0x{mapped[1]:x}"
            except Exception:  # noqa: BLE001 - provenance decoration only
                pass
        return iocs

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
        source_region: str | None = None,
        certificate_range: tuple[int, int] | None = None,
    ) -> list[IOC]:
        """Extract IOCs from text with explicit provenance.

        ``source_region`` names a known origin for the whole text.
        ``certificate_range`` is the byte span of a PE certificate table; a URL
        match inside it gets confirmed certificate-table provenance.
        """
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
            if (
                _is_non_indicator_url(url)
                or _is_local_or_placeholder_host(url)
                or not _valid_url_candidate(url)
                or _is_schema_identifier_url(url)
            ):
                continue
            in_certificate_table = (
                certificate_range is not None
                and certificate_range[0] <= match.start() < certificate_range[1]
            )
            ioc = IOC(
                indicator_type=IndicatorType.URL,
                original_value=url,
                source=source.analyzer,
                source_reference=source.file_path,
                extraction_method="bounded_url_scan",
                file_offset=match.start(),
                context=self._bounded_context(haystack, match.start()),
                associated_file_hash=source.file_sha256,
                tags=_url_tags(
                    url,
                    provenance=(
                        _CERTIFICATE_TABLE_REGION
                        if in_certificate_table
                        else source_region
                    ),
                ),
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
