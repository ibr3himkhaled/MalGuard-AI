from __future__ import annotations

import math
import re
from pathlib import Path
from typing import Any

from malguard.common.types import FeatureAccumulator, FeatureVector
from malguard.common.utils.logger import get_logger

logger = get_logger("script_features")

DANGEROUS_POWERSHELL_CMDLETS: set[str] = {
    "invoke-expression", "iex",
    "invoke-webrequest", "iwr", "curl", "wget",
    "invoke-restmethod", "irm",
    "invoke-command", "icm",
    "invoke-wmimethod", "iwm",
    "invoke-cimmethod",
    "start-process", "saps",
    "new-object",
    "get-wmiobject", "gwmi",
    "add-type",
    "get-process", "gps",
    "stop-process", "spps",
    "remove-item", "ri", "rm", "del",
    "downloadfile", "downloadstring",
    "uploadfile", "uploadstring",
    "invoke-obfuscation",
    "out-file", "set-content", "sc",
    "add-content", "ac",
}

DANGEROUS_BAT_COMMANDS: set[str] = {
    "format", "del", "rd", "rmdir", "copy", "move",
    "start", "run", "wmic", "vssadmin", "bcdedit",
    "takeown", "icacls", "attrib", "cipher",
    "reg", "sc", "schtasks", "bitsadmin",
    "certutil", "powershell", "mshta",
    "rundll32", "wscript", "cscript",
    "msiexec", "regsvr32", "cmstp",
}

DANGEROUS_JAVASCRIPT_FUNCTIONS: set[str] = {
    "eval", "execScript", "CreateObject",
    "ActiveXObject", "WScript", "Shell",
    "ADODB.Stream", "FileSystemObject",
    "Write", "SaveToFile", "Run", "Exec",
    "GetObject", "unescape", "escape",
    "fromCharCode", "XMLHttpRequest",
    "WinHttp", "MSXML2", "encodeURIComponent",
    "decodeURIComponent", "atob", "btoa",
}

DANGEROUS_VBS_FUNCTIONS: set[str] = {
    "CreateObject", "GetObject", "WScript",
    "Shell", "FileSystemObject", "ADODB.Stream",
    "MSXML2", "WinHttp", "XMLHttpRequest",
    "Run", "Exec", "Write", "SaveToFile",
    "OpenAsTextStream", "Eval", "Execute",
    "SendKeys", "RegRead", "RegWrite",
}

ENCODING_PATTERNS: list[re.Pattern] = [
    re.compile(r'[A-Za-z0-9+/]{50,}={0,2}', re.I),
    re.compile(r'(?:[0-9A-Fa-f]{2}\s*){20,}'),
    re.compile(r'fromCharCode\([^)]+\)', re.I),
    re.compile(r'char\([^)]+\)', re.I),
    re.compile(r'\$\(?[A-Za-z]{1,3}\)', re.I),
    re.compile(r'\[byte\[\]\]', re.I),
    re.compile(r'\[char\]', re.I),
    re.compile(r'0x[0-9A-Fa-f]{2,}', re.I),
]

NETWORK_PATTERNS: list[re.Pattern] = [
    re.compile(r'https?://[^\s"\'\)]+', re.I),
    re.compile(r'\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b'),
    re.compile(r'WebClient', re.I),
    re.compile(r'DownloadFile', re.I),
    re.compile(r'DownloadString', re.I),
    re.compile(r'UploadFile', re.I),
    re.compile(r'Socket', re.I),
    re.compile(r'TcpClient', re.I),
    re.compile(r'HttpWebRequest', re.I),
]

#: A loopback/local/private/placeholder endpoint is not external network
#: infrastructure. It is still reported in the language evidence, but it does
#: not add a network indicator just because it parses like a URL or IP.
_LOCAL_HOST_SUFFIXES = (".local", ".localhost")


def _is_external_endpoint(value: str) -> bool:
    from urllib.parse import urlparse

    candidate = value.strip().strip("\"'()[]{}")
    if candidate.startswith(("http://", "https://")):
        try:
            host = (urlparse(candidate).hostname or "").lower()
        except ValueError:
            return False
        if not host:
            return False
    else:
        host = candidate.lower()
    if host in {"localhost", "0.0.0.0", "::1"}:
        return False
    if any(host.endswith(suffix) for suffix in _LOCAL_HOST_SUFFIXES):
        return False
    if "%" in host or host.startswith("<"):
        return False
    try:
        import ipaddress

        address = ipaddress.ip_address(host)
    except ValueError:
        return True
    return not (
        address.is_loopback
        or address.is_private
        or address.is_link_local
        or address.is_multicast
        or address.is_reserved
        or address.is_unspecified
    )


def extract_script_features(
    file_path: Path,
    *,
    defaults_out: set[str] | None = None,
    not_applicable_out: set[str] | None = None
) -> FeatureVector:
    """Script features with optional origin collection (M14 WS-C).

    ``defaults_out`` (optional): when a set is supplied it receives the
    feature *names* whose values in the returned dict came from this
    function's documented fallback initialization instead of a measurement
    or a derivation from the file content. It never receives a name because
    of that name's value: an observed zero, an empty container and a failed
    coercion are all measurements and are never classified. The returned
    dict is identical with or without the collector.
    """
    measured: set[str] = set()
    try:
        file_size = file_path.stat().st_size
    except OSError:
        file_size = 0
        if defaults_out is not None:
            # A failed stat leaves ``file_size`` at the fallback value.
            defaults_out.add("file_size")
    else:
        measured.add("file_size")
    features: FeatureAccumulator = {
        "file_size": file_size,
        "line_count": 0,
        "char_count": 0,
        "entropy": 0.0,
        "dangerous_cmdlet_count": 0,
        "dangerous_function_count": 0,
        "has_encoded_payload": False,
        "num_encoded_patterns": 0,
        "has_network_indicator": False,
        "num_network_indicators": 0,
        "has_obfuscation": False,
        "obfuscation_score": 0.0,
        "has_base64": False,
        "has_hex_encoding": False,
        "max_line_length": 0,
        "comment_ratio": 0.0,
        "has_iex": False,
        "has_download": False,
        "has_exec": False,
        "script_language": "unknown",
        "script_language_confidence": 0.0,
        "script_language_evidence": "",
        "dangerous_cmdlet_evidence": "",
    }

    def _set(name: str, value: object) -> None:
        features[name] = value
        measured.add(name)

    try:
        content = file_path.read_bytes()
        text = content.decode("utf-8", errors="replace")
    except OSError as e:
        logger.warning(f"Cannot read {file_path}: {e}")
        if defaults_out is not None:
            # Nothing was measured from the content: every remaining name
            # sits at its fallback initialization value.
            defaults_out.update(set(features) - measured)
        return features

    _set("line_count", text.count("\n") + 1)
    _set("char_count", len(text))
    _set("entropy", round(_shannon_entropy(content), 4))
    lines = text.splitlines()
    if lines:
        _set("max_line_length", max(len(line) for line in lines))
    elif defaults_out is not None:
        # An empty text body leaves max_line_length at its fallback.
        defaults_out.add("max_line_length")

    comment_lines = sum(1 for line in lines if line.strip().startswith("#"))
    _set(
        "comment_ratio",
        round(
            comment_lines / features["line_count"], 4
        ) if features["line_count"] > 0 else 0.0,
    )

    ext = file_path.suffix.lower()

    # Content-first language detection. The extension is consulted only when
    # the bytes carry no language evidence of their own; it never overrides
    # content and never turns an empty/unknown body into a detected language.
    detected, language_confidence, language_evidence = _detect_language(content, file_path.name)
    scan_language = detected
    if scan_language == "unknown":
        # The structural/language result stays "unknown"; the scan table may
        # still use the declared extension so an unknown-but-named script does
        # not silently lose its language-specific feature measurements.
        scan_language = _EXTENSION_LANGUAGE.get(ext, "unknown")
    _set("script_language", detected)
    _set("script_language_confidence", round(language_confidence, 6))
    _set("script_language_evidence", language_evidence)

    if scan_language == "powershell":
        cmdlets = _analyze_powershell(text)
        _set("dangerous_cmdlet_count", cmdlets["dangerous_count"])
        _set("has_iex", cmdlets["has_iex"])
        _set("has_download", cmdlets["has_download"])
        _set("has_exec", cmdlets["has_exec"])
        _set("obfuscation_score", cmdlets["obfuscation_score"])
        _set("dangerous_cmdlet_evidence", cmdlets["evidence"])
    elif scan_language == "batch":
        batch = _analyze_dangerous_tokens(text, DANGEROUS_BAT_COMMANDS, "batch")
        _set("dangerous_cmdlet_count", batch["dangerous_count"])
        _set("dangerous_cmdlet_evidence", batch["evidence"])
    elif scan_language == "vbscript":
        vbs = _analyze_dangerous_tokens(text, DANGEROUS_VBS_FUNCTIONS, "vbscript")
        _set("dangerous_cmdlet_count", vbs["dangerous_count"])
        _set("dangerous_cmdlet_evidence", vbs["evidence"])
    elif scan_language == "javascript":
        js = _analyze_dangerous_tokens(
            text, DANGEROUS_JAVASCRIPT_FUNCTIONS, "javascript"
        )
        _set("dangerous_cmdlet_count", js["dangerous_count"])
        _set("dangerous_cmdlet_evidence", js["evidence"])

    encoded_count = 0
    for pattern in ENCODING_PATTERNS:
        matches = pattern.findall(text)
        encoded_count += len(matches)
    _set("num_encoded_patterns", encoded_count)
    _set("has_encoded_payload", encoded_count > 0)
    _set("has_base64", bool(re.search(r'[A-Za-z0-9+/]{50,}={0,2}', text)))
    _set("has_hex_encoding", bool(re.search(r'(?:[0-9A-Fa-f]{2}\s*){20,}', text)))

    network_count = 0
    for pattern in NETWORK_PATTERNS:
        is_endpoint = pattern.pattern.startswith("https?://") or pattern.pattern.startswith(
            r"\b\d"
        )
        for match in pattern.finditer(text):
            value = match.group(0)
            if is_endpoint and not _is_external_endpoint(value):
                continue
            network_count += 1
    _set("num_network_indicators", network_count)
    _set("has_network_indicator", network_count > 0)

    obfuscation_signals = 0
    obfuscation_checks = [
        encoded_count > 2,
        features["has_base64"],
        features["has_hex_encoding"],
        features["max_line_length"] > 500,
        bool(re.search(r'\$\(', text)),
        bool(re.search(r'\$\{', text)),
        bool(re.search(r'\^', text)),
        bool(re.search(r'`', text)),
        bool(re.search(r'%[\w]+%', text)),
        "fromCharCode" in text.lower(),
        "unescape" in text.lower(),
        "eval(" in text.lower(),
        text.count(".") > 50,
    ]
    obfuscation_signals = sum(1 for check in obfuscation_checks if check)
    _set("obfuscation_score", round(obfuscation_signals / len(obfuscation_checks), 4))

    has_obfuscation_checks = [
        features["obfuscation_score"] > 0.3,
        encoded_count > 5,
        features["max_line_length"] > 1000,
    ]
    _set("has_obfuscation", any(has_obfuscation_checks))

    if not_applicable_out is not None:
        # Names outside this script family's scan branch keep their fallback
        # initialization (e.g. the PowerShell-specific booleans for a .bat
        # file). Those features cannot be expressed by this language at all, so
        # they are not applicable rather than unmeasured: recording them as
        # policy fills made a fully scanned .bat report a partial extraction.
        #
        # A name already recorded as a genuine default is never reclassified:
        # a failed stat leaves file_size at its fallback because the file could
        # not be read, not because a size does not exist for this format, and
        # not-applicable names are dropped before completeness is computed. An
        # empty collector would otherwise turn an unreadable file into a
        # Complete extraction.
        recorded_defaults = set(defaults_out) if defaults_out is not None else set()
        not_applicable_out.update(set(features) - measured - recorded_defaults)

    return features


def _detect_language(content: bytes, filename: str) -> tuple[str, float, str]:
    """Content-first script language detection with a bounded evidence string.

    Imported lazily: ``malguard.ml.script_features`` imports the dangerous-cmdlet
    table from this module, so a top-level import would be circular.
    """
    try:
        from malguard.ml.script_features import detect_script_type

        detected, score, evidence = detect_script_type(content, filename)
    except Exception:  # noqa: BLE001 - detection failure must not lose features
        return "unknown", 0.0, "language detection unavailable"
    return detected, float(score), str(evidence)[:240]


#: Extension -> scan-table language. Used only to keep measuring a named
#: script whose content produced no language evidence; it never sets the
#: reported ``script_language``.
_EXTENSION_LANGUAGE = {
    ".ps1": "powershell",
    ".psm1": "powershell",
    ".psd1": "powershell",
    ".bat": "batch",
    ".cmd": "batch",
    ".vbs": "vbscript",
    ".vbe": "vbscript",
    ".js": "javascript",
    ".jse": "javascript",
    ".wsf": "javascript",
    ".py": "python",
}

#: Trailing extension used to recognize a token that is part of a file name
#: (``cleanup.bat``), not a command invocation.
_FILENAME_EXT_RE = re.compile(
    r"(?i)\.(?:exe|dll|sys|bat|cmd|ps1|psm1|vbs|vbe|js|jse|wsf|py|txt|log|"
    r"tmp|bak|ini|cfg|xml|json|yml|yaml|md|dat|db|zip|7z|rar|tar|gz|msi|scr)$"
)

#: Matches a token appearing as the last path segment (``C:\\tools\\del.bat``).
_PATH_PREFIX_CHARS = frozenset("\\/")

_MAX_OBSERVATIONS = 12


def _analyze_dangerous_tokens(
    text: str, tokens: set[str], language: str
) -> dict[str, Any]:
    """Count real invocations of dangerous tokens and record every match.

    A match is classified, not silently dropped: ``comment``, ``string``,
    ``help``, ``filename``, ``encoded`` or ``invocation``. Only ``invocation``
    contributes to the count, so a token merely named in a comment, a help
    banner, a path, or an encoded blob cannot inflate the score. The
    observations (bounded, deduplicated) are returned as a single string so
    they can travel in the scalar feature vector.
    """
    observations: list[str] = []
    seen: set[str] = set()
    invocation_count = 0
    lines = text.splitlines()

    for token in sorted(tokens):
        pattern = re.compile(rf"\b{re.escape(token)}\b", re.I)
        for match in pattern.finditer(text):
            line_no = text.count("\n", 0, match.start()) + 1
            line = lines[line_no - 1] if line_no <= len(lines) else ""
            classification = _classify_token_match(
                line, match.start() - (text.rfind("\n", 0, match.start()) + 1)
            )
            if classification == "invocation":
                invocation_count += 1
            key = f"{token}@{line_no}:{classification}"
            if key in seen:
                continue
            seen.add(key)
            if len(observations) < _MAX_OBSERVATIONS:
                context = line.strip()[:80]
                observations.append(f"{key} {context}".strip())
            if classification != "invocation":
                continue

    evidence = " | ".join(observations)
    return {"dangerous_count": invocation_count, "evidence": evidence[:600]}


def _classify_token_match(line: str, offset: int) -> str:
    """Classify one token match inside its own line."""
    if not line:
        return "invocation"
    stripped = line.lstrip()
    lead = len(line) - len(stripped)
    lowered = stripped.lower()

    comment_prefixes = ("rem ", "rem\t", "::", "#", "//", "'")
    if lowered.startswith(comment_prefixes) and offset >= lead:
        return "comment"
    # Inline batch comment after a command: ``echo x & rem rm -rf``
    for marker in (" rem ", " :: "):
        pos = lowered.find(marker)
        if pos != -1 and offset >= lead + pos + len(marker):
            return "comment"

    before = line[:offset]
    after = line[offset:]
    if before.endswith(("\\", "/")):
        return "filename"
    token_end = re.match(r"\S+", after)
    if token_end and _FILENAME_EXT_RE.search(token_end.group(0)):
        return "filename"
    if re.search(r"\s/\?\s*$", after) or re.search(r"\s/\?$", line):
        return "help"

    # Quoted string membership: an odd number of unescaped quotes before the
    # token means the token sits inside a string literal.
    quote_count = before.count('"') + before.count("'")
    if quote_count % 2 == 1:
        return "string"

    if re.search(r"(?i)(?:-enc(?:odedcommand)?\b|frombase64string)", before):
        return "encoded"
    return "invocation"


#: Interpreter executables a Batch wrapper may invoke. Only the container
#: language is classified as the primary language; a verified invocation is
#: reported separately by :func:`detect_embedded_interpreters`.
_BATCH_EMBEDDED_INTERPRETERS = (
    ("powershell", re.compile(r"(?i)\b(?:powershell(?:\.exe)?|pwsh(?:\.exe)?)\b")),
)


def detect_embedded_interpreters(text: str, primary_language: str | None) -> list[str]:
    """Verified interpreter invocations inside a container script.

    A Batch wrapper that calls PowerShell is still a Batch script. This returns
    the invoked interpreters so the caller can record them separately instead
    of relabelling the whole file. A token in a comment, an ``echo`` print, an
    assigned string or a command that merely names the interpreter does not
    count; only command-position tokens on code lines do.
    """
    if (primary_language or "").lower() != "batch":
        return []
    found: list[str] = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        lowered = line.lower()
        if lowered.startswith(("::", "rem ", "rem\t", "echo", "@echo", "set ")):
            continue
        for language, pattern in _BATCH_EMBEDDED_INTERPRETERS:
            if language in found:
                continue
            for match in pattern.finditer(line):
                if _classify_token_match(line, match.start()) == "invocation":
                    found.append(language)
                    break
    return found


def _analyze_powershell(text: str) -> dict:
    result = {
        "dangerous_count": 0,
        "has_iex": False,
        "has_download": False,
        "has_exec": False,
        "obfuscation_score": 0.0,
        "evidence": "",
    }

    scanned = _analyze_dangerous_tokens(
        text, DANGEROUS_POWERSHELL_CMDLETS, "powershell"
    )
    result["dangerous_count"] = scanned["dangerous_count"]
    result["evidence"] = scanned["evidence"]

    lowered = text.lower()
    result["has_iex"] = (
        "invoke-expression" in lowered or "iex(" in lowered or "iex " in lowered
    )
    result["has_download"] = any(
        d in lowered
        for d in ("downloadfile", "downloadstring", "webclient", "invoke-webrequest")
    )
    result["has_exec"] = any(
        e in lowered
        for e in ("start-process", "invoke-command", "invoke-wmimethod", "exec(")
    )

    obfuscation_signals = 0
    ps_checks = [
        bool(re.search(r'\$\(', text)),
        bool(re.search(r'\$\{', text)),
        bool(re.search(r'`[a-z]', text, re.I)),
        bool(re.search(r'\^', text)),
        "'" in text and "(" in text,
        text.count(".") > 30,
        len(text.splitlines()) > 1
        and any(len(line) > 500 for line in text.splitlines()),
        bool(re.search(r'\[char\]\d+', text, re.I)),
        bool(re.search(r'\[byte\]', text, re.I)),
        bool(re.search(r'0x[0-9A-Fa-f]', text)),
        bool(re.search(r'%\{', text)),
        bool(re.search(r'format\.hex', text, re.I)),
    ]
    obfuscation_signals = sum(1 for c in ps_checks if c)
    result["obfuscation_score"] = round(obfuscation_signals / len(ps_checks), 4)

    return result


def _shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    entropy = 0.0
    for x in range(256):
        p_x = data.count(x) / len(data)
        if p_x > 0:
            entropy += -p_x * math.log2(p_x)
    return entropy
