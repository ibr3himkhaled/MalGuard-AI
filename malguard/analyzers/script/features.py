from __future__ import annotations

import math
import re
from pathlib import Path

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
    "add-type", "add-type",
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


def extract_script_features(
    file_path: Path, *, defaults_out: set[str] | None = None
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

    if ext == ".ps1":
        cmdlets = _analyze_powershell(text)
        _set("dangerous_cmdlet_count", cmdlets["dangerous_count"])
        _set("has_iex", cmdlets["has_iex"])
        _set("has_download", cmdlets["has_download"])
        _set("has_exec", cmdlets["has_exec"])
        _set("obfuscation_score", cmdlets["obfuscation_score"])

    elif ext in (".bat", ".cmd"):
        dangerous_count = 0
        for cmd in DANGEROUS_BAT_COMMANDS:
            count = len(re.findall(rf"\b{re.escape(cmd)}\b", text, re.I))
            dangerous_count += count
        _set("dangerous_cmdlet_count", dangerous_count)

    elif ext == ".vbs":
        dangerous_count = 0
        for func in DANGEROUS_VBS_FUNCTIONS:
            count = len(re.findall(rf"\b{re.escape(func)}\b", text, re.I))
            dangerous_count += count
        _set("dangerous_cmdlet_count", dangerous_count)

    elif ext in (".js", ".jse"):
        dangerous_count = 0
        for func in DANGEROUS_JAVASCRIPT_FUNCTIONS:
            count = len(re.findall(rf"\b{re.escape(func)}\b", text, re.I))
            dangerous_count += count
        _set("dangerous_cmdlet_count", dangerous_count)

    elif ext == ".wsf":
        # Value semantics unchanged: the last present keyword's count wins,
        # exactly as before; the explicit 0 write only turns an implicit
        # fallback zero (none of the keywords occur) into the measured
        # observation it always was.
        dangerous_count = 0
        for kw in ("JavaScript", "VBScript", "JScript"):
            if kw in text:
                dangerous_count = len(re.findall(rf"\b{re.escape(kw)}\b", text, re.I))
        _set("dangerous_cmdlet_count", dangerous_count)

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
        matches = pattern.findall(text)
        network_count += len(matches)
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

    if defaults_out is not None:
        # Names outside this script family's scan branch keep their fallback
        # initialization (e.g. the PowerShell-specific booleans for a .bat
        # file): policy artifacts, not measurements.
        defaults_out.update(set(features) - measured)

    return features


def _analyze_powershell(text: str) -> dict:
    result = {
        "dangerous_count": 0,
        "has_iex": False,
        "has_download": False,
        "has_exec": False,
        "obfuscation_score": 0.0,
    }

    for cmdlet in DANGEROUS_POWERSHELL_CMDLETS:
        count = len(re.findall(rf"\b{re.escape(cmdlet)}\b", text, re.I))
        result["dangerous_count"] += count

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
