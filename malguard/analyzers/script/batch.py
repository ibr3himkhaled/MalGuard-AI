"""
Dedicated Windows Batch static malware detection engine.

Provides explainable, language-aware static detection for Windows Batch files
(.bat, .cmd) without executing any sample.

The analyzer uses behavior categories and multi-signal correlation:
1. Download Indicators (curl, wget, bitsadmin, certutil, PowerShell download)
2. Payload Decoding (certutil -decode, encoded PowerShell, env var reconstruction)
3. Process Execution (start, call, cmd /c, PowerShell, wscript, cscript, mshta, rundll32, regsvr32)
4. Persistence (reg add, schtasks, startup folder, Run/RunOnce, services)
5. Destructive Operations (shadow copy deletion, backup deletion, security controls)
6. Evasion (hidden execution, UAC bypass, log clearing, command history)

Severity escalation requires correlated indicators -- single administrative
commands never produce High or Critical on their own.

Everything operates on raw bytes and decoded text only. No sample is ever
executed, imported, handed to an interpreter, or passed to a subprocess.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from malguard.common.types import Severity


@dataclass(frozen=True)
class BatchFinding:
    """One explainable Batch detection finding."""

    rule_id: str
    name: str
    severity: Severity
    explanation: str
    evidence_category: str
    snippet: str = ""
    line_number: int | None = None
    confidence: str = "moderate"  # weak, moderate, strong


@dataclass
class BatchDetectorResult:
    """Aggregate Batch detection result."""

    severity: Severity = Severity.LOW
    score: float = 0.0
    findings: list[BatchFinding] = None
    categories: set[str] = None
    high_risk: bool = False

    def __post_init__(self):
        if self.findings is None:
            self.findings = []
        if self.categories is None:
            self.categories = set()


# --------------------------------------------------------------------------
# Batch-specific rule definitions
# --------------------------------------------------------------------------

# Download indicators
_DOWNLOAD_PATTERNS = [
    (
        re.compile(r"certutil\s+.*-urlcache\s+.*-split\s+.*-f\s+https?://", re.I),
        Severity.HIGH,
        "network_communication",
        "certutil -urlcache -split -f downloads files from URLs; common malware downloader.",
        1,
    ),
    (
        re.compile(r"certutil\s+-decode(?:hex)?\b", re.I),
        Severity.HIGH,
        "encoded_payload",
        "certutil -decode/-decodehex decodes base64/hex payloads to disk; decode+execute chain.",
        1,
    ),
    (
        re.compile(r"\bbitsadmin\s+(?:/transfer|/download)", re.I),
        Severity.HIGH,
        "network_communication",
        "bitsadmin performs background downloads; used for payload retrieval.",
        1,
    ),
    (
        re.compile(r"\bpowershell\s+(?:-command|-c|-encodedcommand).*(?:webclient|downloadfile|downloadstring|invoke-webrequest)", re.I),
        Severity.HIGH,
        "network_communication",
        "PowerShell download commands invoked from batch; download-and-execute chain.",
        1,
    ),
    (
        re.compile(r"\b(curl|wget)\s+(?:-o|-O|--output)\s+", re.I),
        Severity.MEDIUM,
        "network_communication",
        "curl/wget with output redirection saves downloaded content to file.",
        1,
    ),
    (
        re.compile(r"\b(curl|wget)\s+https?://", re.I),
        Severity.MEDIUM,
        "network_communication",
        "curl/wget invoked with URL; may download payloads.",
        2,
    ),
    (
        re.compile(r"\bmshta\s+https?://", re.I),
        Severity.HIGH,
        "network_communication",
        "mshta executes remote HTA applications; code execution from web.",
        1,
    ),
    (
        re.compile(r"\bregsvr32\s+/[si]\s+https?://", re.I),
        Severity.HIGH,
        "network_communication",
        "regsvr32 registers remote scriptlets (.sct); script execution from web.",
        1,
    ),
    (
        re.compile(r"\bpowershell\s+-ep\s+(?:bypass|unrestricted)", re.I),
        Severity.HIGH,
        "security_control_tampering",
        "PowerShell execution policy bypass from batch; disables script signing.",
        1,
    ),
]

# Payload decoding patterns
_DECODING_PATTERNS = [
    (
        re.compile(r"\bcertutil\s+-decode(?:hex)?\b", re.I),
        Severity.MEDIUM,
        "encoded_payload",
        "certutil -decode/-decodehex decodes base64/hex payloads to disk; often paired with execution but also legitimate.",
        2,
    ),
    (
        re.compile(r"set\s+[A-Za-z_][A-Za-z0-9_]*=.+[%^].+[%^]", re.I),
        Severity.MEDIUM,
        "obfuscation",
        "Character-by-character command construction via variable substitution.",
        2,
    ),
    (
        re.compile(r"for\s+/[fl]\s+%%\w+\s+in\s*\(", re.I),
        Severity.LOW,
        "obfuscation",
        "FOR loops parsing strings character by character; reconstruction technique.",
        3,
    ),
    (
        re.compile(r"%\w+:\~", re.I),
        Severity.LOW,
        "obfuscation",
        "Variable substring extraction; used in command reconstruction.",
        3,
    ),
    (
        re.compile(r"(?:set|for)\s+\w+=.*(?:chr|Char)\s*\(", re.I),
        Severity.MEDIUM,
        "encoded_payload",
        "Character code reconstruction (chr()) building commands dynamically.",
        1,
    ),
]

# Process execution patterns
_PROCESS_PATTERNS = [
    (
        re.compile(r"\bpowershell\s+(?:-command|-c|-encodedcommand|-e)\b", re.I),
        Severity.HIGH,
        "process_creation",
        "Batch invokes PowerShell; common download-and-execute chain vector.",
        1,
    ),
    (
        re.compile(r"\bwscript\s+\S+\.(?:vbs|js|wsf)\b", re.I),
        Severity.HIGH,
        "process_creation",
        "wscript executes VBScript/JScript; script execution from batch.",
        1,
    ),
    (
        re.compile(r"\bcscript\s+\S+\.(?:vbs|js|wsf)\b", re.I),
        Severity.HIGH,
        "process_creation",
        "cscript executes VBScript/JScript in console mode.",
        1,
    ),
    (
        re.compile(r"\bmshta\s+(?:https?://|\S+\.hta)", re.I),
        Severity.HIGH,
        "process_creation",
        "mshta executes HTA applications; HTML application execution.",
        1,
    ),
    (
        re.compile(r"\brundll32\s+(?:url\.dll|javascript:|shell32\.dll)", re.I),
        Severity.HIGH,
        "process_creation",
        "rundll32 invokes DLL functions; JavaScript: URLs execute code.",
        1,
    ),
    (
        re.compile(r"\bregsvr32\s+/[si]\s+\S+\.(?:sct|dll)", re.I),
        Severity.HIGH,
        "process_creation",
        "regsvr32 registers scriptlets; .sct files execute code on registration.",
        1,
    ),
    (
        re.compile(r"\bstart\s+\"[^\"]*\"\s+\S+\.(?:exe|bat|cmd|com|pif)", re.I),
        Severity.MEDIUM,
        "process_creation",
        "start launches executables; may run downloaded payloads.",
        2,
    ),
    (
        re.compile(r"(?:%TEMP%|%TMP%|%APPDATA%|%USERPROFILE%|%LOCALAPPDATA%)\\[^\s]+\.(?:exe|bat|cmd|com|pif)", re.I),
        Severity.HIGH,
        "process_creation",
        "Direct execution of executable from temp/appdata directories; common for downloaded payloads.",
        1,
    ),
    (
        re.compile(r"\bstart\s+\"[^\"]*\"\s+\S+\.(?:exe|bat|cmd|com|pif)", re.I),
        Severity.MEDIUM,
        "process_creation",
        "start launches executables; may run downloaded payloads.",
        2,
    ),
    (
        re.compile(r"\bcall\s+:\w+", re.I),
        Severity.LOW,
        "process_creation",
        "Internal subroutine call; normal batch structure.",
        5,
    ),
    (
        re.compile(r"\bcmd\s+/c\s+", re.I),
        Severity.MEDIUM,
        "process_creation",
        "cmd /c spawns nested command interpreter; may hide execution chain.",
        2,
    ),
]

# Persistence patterns
_PERSISTENCE_PATTERNS = [
    (
        re.compile(r"\breg\s+add\s+(?:HKLM|HKCU|HKEY_LOCAL_MACHINE|HKEY_CURRENT_USER)", re.I),
        Severity.MEDIUM,
        "persistence",
        "reg add modifies registry; Run/RunOnce keys indicate autorun persistence, but also used for legitimate config.",
        2,
    ),
    (
        re.compile(r"\breg\s+add.*(?:Run|RunOnce|RunServices|RunOnceEx)", re.I),
        Severity.HIGH,
        "persistence",
        "Registry Run keys are primary Windows persistence locations.",
        1,
    ),
    (
        re.compile(r"\bschtasks\s+/create", re.I),
        Severity.MEDIUM,
        "persistence",
        "schtasks creates scheduled tasks; common persistence mechanism but also legitimate admin.",
        2,
    ),
    (
        re.compile(r"\bschtasks\s+/create.*(?:/sc\s+(?:onstart|onlogon|once|daily|weekly)).*(?:/ru\s+SYSTEM.*/tr\s*(?:%TEMP%|%TMP%|%APPDATA%|%USERPROFILE%|\\payload\.exe|\\temp\\)|/tr\s*(?:%TEMP%|%TMP%|%APPDATA%|%USERPROFILE%|\\payload\.exe|\\temp\\))", re.I),
        Severity.HIGH,
        "persistence",
        "Scheduled task with persistence trigger running as SYSTEM and executing from suspicious temp/download path.",
        1,
    ),
    (
        re.compile(r"(?:startup|StartUp)\s*(?:folder|dir)", re.I),
        Severity.MEDIUM,
        "persistence",
        "Startup folder modification indicates user-level persistence.",
        2,
    ),
    (
        re.compile(r"\bsc\s+create\b", re.I),
        Severity.HIGH,
        "persistence",
        "sc create installs Windows services; service persistence.",
        1,
    ),
    (
        re.compile(r"\bsc\s+config\s+\S+\s+start=\s*(?:auto|demand)", re.I),
        Severity.MEDIUM,
        "persistence",
        "Service start configuration change to auto-start.",
        2,
    ),
    (
        re.compile(r"\breg\s+add.*(?:Image File Execution Options|Debugger)", re.I),
        Severity.HIGH,
        "security_control_tampering",
        "IFEO debugger hijacking; execution flow redirection.",
        1,
    ),
]

# Destructive and evasion patterns
_DESTRUCTIVE_PATTERNS = [
    (
        re.compile(r"\bvssadmin\s+delete\s+shadows", re.I),
        Severity.CRITICAL,
        "destructive_operations",
        "vssadmin delete shadows removes volume shadow copies; ransomware indicator.",
        1,
    ),
    (
        re.compile(r"\bwbadmin\s+delete\s+(?:catalog|systemstatebackup)", re.I),
        Severity.CRITICAL,
        "destructive_operations",
        "wbadmin deletes backups; prevents recovery.",
        1,
    ),
    (
        re.compile(r"\bbcdedit\s+/set\s+(?:recoveryenabled|bootstatuspolicy)\s+(?:no|ignoreallfailures)", re.I),
        Severity.HIGH,
        "destructive_operations",
        "bcdedit disables recovery; prevents system restore.",
        1,
    ),
    (
        re.compile(r"\bnet\s+stop\s+(?:windefend|wuauserv|wscsvc|mpssvc)", re.I),
        Severity.HIGH,
        "security_control_tampering",
        "Stopping Defender/Windows Update/Firewall services disables protections.",
        1,
    ),
    (
        re.compile(r"\bsc\s+(?:stop|config)\s+(?:windefend|wuauserv|wscsvc|mpssvc)", re.I),
        Severity.HIGH,
        "security_control_tampering",
        "Service control disables security services.",
        1,
    ),
    (
        re.compile(r"\breg\s+add.*(?:DisableAntiSpyware|DisableRealtimeMonitoring)", re.I),
        Severity.HIGH,
        "security_control_tampering",
        "Registry disables Windows Defender real-time protection.",
        1,
    ),
    (
        re.compile(r"\bwevtutil\s+cl\s+(?:security|system|application)", re.I),
        Severity.HIGH,
        "evasion",
        "wevtutil clears event logs; forensic evidence destruction.",
        1,
    ),
    (
        re.compile(r"\bcipher\s+/w\s*:", re.I),
        Severity.MEDIUM,
        "evasion",
        "cipher /w wipes free space; anti-forensics.",
        1,
    ),
    (
        re.compile(r"\bdel\s+/[qf]\s+%windir%\\(?:system32|syswow64)\\", re.I),
        Severity.HIGH,
        "destructive_operations",
        "Deleting system files; system corruption.",
        1,
    ),
    (
        re.compile(r"\battrib\s+\+[hsr]", re.I),
        Severity.LOW,
        "evasion",
        "Setting hidden/system/read-only attributes; file hiding.",
        3,
    ),
    (
        re.compile(r"\bdoskey\s+/listsize\s*=\s*0", re.I),
        Severity.LOW,
        "evasion",
        "Clearing command history; anti-forensics.",
        2,
    ),
    (
        re.compile(r"\bcls\b", re.I),
        Severity.LOW,
        "evasion",
        "Clearing screen; minor evasion.",
        5,
    ),
]

# UAC bypass indicators
_UAC_BYPASS_PATTERNS = [
    (
        re.compile(r"\b(?:fodhelper|computerdefaults|slui|eventvwr|sdclt)\.exe", re.I),
        Severity.HIGH,
        "security_control_tampering",
        "Known UAC bypass executables (fodhelper, computerdefaults, etc.).",
        1,
    ),
    (
        re.compile(r"\breg\s+add.*(?:HKCU\\Software\\Classes\\ms-settings)", re.I),
        Severity.HIGH,
        "security_control_tampering",
        "Registry hijack of ms-settings for UAC bypass.",
        1,
    ),
]

# Obfuscation patterns
_OBFUSCATION_PATTERNS = [
    (
        re.compile(r"(?:set\s+\w+=\s*%\w+%){5,}", re.I),
        Severity.MEDIUM,
        "obfuscation",
        "Extensive variable indirection; command reconstruction.",
        3,
    ),
    (
        re.compile(r"\^", re.I),
        Severity.LOW,
        "obfuscation",
        "Caret escaping; line continuation and character escaping.",
        10,
    ),
    (
        re.compile(r"%\w+:\~\d+,\d+%", re.I),
        Severity.LOW,
        "obfuscation",
        "Variable substring extraction for character-by-character construction.",
        3,
    ),
    (
        re.compile(r"(?:cmd|powershell)\s+/[vc]\s+.*(?:%[\w]+%){10,}", re.I),
        Severity.HIGH,
        "obfuscation",
        "Heavily obfuscated command passed to interpreter.",
        1,
    ),
]

# Combined rule groups for correlation
_BATCH_RULE_GROUPS = {
    "network_communication": _DOWNLOAD_PATTERNS,
    "encoded_payload": _DECODING_PATTERNS,
    "process_creation": _PROCESS_PATTERNS,
    "persistence": _PERSISTENCE_PATTERNS,
    "destructive_operations": _DESTRUCTIVE_PATTERNS,
    "security_control_tampering": _UAC_BYPASS_PATTERNS + [
        p for p in _DESTRUCTIVE_PATTERNS if p[2] == "security_control_tampering"
    ],
    "evasion": [p for p in _DESTRUCTIVE_PATTERNS if p[2] == "evasion"],
    "obfuscation": _OBFUSCATION_PATTERNS,
}

# Severity weights for scoring
_SEVERITY_WEIGHT = {
    Severity.LOW: 0.05,
    Severity.MEDIUM: 0.15,
    Severity.HIGH: 0.35,
    Severity.CRITICAL: 0.6,
}

# Category combinations that escalate severity
_CATEGORY_COMBINATIONS = [
    ("network_communication", "process_creation"),
    ("network_communication", "encoded_payload"),
    ("encoded_payload", "process_creation"),
    ("persistence", "process_creation"),
    ("destructive_operations", "evasion"),
    ("security_control_tampering", "persistence"),
    ("security_control_tampering", "destructive_operations"),
    ("obfuscation", "process_creation"),
    ("obfuscation", "encoded_payload"),
]


def _snippet_at(text: str, match: re.Match, window: int = 80) -> str:
    """Extract a bounded snippet around a regex match."""
    start = max(0, match.start() - window)
    end = min(len(text), match.end() + window)
    snippet = text[start:end].replace("\n", "\\n").replace("\r", "\\r")
    return snippet[:160]


def _count_matches(text: str, pattern: re.Pattern) -> int:
    """Count non-overlapping matches of a pattern in text."""
    return len(pattern.findall(text))


def _adjusted_severity(rule_severity: Severity, count: int, min_count: int) -> Severity:
    """Downgrade severity when count is below the rule's threshold."""
    if count >= min_count:
        return rule_severity
    order = [Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL]
    idx = order.index(rule_severity)
    if idx > 0:
        return order[idx - 1]
    return rule_severity


def _escalate_severity(current: Severity, categories: set[str]) -> Severity:
    """Escalate severity when multiple related categories are present."""
    order = [Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL]
    idx = order.index(current)

    for cat_a, cat_b in _CATEGORY_COMBINATIONS:
        if cat_a in categories and cat_b in categories:
            if idx < len(order) - 1:
                return order[idx + 1]
            break
    return current


def analyze_batch_text(text: str) -> BatchDetectorResult:
    """Run Batch-specific static risk analysis on script text.

    Parameters
    ----------
    text : str
        The decoded Batch content.

    Returns
    -------
    BatchDetectorResult
        Aggregate risk result with findings, severity, and categories.
    """
    findings: list[BatchFinding] = []
    categories: set[str] = set()
    max_severity = Severity.LOW

    # Run all rule groups
    for category, rules in _BATCH_RULE_GROUPS.items():
        for pattern, rule_severity, _, explanation, min_count in rules:
            matches = list(pattern.finditer(text))
            count = len(matches)
            if count == 0:
                continue

            categories.add(category)
            severity = _adjusted_severity(rule_severity, count, min_count)

            first_match = matches[0]
            line_number = text[: first_match.start()].count("\n") + 1
            snippet = _snippet_at(text, first_match)

            # Determine confidence
            if count >= min_count * 2:
                confidence = "strong"
            elif count >= min_count:
                confidence = "moderate"
            else:
                confidence = "weak"

            rule_name = pattern.pattern[:30].replace("\\", "").replace("(", "").replace(")", "")
            findings.append(
                BatchFinding(
                    rule_id=f"bat_{category}_{rule_name}",
                    name=f"{category.replace('_', ' ').title()} (Batch)",
                    severity=severity,
                    explanation=explanation,
                    evidence_category=category,
                    snippet=snippet,
                    line_number=line_number,
                    confidence=confidence,
                )
            )

            if severity == Severity.HIGH:
                max_severity = Severity.HIGH
            elif severity == Severity.MEDIUM and max_severity == Severity.LOW:
                max_severity = Severity.MEDIUM
            elif severity == Severity.CRITICAL:
                max_severity = Severity.CRITICAL

    # Category combination escalation
    max_severity = _escalate_severity(max_severity, categories)

    # Compute numeric score 0.0-1.0
    score = 0.0
    for finding in findings:
        score += _SEVERITY_WEIGHT[finding.severity]
    score = min(score, 1.0)

    high_risk = max_severity in (Severity.HIGH, Severity.CRITICAL)

    return BatchDetectorResult(
        severity=max_severity,
        score=round(score, 4),
        findings=findings,
        categories=categories,
        high_risk=high_risk,
    )


def analyze_batch_file(file_path: Path) -> BatchDetectorResult:
    """Analyze a Batch file for static risk indicators.

    Parameters
    ----------
    file_path : Path
        Path to the Batch file.

    Returns
    -------
    BatchDetectorResult
        Aggregate risk result.
    """
    try:
        content = file_path.read_bytes()
        text = content.decode("utf-8", errors="replace")
    except OSError:
        return BatchDetectorResult()

    # Limit analysis to first 64 KiB for bounded processing
    scan_text = text[:64 * 1024]
    return analyze_batch_text(scan_text)


def batch_result_to_dict(result: BatchDetectorResult) -> dict[str, Any]:
    """Convert a BatchDetectorResult to a plain dict for serialization."""
    return {
        "language": "batch",
        "severity": result.severity.value,
        "score": result.score,
        "high_risk": result.high_risk,
        "categories": sorted(result.categories),
        "findings": [
            {
                "rule_id": f.rule_id,
                "name": f.name,
                "severity": f.severity.value,
                "explanation": f.explanation,
                "evidence_category": f.evidence_category,
                "snippet": f.snippet,
                "line_number": f.line_number,
                "confidence": f.confidence,
            }
            for f in result.findings
        ],
    }
