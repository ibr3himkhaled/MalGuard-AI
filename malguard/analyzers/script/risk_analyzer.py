"""Multi-signal static script risk analyzer.

Provides explainable, language-aware static detection for all five supported
script families (PowerShell, Python, JavaScript, Batch, VBScript) without
executing any sample.

The analyzer uses behavior categories rather than single-keyword matching:

1. Obfuscation
2. Encoded payloads
3. Dynamic execution
4. Network communication
5. Process creation
6. File-system modification
7. Persistence
8. Credential access
9. Security-control tampering
10. Download-and-execute behavior

Each finding carries a rule identifier, detected language, severity level,
evidence category, and a short explanation. Severity escalation requires
multiple related indicators -- a single weak indicator never produces a
High or Critical verdict on its own.

Everything operates on raw bytes and decoded text only. No sample is ever
executed, imported, handed to an interpreter, or passed to a subprocess.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from malguard.common.types import Severity
from malguard.analyzers.script.javascript import analyze_javascript_file, JSDetectorResult
from malguard.analyzers.script.batch import analyze_batch_file, BatchDetectorResult

#: Severity levels for heuristic findings.
#: Informational = single weak indicator
#: Low = one moderately suspicious indicator
#: Medium = multiple related indicators or one strong indicator
#: High = strong combination of indicators
#: Critical = very strong combination (download + execute + obfuscate + persist)


@dataclass(frozen=True)
class StaticFinding:
    """One explainable static detection finding."""

    rule_id: str
    #: Human-readable rule name.
    name: str
    #: Detected script language.
    language: str
    #: Heuristic severity level.
    severity: Severity
    #: Short explanation of what was found and why it matters.
    explanation: str
    #: Evidence category (one of the 10 behavior categories).
    evidence_category: str
    #: Bounded snippet of the triggering content, or ``""`` when no safe
    #: snippet can be extracted.
    snippet: str = ""
    #: Line number where the indicator was found, or ``None``.
    line_number: int | None = None


@dataclass
class StaticRiskResult:
    """Aggregate static risk result for one script."""

    language: str
    #: Overall heuristic severity level.
    severity: Severity
    #: Numeric score 0.0-1.0 for ranking/comparison only -- not a probability.
    score: float
    #: All individual findings.
    findings: list[StaticFinding] = field(default_factory=list)
    #: Behavior categories detected.
    categories: set[str] = field(default_factory=set)
    #: Whether any finding reaches High or Critical severity.
    high_risk: bool = False


# --------------------------------------------------------------------------
# Language-specific rule definitions
# --------------------------------------------------------------------------

#: PowerShell detection rules. Each rule: (pattern, severity, category,
#: explanation, min_count_for_severity).
#: min_count_for_severity means the rule only reaches its declared severity
#: when the pattern appears at least that many times. Below that, it is
#: downgraded to Low/Informational so a single admin command doesn't
#: produce a high-risk verdict.
_POWERSHELL_RULES: list[tuple[re.Pattern, Severity, str, str, int]] = [
    # Encoded command execution - strong indicator of obfuscated malware
    (
        re.compile(r"(?i)-e(?:nc|ncoded)?c(?:ommand)?\b", re.I),
        Severity.HIGH,
        "encoded_payload",
        "Encoded command execution (-EncodedCommand/-eC) hides payload from static analysis.",
        1,
    ),
    (
        re.compile(r"(?i)frombase64string", re.I),
        Severity.MEDIUM,
        "encoded_payload",
        "Base64 decode ([Convert]::FromBase64String) often used to reconstruct payloads.",
        1,
    ),
    (
        re.compile(r"(?i)\[convert\]::frombase64string", re.I),
        Severity.MEDIUM,
        "encoded_payload",
        "Base64 decode via [Convert]::FromBase64String.",
        1,
    ),
    # Dynamic execution
    (
        re.compile(r"(?i)\biex\b", re.I),
        Severity.HIGH,
        "dynamic_execution",
        "Invoke-Expression (IEX) executes dynamically constructed strings.",
        1,
    ),
    (
        re.compile(r"(?i)invoke-expression", re.I),
        Severity.HIGH,
        "dynamic_execution",
        "Invoke-Expression executes dynamically constructed strings.",
        1,
    ),
    (
        re.compile(r"(?i)invoke-command", re.I),
        Severity.MEDIUM,
        "dynamic_execution",
        "Invoke-Command runs commands on local or remote machines.",
        1,
    ),
    # Process creation
    (
        re.compile(r"(?i)start-process", re.I),
        Severity.MEDIUM,
        "process_creation",
        "Start-Process launches new processes.",
        2,
    ),
    (
        re.compile(r"(?i)new-object\s+(?:-comobject)?\s*(?:wscript\.shell|shell\.application)", re.I),
        Severity.HIGH,
        "process_creation",
        "COM object instantiation (WScript.Shell/Shell.Application) enables process control.",
        1,
    ),
    # Network communication
    (
        re.compile(r"(?i)invoke-webrequest", re.I),
        Severity.MEDIUM,
        "network_communication",
        "Invoke-WebRequest performs network downloads/uploads.",
        1,
    ),
    (
        re.compile(r"(?i)net\.webclient", re.I),
        Severity.MEDIUM,
        "network_communication",
        "System.Net.WebClient is a common download vector.",
        1,
    ),
    # Persistence
    (
        re.compile(r"(?i)(?:hkcu|hklm):", re.I),
        Severity.MEDIUM,
        "persistence",
        "Registry access (HKCU/HKLM) may indicate persistence modification.",
        2,
    ),
    (
        re.compile(r"(?i)set-itemproperty", re.I),
        Severity.MEDIUM,
        "persistence",
        "Set-ItemProperty modifies registry or configuration values.",
        2,
    ),
    (
        re.compile(r"(?i)schtasks|scheduledtask", re.I),
        Severity.MEDIUM,
        "persistence",
        "Scheduled task creation is a common persistence mechanism.",
        2,
    ),
    # Credential access
    (
        re.compile(r"(?i)get-credential", re.I),
        Severity.MEDIUM,
        "credential_access",
        "Get-Credential prompts for or captures credentials.",
        1,
    ),
    (
        re.compile(r"(?i)convertto-securestring", re.I),
        Severity.MEDIUM,
        "credential_access",
        "ConvertTo-SecureString handles credential material.",
        1,
    ),
    # Security control tampering
    (
        re.compile(r"(?i)-executionpolicy\s+(?:bypass|unrestricted)", re.I),
        Severity.HIGH,
        "security_control_tampering",
        "ExecutionPolicy Bypass/Unrestricted disables script signing checks.",
        1,
    ),
    (
        re.compile(r"(?i)amsi", re.I),
        Severity.HIGH,
        "security_control_tampering",
        "AMSI reference suggests anti-malware scanning interface tampering.",
        1,
    ),
    # Obfuscation indicators
    (
        re.compile(r"(?i)-encodedcommand", re.I),
        Severity.HIGH,
        "obfuscation",
        "EncodedCommand obfuscates the command payload.",
        1,
    ),
    (
        re.compile(r"(?i)replace\(", re.I),
        Severity.LOW,
        "obfuscation",
        "String replace chains can reconstruct obfuscated payloads.",
        3,
    ),
]


#: Python detection rules.
_PYTHON_RULES: list[tuple[re.Pattern, Severity, str, str, int]] = [
    (
        re.compile(r"\beval\s*\(", re.I),
        Severity.HIGH,
        "dynamic_execution",
        "eval() executes dynamically constructed Python code.",
        1,
    ),
    (
        re.compile(r"\bexec\s*\(", re.I),
        Severity.HIGH,
        "dynamic_execution",
        "exec() executes dynamically constructed Python code.",
        1,
    ),
    (
        re.compile(r"\bcompile\s*\(", re.I),
        Severity.MEDIUM,
        "dynamic_execution",
        "compile() builds code objects from strings.",
        1,
    ),
    (
        re.compile(r"\bsubprocess\b", re.I),
        Severity.MEDIUM,
        "process_creation",
        "subprocess module spawns new processes.",
        1,
    ),
    (
        re.compile(r"\bos\.system\s*\(", re.I),
        Severity.HIGH,
        "process_creation",
        "os.system() executes shell commands.",
        1,
    ),
    (
        re.compile(r"\b__import__\s*\(", re.I),
        Severity.MEDIUM,
        "dynamic_execution",
        "__import__() performs dynamic imports.",
        2,
    ),
    (
        re.compile(r"\bimport\s+(?:marshal|pickle)\b", re.I),
        Severity.MEDIUM,
        "encoded_payload",
        "marshal/pickle can deserialize untrusted payloads.",
        1,
    ),
    (
        re.compile(r"\b(base64|binascii)\b", re.I),
        Severity.LOW,
        "encoded_payload",
        "base64/binascii import may decode payloads.",
        2,
    ),
    (
        re.compile(r"\b(socket|urllib|requests)\b", re.I),
        Severity.LOW,
        "network_communication",
        "Network library import may perform downloads.",
        2,
    ),
    (
        re.compile(r"\b(open\s*\(.*['\"]w['\"])", re.I),
        Severity.LOW,
        "file_system_modification",
        "File write operation may drop payloads.",
        2,
    ),
]


#: JavaScript detection rules.
_JAVASCRIPT_RULES: list[tuple[re.Pattern, Severity, str, str, int]] = [
    (
        re.compile(r"\beval\s*\(", re.I),
        Severity.HIGH,
        "dynamic_execution",
        "eval() executes dynamically constructed JavaScript.",
        1,
    ),
    (
        re.compile(r"\bFunction\s*\(\s*['\"]", re.I),
        Severity.HIGH,
        "dynamic_execution",
        "Function constructor executes dynamically constructed code.",
        1,
    ),
    (
        re.compile(r"\batob\s*\(", re.I),
        Severity.MEDIUM,
        "encoded_payload",
        "atob() decodes base64-encoded payloads.",
        1,
    ),
    (
        re.compile(r"\bchild_process\b", re.I),
        Severity.HIGH,
        "process_creation",
        "child_process module spawns system processes (Node.js).",
        1,
    ),
    (
        re.compile(r"\brequire\s*\(\s*['\"]", re.I),
        Severity.LOW,
        "dynamic_execution",
        "require() loads modules dynamically.",
        3,
    ),
    (
        re.compile(r"\bXMLHttpRequest\b|\bfetch\s*\(", re.I),
        Severity.MEDIUM,
        "network_communication",
        "Network request performs downloads/uploads.",
        1,
    ),
    (
        re.compile(r"\bdocument\.(?:write|createElement)", re.I),
        Severity.MEDIUM,
        "dynamic_execution",
        "DOM injection may execute injected scripts.",
        2,
    ),
    (
        re.compile(r"\b(localStorage|sessionStorage)\b", re.I),
        Severity.LOW,
        "persistence",
        "Browser storage may maintain persistence.",
        2,
    ),
]


#: Batch detection rules.
_BATCH_RULES: list[tuple[re.Pattern, Severity, str, str, int]] = [
    (
        re.compile(r"\bpowershell\b", re.I),
        Severity.HIGH,
        "process_creation",
        "Batch invokes PowerShell -- common download-and-execute chain.",
        1,
    ),
    (
        re.compile(r"\bcertutil\s+-decode", re.I),
        Severity.HIGH,
        "encoded_payload",
        "certutil -decode decodes base64 payloads to disk.",
        1,
    ),
    (
        re.compile(r"\bbitsadmin\b", re.I),
        Severity.HIGH,
        "network_communication",
        "bitsadmin performs background downloads.",
        1,
    ),
    (
        re.compile(r"\breg\s+add\b", re.I),
        Severity.HIGH,
        "persistence",
        "reg add modifies the Windows registry (persistence).",
        1,
    ),
    (
        re.compile(r"\bschtasks\b", re.I),
        Severity.HIGH,
        "persistence",
        "schtasks creates scheduled tasks (persistence).",
        1,
    ),
    (
        re.compile(r"\b(curl|wget)\b", re.I),
        Severity.MEDIUM,
        "network_communication",
        "Download tool invocation may fetch payloads.",
        1,
    ),
]


#: VBScript detection rules.
_VBSCRIPT_RULES: list[tuple[re.Pattern, Severity, str, str, int]] = [
    # Legitimate Windows automation APIs - individual occurrences are LOW severity
    # HIGH/CRITICAL only through category combination escalation
    # Higher min_count to prevent false positives in legitimate admin scripts
    (
        re.compile(r"\bcreateobject\s*\(\s*['\"]wscript\.shell['\"]", re.I),
        Severity.LOW,
        "process_creation",
        "WScript.Shell enables process execution and persistence. Legitimate in automation.",
        3,
    ),
    (
        re.compile(r"\bcreateobject\s*\(\s*['\"]shell\.application['\"]", re.I),
        Severity.LOW,
        "process_creation",
        "Shell.Application enables process control and shortcuts. Legitimate in automation.",
        3,
    ),
    (
        re.compile(r"\bcreateobject\s*\(\s*['\"]adodb\.stream['\"]", re.I),
        Severity.LOW,
        "file_system_modification",
        "ADODB.Stream can write binary payloads to disk. Legitimate in data processing.",
        3,
    ),
    (
        re.compile(r"\b(?:winhttprequest|xmlhttp)\b", re.I),
        Severity.LOW,
        "network_communication",
        "HTTP request performs downloads/uploads. Legitimate in web automation.",
        3,
    ),
    (
        re.compile(r"\b(?:wscript\.shell|shell|oshell|objshell|wshshell)\.(?:run|exec)\s*(?:\(|\s)", re.I),
        Severity.LOW,
        "process_creation",
        "Shell.Run/Shell.Exec launches processes. Legitimate in automation.",
        3,
    ),
    (
        re.compile(r"\bcreateobject\s*\(\s*['\"]scripting\.filesystemobject['\"]", re.I),
        Severity.LOW,
        "file_system_modification",
        "FileSystemObject for file operations. Legitimate in file management.",
        3,
    ),
    (
        re.compile(r"\bcreateobject\s*\(\s*['\"]scripting\.dictionary['\"]", re.I),
        Severity.LOW,
        "file_system_modification",
        "Scripting.Dictionary for data structures. Legitimate.",
        4,
    ),
    (
        re.compile(r"\bcreateobject\s*\(\s*['\"]wscript\.network['\"]", re.I),
        Severity.LOW,
        "network_communication",
        "WScript.Network for network drive mapping. Legitimate in admin scripts.",
        4,
    ),
    # Genuinely suspicious patterns - remain HIGH severity
    (
        re.compile(r"\b(?:regread|regwrite)\b", re.I),
        Severity.MEDIUM,
        "persistence",
        "Registry read/write may indicate persistence modification.",
        1,
    ),
    (
        re.compile(r"\b(?:eval|execute)\s*(?:\(|[\s\"'])", re.I),
        Severity.MEDIUM,
        "dynamic_execution",
        "Eval/Execute executes dynamically constructed code. Suspicious when combined with other indicators.",
        1,
    ),
    (
        re.compile(r"\bgetobject\s*\(", re.I),
        Severity.MEDIUM,
        "process_creation",
        "GetObject can access running objects. Suspicious in automation context.",
        2,
    ),
    # Obfuscation indicators
    (
        re.compile(r"chr\s*\(", re.I),
        Severity.LOW,
        "obfuscation",
        "Chr() used for character-by-character string reconstruction.",
        2,
    ),
    (
        re.compile(r"chrw\s*\(", re.I),
        Severity.LOW,
        "obfuscation",
        "ChrW() used for Unicode character reconstruction.",
        2,
    ),
]


#: Language -> rules mapping.
_LANGUAGE_RULES: dict[str, list[tuple[re.Pattern, Severity, str, str, int]]] = {
    "powershell": _POWERSHELL_RULES,
    "python": _PYTHON_RULES,
    "javascript": _JAVASCRIPT_RULES,
    "batch": _BATCH_RULES,
    "vbscript": _VBSCRIPT_RULES,
}

#: Language aliases for detection.
_LANGUAGE_ALIASES: dict[str, str] = {
    "powershell": "powershell",
    "python": "python",
    "javascript": "javascript",
    "batch": "batch",
    "vbscript": "vbscript",
    "shell": "batch",  # shell scripts are closest to batch for detection
}

#: Severity numeric weights for scoring.
_SEVERITY_WEIGHT: dict[Severity, float] = {
    Severity.LOW: 0.1,
    Severity.MEDIUM: 0.25,
    Severity.HIGH: 0.5,
}

#: Category escalation thresholds.
#: A category reaches High/Critical when multiple related indicators are present.
#: Pairs of categories that together indicate strong malicious behavior.
_CATEGORY_COMBINATIONS: list[tuple[str, str]] = [
    # download + execute
    ("network_communication", "process_creation"),
    ("network_communication", "dynamic_execution"),
    # decode + execute
    ("encoded_payload", "dynamic_execution"),
    ("encoded_payload", "process_creation"),
    # persistence + process
    ("persistence", "process_creation"),
    # obfuscation + execute
    ("obfuscation", "dynamic_execution"),
    ("obfuscation", "process_creation"),
    # credential + network
    ("credential_access", "network_communication"),
]


def _snippet_at(text: str, match: re.Match, window: int = 60) -> str:
    """Extract a bounded snippet around a regex match."""
    start = max(0, match.start() - window)
    end = min(len(text), match.end() + window)
    snippet = text[start:end].replace("\n", "\\n").replace("\r", "\\r")
    return snippet[:120]


def _count_matches(text: str, pattern: re.Pattern) -> int:
    """Count non-overlapping matches of a pattern in text."""
    return len(pattern.findall(text))


def _adjusted_severity(
    rule_severity: Severity, count: int, min_count: int
) -> Severity:
    """Downgrade severity when count is below the rule's threshold."""
    if count >= min_count:
        return rule_severity
    # Downgrade by one level
    order = [
        Severity.LOW,
        Severity.MEDIUM,
        Severity.HIGH,
        Severity.CRITICAL,
    ]
    idx = order.index(rule_severity)
    if idx > 0:
        return order[idx - 1]
    return rule_severity


def _escalate_severity(
    current: Severity, categories: set[str]
) -> Severity:
    """Escalate severity when multiple related categories are present.

    Single-category findings should not reach HIGH unless they are very strong
    indicators (like -EncodedCommand or IEX). Multi-category combinations
    indicate coordinated malicious behavior.
    """
    order = [Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL]
    idx = order.index(current)

    # Count how many category combinations are present
    combo_count = 0
    for cat_a, cat_b in _CATEGORY_COMBINATIONS:
        if cat_a in categories and cat_b in categories:
            combo_count += 1

    # Escalate by the number of combinations (capped at max severity)
    for _ in range(combo_count):
        if idx < len(order) - 1:
            idx += 1
        else:
            break

    return order[idx]


def analyze_script_language(
    text: str, language: str
) -> StaticRiskResult:
    """Run language-specific static risk analysis on script text.

    Parameters
    ----------
    text : str
        The decoded script content.
    language : str
        The detected language (powershell, python, javascript, batch, vbscript).

    Returns
    -------
    StaticRiskResult
        Aggregate risk result with findings, severity, and categories.
    """
    language_key = _LANGUAGE_ALIASES.get(language, language)
    rules = _LANGUAGE_RULES.get(language_key, [])

    findings: list[StaticFinding] = []
    categories: set[str] = set()
    max_severity = Severity.LOW

    for pattern, rule_severity, category, explanation, min_count in rules:
        matches = list(pattern.finditer(text))
        count = len(matches)
        if count == 0:
            continue

        # Skip findings where count is below the rule's minimum threshold
        if count < min_count:
            continue

        categories.add(category)
        severity = _adjusted_severity(rule_severity, count, min_count)

        # Record the first match as the representative finding
        first_match = matches[0]
        line_number = text[: first_match.start()].count("\n") + 1
        snippet = _snippet_at(text, first_match)

        findings.append(
            StaticFinding(
                rule_id=f"{language_key}_{category}_{pattern.pattern[:20]}",
                name=f"{category.replace('_', ' ').title()} ({language_key})",
                language=language_key,
                severity=severity,
                explanation=explanation,
                evidence_category=category,
                snippet=snippet,
                line_number=line_number,
            )
        )

        if severity == Severity.HIGH:
            max_severity = Severity.HIGH
        elif severity == Severity.MEDIUM and max_severity == Severity.LOW:
            max_severity = Severity.MEDIUM

    # Category combination escalation: download + execute, decode + execute, etc.
    max_severity = _escalate_severity(max_severity, categories)

    # Compute numeric score 0.0-1.0
    score = 0.0
    for finding in findings:
        score += _SEVERITY_WEIGHT[finding.severity]
    score = min(score, 1.0)

    high_risk = max_severity in (Severity.HIGH, Severity.CRITICAL)

    return StaticRiskResult(
        language=language_key,
        severity=max_severity,
        score=round(score, 4),
        findings=findings,
        categories=categories,
        high_risk=high_risk,
    )


def analyze_script_file(
    file_path: Path, language: str
) -> StaticRiskResult:
    """Analyze a script file for static risk indicators.

    Parameters
    ----------
    file_path : Path
        Path to the script file.
    language : str
        The detected language (powershell, python, javascript, batch, vbscript).

    Returns
    -------
    StaticRiskResult
        Aggregate risk result.
    """
    # Route to dedicated analyzers for JavaScript and Batch
    language_key = _LANGUAGE_ALIASES.get(language, language)
    if language_key == "javascript":
        js_result = analyze_javascript_file(file_path)
        return StaticRiskResult(
            language=js_result.execution_environment or "javascript",
            severity=js_result.severity,
            score=js_result.score,
            findings=[
                StaticFinding(
                    rule_id=f.rule_id,
                    name=f.name,
                    language="javascript",
                    severity=f.severity,
                    explanation=f.explanation,
                    evidence_category=f.evidence_category,
                    snippet=f.snippet,
                    line_number=f.line_number,
                )
                for f in js_result.findings
            ],
            categories=js_result.categories,
            high_risk=js_result.high_risk,
        )
    elif language_key == "batch":
        bat_result = analyze_batch_file(file_path)
        return StaticRiskResult(
            language="batch",
            severity=bat_result.severity,
            score=bat_result.score,
            findings=[
                StaticFinding(
                    rule_id=f.rule_id,
                    name=f.name,
                    language="batch",
                    severity=f.severity,
                    explanation=f.explanation,
                    evidence_category=f.evidence_category,
                    snippet=f.snippet,
                    line_number=f.line_number,
                )
                for f in bat_result.findings
            ],
            categories=bat_result.categories,
            high_risk=bat_result.high_risk,
        )

    # Fall back to generic analyzer for other languages
    try:
        content = file_path.read_bytes()
        text = content.decode("utf-8", errors="replace")
    except OSError:
        return StaticRiskResult(
            language=language,
            severity=Severity.LOW,
            score=0.0,
        )

    # Limit analysis to first 64 KiB for bounded processing
    scan_text = text[:64 * 1024]
    return analyze_script_language(scan_text, language)


def static_result_to_dict(result: StaticRiskResult) -> dict[str, Any]:
    """Convert a StaticRiskResult to a plain dict for serialization."""
    return {
        "language": result.language,
        "severity": result.severity.value,
        "score": result.score,
        "high_risk": result.high_risk,
        "categories": sorted(result.categories),
        "findings": [
            {
                "rule_id": f.rule_id,
                "name": f.name,
                "language": f.language,
                "severity": f.severity.value,
                "explanation": f.explanation,
                "evidence_category": f.evidence_category,
                "snippet": f.snippet,
                "line_number": f.line_number,
            }
            for f in result.findings
        ],
    }
