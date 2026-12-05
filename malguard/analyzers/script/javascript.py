"""
Dedicated JavaScript static malware detection engine.

Provides explainable, language-aware static detection for JavaScript files
(standard JS, Node.js, ES Modules, CommonJS) without executing any sample.

The analyzer uses behavior categories and multi-signal correlation:
1. Encoded Payloads (base64, hex, char codes, URI encoding)
2. Dynamic Execution (eval, Function, indirect eval)
3. Node.js Process Execution (child_process, exec, spawn)
4. Network Communication (fetch, XMLHttpRequest, http/https)
5. Filesystem Modification (fs.writeFile, createWriteStream)
6. Browser-Specific Behavior (DOM injection, script elements)
7. Obfuscation (minification, string reconstruction, escape sequences)
8. Credential Collection (form data, localStorage, cookies)

Severity escalation requires correlated indicators -- single weak indicators
never produce High or Critical on their own.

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
class JSFinding:
    """One explainable JavaScript detection finding."""

    rule_id: str
    name: str
    severity: Severity
    explanation: str
    evidence_category: str
    snippet: str = ""
    line_number: int | None = None
    confidence: str = "moderate"  # weak, moderate, strong


@dataclass
class JSDetectorResult:
    """Aggregate JavaScript detection result."""

    severity: Severity = Severity.LOW
    score: float = 0.0
    findings: list[JSFinding] = None
    categories: set[str] = None
    high_risk: bool = False
    execution_environment: str = "unknown"  # "browser", "node", "mixed", "unknown"

    def __post_init__(self):
        if self.findings is None:
            self.findings = []
        if self.categories is None:
            self.categories = set()


# --------------------------------------------------------------------------
# JavaScript-specific rule definitions
# --------------------------------------------------------------------------

# Encoded payload patterns
_ENCODED_PAYLOAD_PATTERNS = [
    (
        re.compile(r"\batob\s*\(", re.I),
        Severity.MEDIUM,
        "encoded_payload",
        "atob() decodes base64-encoded strings; commonly used to hide payloads.",
        1,
    ),
    (
        re.compile(r"\bBuffer\.from\s*\([^)]*['\"]base64['\"]", re.I),
        Severity.MEDIUM,
        "encoded_payload",
        "Buffer.from(..., 'base64') decodes base64 in Node.js; often used for payload reconstruction, but also legitimate data handling.",
        2,
    ),
    (
        re.compile(r"\bString\.fromCharCode\s*\(", re.I),
        Severity.MEDIUM,
        "encoded_payload",
        "String.fromCharCode reconstructs strings from character codes; used in payload obfuscation.",
        1,
    ),
    (
        re.compile(r"\bString\.fromCodePoint\s*\(", re.I),
        Severity.MEDIUM,
        "encoded_payload",
        "String.fromCodePoint reconstructs strings from Unicode code points.",
        1,
    ),
    (
        re.compile(r"(?:\\x[0-9a-fA-F]{2}){8,}", re.I),
        Severity.MEDIUM,
        "encoded_payload",
        "Long hex escape sequences (\\xNN) indicate encoded payload data.",
        1,
    ),
    (
        re.compile(r"(?:%[0-9a-fA-F]{2}){20,}", re.I),
        Severity.MEDIUM,
        "encoded_payload",
        "Long percent-encoded (URI encoded) strings often hide payloads.",
        1,
    ),
    (
        re.compile(r"(?:\\u[0-9a-fA-F]{4}){8,}", re.I),
        Severity.MEDIUM,
        "encoded_payload",
        "Long Unicode escape sequences indicate encoded content.",
        1,
    ),
    (
        re.compile(r"unescape\s*\(", re.I),
        Severity.LOW,
        "encoded_payload",
        "unescape() decodes percent-encoded strings; legacy but still used.",
        2,
    ),
    (
        re.compile(r"decodeURIComponent\s*\(", re.I),
        Severity.LOW,
        "encoded_payload",
        "decodeURIComponent() decodes URI components.",
        2,
    ),
]

# Dynamic execution patterns
_DYNAMIC_EXECUTION_PATTERNS = [
    (
        re.compile(r"\beval\s*\(", re.I),
        Severity.HIGH,
        "dynamic_execution",
        "eval() executes dynamically constructed JavaScript code; extremely dangerous.",
        1,
    ),
    (
        re.compile(r"\bFunction\s*\(\s*['\"]", re.I),
        Severity.HIGH,
        "dynamic_execution",
        "Function constructor with string argument executes dynamic code.",
        1,
    ),
    (
        re.compile(r"setTimeout\s*\(\s*['\"]", re.I),
        Severity.MEDIUM,
        "dynamic_execution",
        "setTimeout with string argument evaluates code (legacy behavior).",
        1,
    ),
    (
        re.compile(r"setInterval\s*\(\s*['\"]", re.I),
        Severity.MEDIUM,
        "dynamic_execution",
        "setInterval with string argument evaluates code (legacy behavior).",
        1,
    ),
    (
        re.compile(r"execScript\s*\(", re.I),
        Severity.HIGH,
        "dynamic_execution",
        "execScript() executes script in global context (IE legacy).",
        1,
    ),
    (
        re.compile(r"vm\.runIn(?:NewContext|ThisContext)\s*\(", re.I),
        Severity.HIGH,
        "dynamic_execution",
        "vm.runInNewContext/runInThisContext executes code in isolated contexts (Node.js).",
        1,
    ),
    (
        re.compile(r"require\s*\(\s*['\"]vm['\"]", re.I),
        Severity.LOW,
        "dynamic_execution",
        "vm module import enables sandboxed code execution (Node.js).",
        2,
    ),
]

# Node.js process execution patterns
_PROCESS_EXECUTION_PATTERNS = [
    (
        re.compile(r"child_process\b", re.I),
        Severity.HIGH,
        "process_creation",
        "child_process module spawns system processes (Node.js).",
        1,
    ),
    (
        re.compile(r"\b(exec|execSync|spawn|spawnSync|fork)\s*\(", re.I),
        Severity.HIGH,
        "process_creation",
        "Direct process execution methods (exec, spawn, fork).",
        1,
    ),
    (
        re.compile(r"require\s*\(\s*['\"]child_process['\"]", re.I),
        Severity.HIGH,
        "process_creation",
        "child_process import enables process spawning.",
        1,
    ),
    (
        re.compile(r"process\.execPath", re.I),
        Severity.LOW,
        "process_creation",
        "Reference to current executable path; may indicate self-replication.",
        2,
    ),
]

# Network communication patterns
_NETWORK_PATTERNS = [
    (
        re.compile(r"\bfetch\s*\(", re.I),
        Severity.MEDIUM,
        "network_communication",
        "fetch() performs network requests; can download payloads.",
        1,
    ),
    (
        re.compile(r"XMLHttpRequest\b", re.I),
        Severity.MEDIUM,
        "network_communication",
        "XMLHttpRequest performs HTTP requests; common download vector.",
        1,
    ),
    (
        re.compile(r"require\s*\(\s*['\"](?:http|https)['\"]", re.I),
        Severity.MEDIUM,
        "network_communication",
        "http/https module import enables server/client networking (Node.js).",
        2,
    ),
    (
        re.compile(r"WebSocket\s*\(", re.I),
        Severity.LOW,
        "network_communication",
        "WebSocket enables persistent bidirectional communication.",
        2,
    ),
    (
        re.compile(r"axios\s*\(", re.I),
        Severity.LOW,
        "network_communication",
        "axios HTTP client performs requests.",
        2,
    ),
    (
        re.compile(r"require\s*\(\s*['\"]net['\"]", re.I),
        Severity.LOW,
        "network_communication",
        "net module import enables raw TCP communication (Node.js).",
        2,
    ),
]

# Filesystem modification patterns (Node.js)
_FILESYSTEM_PATTERNS = [
    (
        re.compile(r"require\s*\(\s*['\"]fs['\"]", re.I),
        Severity.LOW,
        "file_system_modification",
        "fs module import enables filesystem operations (Node.js).",
        2,
    ),
    (
        re.compile(r"\bfs\.(?:writeFile|writeFileSync|createWriteStream|appendFile|appendFileSync)\s*\(", re.I),
        Severity.MEDIUM,
        "file_system_modification",
        "fs write operations may drop payloads to disk.",
        1,
    ),
    (
        re.compile(r"\bfs\.(?:rename|renameSync|unlink|unlinkSync|rm|rmSync)\s*\(", re.I),
        Severity.LOW,
        "file_system_modification",
        "fs file manipulation operations.",
        2,
    ),
    (
        re.compile(r"\bfs\.(?:chmod|chmodSync|chown|chownSync)\s*\(", re.I),
        Severity.LOW,
        "file_system_modification",
        "fs permission/ownership changes.",
        2,
    ),
]

# Browser-specific patterns
_BROWSER_PATTERNS = [
    (
        re.compile(r"document\.write\s*\(", re.I),
        Severity.MEDIUM,
        "dynamic_execution",
        "document.write() can inject and execute scripts.",
        1,
    ),
    (
        re.compile(r"document\.createElement\s*\(\s*['\"]script['\"]", re.I),
        Severity.MEDIUM,
        "dynamic_execution",
        "Dynamic script element creation enables script injection.",
        1,
    ),
    (
        re.compile(r"\.src\s*=\s*['\"]https?://", re.I),
        Severity.MEDIUM,
        "network_communication",
        "Remote script loading via script.src assignment.",
        1,
    ),
    (
        re.compile(r"innerHTML\s*=\s*.*<script", re.I),
        Severity.HIGH,
        "dynamic_execution",
        "innerHTML assignment with script tags injects executable code.",
        1,
    ),
    (
        re.compile(r"eval\s*\(\s*atob\s*\(", re.I),
        Severity.HIGH,
        "encoded_payload",
        "eval(atob(...)) pattern: base64 decode followed by immediate execution.",
        1,
    ),
    (
        re.compile(r"Function\s*\(\s*atob\s*\(", re.I),
        Severity.HIGH,
        "encoded_payload",
        "Function(atob(...)) pattern: base64 decode with Function constructor.",
        1,
    ),
    (
        re.compile(r"localStorage|sessionStorage", re.I),
        Severity.LOW,
        "persistence",
        "Browser storage may maintain persistence across sessions.",
        3,
    ),
    (
        re.compile(r"document\.cookie", re.I),
        Severity.LOW,
        "credential_access",
        "Cookie access may indicate credential collection.",
        2,
    ),
    (
        re.compile(r"(?:input|form)\.value|FormData", re.I),
        Severity.LOW,
        "credential_access",
        "Form data collection may precede credential exfiltration.",
        2,
    ),
]

# Obfuscation patterns
_OBFUSCATION_PATTERNS = [
    (
        re.compile(r"(?:[\"'][^\"']{200,}[\"']\s*\+\s*[\"'][^\"']{200,}[\"']){3,}", re.I),
        Severity.MEDIUM,
        "obfuscation",
        "Long string concatenation chains reconstruct obfuscated payloads.",
        2,
    ),
    (
        re.compile(r"replace\s*\(\s*/", re.I),
        Severity.LOW,
        "obfuscation",
        "String replace with regex often used in deobfuscation.",
        3,
    ),
    (
        re.compile(r"(?:split|join)\s*\(\s*['\"]", re.I),
        Severity.LOW,
        "obfuscation",
        "split/join chains reconstruct strings character by character.",
        3,
    ),
    (
        re.compile(r"\\x[0-9a-fA-F]{2}", re.I),
        Severity.LOW,
        "obfuscation",
        "Hex escape sequences in strings.",
        5,
    ),
    (
        re.compile(r"\\u[0-9a-fA-F]{4}", re.I),
        Severity.LOW,
        "obfuscation",
        "Unicode escape sequences.",
        5,
    ),
]

# Credential collection patterns
_CREDENTIAL_PATTERNS = [
    (
        re.compile(r"(?:password|passwd|pwd|secret|token|api[_-]?key)\s*[:=]\s*['\"]", re.I),
        Severity.MEDIUM,
        "credential_access",
        "Hardcoded or collected credentials in source.",
        1,
    ),
    (
        re.compile(r"btoa\s*\(", re.I),
        Severity.LOW,
        "credential_access",
        "btoa() encodes data to base64; may prepare credentials for exfiltration.",
        2,
    ),
]

# Minification detection
_MINIFICATION_PATTERNS = [
    (
        re.compile(r"^[^{]{500,}\{", re.M),
        Severity.LOW,
        "obfuscation",
        "Very long line before first brace suggests minification.",
        1,
    ),
    (
        re.compile(r"(?:var|let|const)\s+[a-z]{1,2}\s*=", re.I),
        Severity.LOW,
        "obfuscation",
        "Single-letter variable names throughout suggest minification/obfuscation.",
        5,
    ),
]


# Node.js environment indicators
_NODE_INDICATORS = [
    re.compile(r"require\s*\("),
    re.compile(r"module\.exports"),
    re.compile(r"exports\."),
    re.compile(r"__dirname|__filename"),
    re.compile(r"process\.(?:env|argv|exit|on)"),
    re.compile(r"global\."),
    re.compile(r"Buffer\."),
]

# Browser environment indicators
_BROWSER_INDICATORS = [
    re.compile(r"document\."),
    re.compile(r"window\."),
    re.compile(r"navigator\."),
    re.compile(r"localStorage|sessionStorage"),
    re.compile(r"XMLHttpRequest|fetch\("),
    re.compile(r"addEventListener"),
    re.compile(r"console\.(?:log|error|warn)"),
]


# Combined rule lists for correlation
_JS_RULE_GROUPS = {
    "encoded_payload": _ENCODED_PAYLOAD_PATTERNS,
    "dynamic_execution": _DYNAMIC_EXECUTION_PATTERNS,
    "process_creation": _PROCESS_EXECUTION_PATTERNS,
    "network_communication": _NETWORK_PATTERNS,
    "file_system_modification": _FILESYSTEM_PATTERNS,
    "browser_behavior": _BROWSER_PATTERNS,
    "obfuscation": _OBFUSCATION_PATTERNS,
    "credential_access": _CREDENTIAL_PATTERNS,
}

# Severity weights for scoring
_SEVERITY_WEIGHT = {
    Severity.LOW: 0.05,
    Severity.MEDIUM: 0.15,
    Severity.HIGH: 0.35,
    Severity.CRITICAL: 0.55,
}

# Category combinations that escalate severity
_CATEGORY_COMBINATIONS = [
    ("network_communication", "process_creation"),
    ("network_communication", "dynamic_execution"),
    ("encoded_payload", "dynamic_execution"),
    ("encoded_payload", "process_creation"),
    ("process_creation", "file_system_modification"),
    ("obfuscation", "dynamic_execution"),
    ("obfuscation", "process_creation"),
    ("credential_access", "network_communication"),
    ("browser_behavior", "dynamic_execution"),
]


def _detect_execution_environment(text: str) -> str:
    """Detect likely execution environment from static indicators."""
    node_score = sum(1 for pattern in _NODE_INDICATORS if pattern.search(text))
    browser_score = sum(1 for pattern in _BROWSER_INDICATORS if pattern.search(text))

    if node_score > 0 and browser_score > 0:
        return "mixed"
    elif node_score > browser_score:
        return "node"
    elif browser_score > node_score:
        return "browser"
    return "unknown"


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


def analyze_javascript_text(text: str) -> JSDetectorResult:
    """Run JavaScript-specific static risk analysis on script text.

    Parameters
    ----------
    text : str
        The decoded JavaScript content.

    Returns
    -------
    JSDetectorResult
        Aggregate risk result with findings, severity, and categories.
    """
    execution_env = _detect_execution_environment(text)
    findings: list[JSFinding] = []
    categories: set[str] = set()
    max_severity = Severity.LOW

    # Run all rule groups
    for category, rules in _JS_RULE_GROUPS.items():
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
                JSFinding(
                    rule_id=f"js_{category}_{rule_name}",
                    name=f"{category.replace('_', ' ').title()} (JavaScript)",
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

    return JSDetectorResult(
        severity=max_severity,
        score=round(score, 4),
        findings=findings,
        categories=categories,
        high_risk=high_risk,
        execution_environment=execution_env,
    )


def analyze_javascript_file(file_path: Path) -> JSDetectorResult:
    """Analyze a JavaScript file for static risk indicators.

    Parameters
    ----------
    file_path : Path
        Path to the JavaScript file.

    Returns
    -------
    JSDetectorResult
        Aggregate risk result.
    """
    try:
        content = file_path.read_bytes()
        text = content.decode("utf-8", errors="replace")
    except OSError:
        return JSDetectorResult()

    # Limit analysis to first 64 KiB for bounded processing
    scan_text = text[:64 * 1024]
    return analyze_javascript_text(scan_text)


def js_result_to_dict(result: JSDetectorResult) -> dict[str, Any]:
    """Convert a JSDetectorResult to a plain dict for serialization."""
    return {
        "language": "javascript",
        "execution_environment": result.execution_environment,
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
