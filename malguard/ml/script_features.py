"""Static feature extraction and script-type detection for script files.

Everything here operates on **raw bytes and decoded text only**. No sample is
ever executed, imported, handed to an interpreter, or passed to a subprocess:
there is no ``subprocess``, ``os.system``, ``exec``, ``eval``, ``compile`` or
``__import__`` in this module, and :func:`extract_script_features` is a pure
function of ``(bytes, filename)`` so the same file always yields the same
vector.

Type detection (:func:`detect_script_type`) is content-first and extension-last.
The extension contributes a small amount of evidence and can never win on its
own, because a file called ``setup.ps1`` that is actually a shell script should
be reported as a shell script -- the dataset's own naming is reported separately
so the two can be compared rather than assumed to agree.
"""

from __future__ import annotations

import hashlib
import math
import re
from typing import Sequence

from malguard.analyzers.script.features import DANGEROUS_POWERSHELL_CMDLETS
from malguard.ml.script_schema import FEATURE_NAMES

#: Text past this size still contributes its true byte size, but no content
#: measurement: pattern scans, entropy, character statistics and ratios are
#: computed over the deterministic first ``SCAN_LIMIT_BYTES`` window. This is a
#: hard bounded-cost guarantee -- a 48 MB sample costs no more to extract than a
#: 512 KiB one -- and it is a deterministic function of the input, so extraction
#: stays reproducible.
#:
#: The cap is part of the anti-pathology defence, not just a budget. The
#: first full-corpus extraction stalled for 25+ minutes on a single ~2 MiB
#: benign sample: quoted text with no closing quote made the ``+`` concatenation
#: scan backtrack quadratically. Both the regex (now bounded) and this cap were
#: tightened; 512 KiB keeps every pattern scan a few milliseconds on that input.
SCAN_LIMIT_BYTES = 512 * 1024

# --------------------------------------------------------------------------
# Patterns
# --------------------------------------------------------------------------

#: One pass over the text. Alternation order is load-bearing: comments and
#: strings are matched *before* the generic token rules so that a ``#`` inside a
#: string is a string, not the start of a comment.
_TOKEN_RE = re.compile(
    r"(?P<blockcomment><#(?:[^#]|#(?!>))*#>)"
    r"|(?P<linecomment>\#[^\n]*|(?<=\s)//[^\n]*)"
    r"|(?P<dstring>\"(?:[^\"`\n]|`.)*\")"
    r"|(?P<sstring>'(?:[^'\n]|'')*')"
    r"|(?P<number>\b\d+(?:\.\d+)?\b)"
    r"|(?P<ident>[A-Za-z_][A-Za-z0-9_]*)"
)

_BASE64_RE = re.compile(r"[A-Za-z0-9+/]{40,}={0,2}")
_HEX_RE = re.compile(r"(?i)(?:[0-9a-f]{2}){16,}")
_URL_RE = re.compile(r"(?i)\bhttps?://[^\s\"'<>\)\]]+")
_IP_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}"
                    r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b")
_SHELL_CMDLET_RE = re.compile(r"\b[A-Za-z]{2,}-[A-Za-z]{2,}\b")

#: Counted as escape characters: PowerShell's is the backtick, and backslash is
#: used heavily in the obfuscated payloads that also carry base64/hex blobs.
_ESCAPE_RE = re.compile(r"`[^`\n]|\\[\\'\"nrt0]|\\u[0-9a-fA-F]{4}")

_CHAR_CODE_RES: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?i)\[char\]"),
    re.compile(r"(?i)fromcharcode"),
    re.compile(r"(?i)(?<![\w.])char\s*\("),
    re.compile(r"(?i)\[byte\[\]\]"),
    re.compile(r"(?i)\(new-object\s+text\.encoding\)"),
)

#: Covers ``X + Y`` string concatenation. Two things make this linear rather
#: than quadratic on adversarial text: the quoted/identifier alternatives are
#: length capped, and a look-behind ``(?<![A-Za-z0-9_])`` means starts inside a
#: long identifier (or anywhere in the middle of a quoted run) are refused in
#: constant time instead of re-scanning the tail at every position. The old
#: unbounded pattern measured 4x input -> 16x time and extrapolated to hours on
#: one 2 MiB corpus sample; this version is linear on the same input. A literal
#: longer than 1 KiB (or an identifier longer than 128 chars) is not counted as
#: a concatenation operand; that is a documented, deterministic edge.
_CONCAT_RE = re.compile(
    r"(?<![A-Za-z0-9_])"
    r"(?:\"[^\"]{0,1024}\"|'[^']{0,1024}'|[A-Za-z_][A-Za-z0-9_]{0,128}|\$|\))\s*\+\s*"
    r"(?:\"|'|\$|[A-Za-z_])"
)
_REPLACE_RE = re.compile(r"(?i)\.replace\s*\(|(?<![\w-])-replace\b")
_FORMAT_RE = re.compile(r"(?i)(?<![\w-])-f(?![\w-])|\.format\s*\(")

#: PowerShell static indicators. Every one is a lexical count: nothing is
#: resolved, invoked or deobfuscated.
_PS_INDICATORS: dict[str, tuple[re.Pattern[str], ...]] = {
    "ps_invoke_expression_count": (
        re.compile(r"(?i)(?<![\w-])invoke-expression\b"),
        re.compile(r"(?i)(?<![\w.])iex\b"),
    ),
    "ps_encoded_command_count": (
        re.compile(r"(?i)(?<![\w-])-encodedcommand\b"),
        re.compile(r"(?i)(?<![\w-])-(?:enc|ec)\b"),
        re.compile(r"(?i)-encodedpayload"),
    ),
    "ps_download_count": (
        re.compile(r"(?i)(?<![\w-])invoke-webrequest\b"),
        re.compile(r"(?i)(?<![\w-])invoke-restmethod\b"),
        re.compile(r"(?i)download(?:file|string|data)\b"),
        re.compile(r"(?i)net\.webclient"),
        re.compile(r"(?i)start-bitstransfer\b"),
        re.compile(r"(?i)certutil(?:\.exe)?[^\n]*-urlcache"),
    ),
    "ps_process_exec_count": (
        re.compile(r"(?i)(?<![\w-])start-process\b"),
        re.compile(r"(?i)(?<![\w-])invoke-command\b"),
        re.compile(r"(?i)(?<![\w-])start-job\b"),
        re.compile(r"(?i)\bpowershell(?:\.exe)?\b"),
        re.compile(r"(?i)\bcmd(?:\.exe)?\b(?![\w-])"),
        re.compile(r"(?i)\b(?:rundll32|regsvr32|mshta|wscript|cscript|msiexec)\b"),
    ),
    "ps_registry_count": (
        re.compile(r"(?i)\bhklm:"),
        re.compile(r"(?i)\bhkcu:"),
        re.compile(r"(?i)registry::"),
        re.compile(r"(?i)\breg(?:\.exe)?\s+(?:add|query|delete|export|import)\b"),
        re.compile(r"(?i)(?<![\w-])set-itemproperty\b"),
    ),
    "ps_credential_count": (
        re.compile(r"(?i)(?<![\w-])get-credential\b"),
        re.compile(r"(?i)convert(?:to|from)-securestring\b"),
        re.compile(r"(?i)pscredential"),
        re.compile(r"(?i)\b(?:export|import)-clixml\b"),
    ),
    "ps_amsi_count": (
        re.compile(r"(?i)amsi"),
        re.compile(r"(?i)amsinitfailed"),
        re.compile(r"(?i)amsiutils"),
        re.compile(r"(?i)libamsi"),
    ),
    "ps_hidden_window_count": (
        re.compile(r"(?i)(?<![\w-])-windowstyle\b"),
        re.compile(r"(?i)windowstyle\s+hidden"),
        re.compile(r"(?i)(?<![\w-])-w\s+hidden\b"),
        re.compile(r"(?i)\bshowwindow\b"),
    ),
    "ps_add_type_count": (
        re.compile(r"(?i)(?<![\w-])add-type\b"),
        re.compile(r"(?i)reflection\.assembly"),
        re.compile(r"(?i)system\.runtime\.interopservices"),
    ),
    "ps_bypass_count": (
        re.compile(r"(?i)executionpolicy"),
        re.compile(r"(?i)(?<![\w-])-(?:ep|ex)\s+(?:bypass|unrestricted)\b"),
        re.compile(r"(?i)(?<![\w-])-noprofile\b"),
        re.compile(r"(?i)(?<![\w-])-nop\b"),
    ),
    "ps_from_base64_count": (
        re.compile(r"(?i)frombase64string"),
        re.compile(r"(?i)tobase64string"),
    ),
    "ps_error_silence_count": (
        re.compile(r"(?i)silentlycontinue"),
        re.compile(r"2>\s*\$null"),
        re.compile(r"(?i)(?<![\w-])-erroraction\b"),
        re.compile(r"\|\s*out-null"),
    ),
    "ps_wmi_count": (
        re.compile(r"(?i)(?<![\w-])get-wmiobject\b"),
        re.compile(r"(?i)(?<![\w-])get-ciminstance\b"),
        re.compile(r"(?i)(?<![\w-])invoke-wmimethod\b"),
        re.compile(r"(?i)\bwin32_(?:process|service|operatingsystem)\b"),
    ),
    "ps_com_count": (
        re.compile(r"(?i)(?<![\w-])new-object\b[^\n]*-comobject"),
        re.compile(r"(?i)comobject"),
        re.compile(r"(?i)\b(?:wscript\.shell|shell\.application|schedule\.service|"
                   r"adodb\.stream)\b"),
    ),
}

#: Aggregate dangers. Imported rather than copied: a second, slightly different
#: list of dangerous cmdlets inside the ML path would drift from the one the
#: heuristic analyzer actually uses, and then "the model agrees with the
#: analyzer" would stop being true while still looking true. Read-only -- the
#: analyzer module is not modified by this sprint.
_DANGEROUS_CMDLETS: frozenset[str] = frozenset(DANGEROUS_POWERSHELL_CMDLETS)

# --------------------------------------------------------------------------
# Type detection
# --------------------------------------------------------------------------

#: Marker sets per candidate type. Detection is "how many of this language's
#: markers appear", which is deliberately weak per marker but strong in
#: aggregate, and needs no execution to decide.
_TYPE_MARKERS: dict[str, tuple[re.Pattern[str], ...]] = {
    "powershell": (
        re.compile(r"\$[A-Za-z_][\w:]*"),
        re.compile(r"(?i)\bparam\s*\("),
        re.compile(r"(?i)\[CmdletBinding"),
        re.compile(r"(?i)(?<![\w-])[A-Z][a-z]+-[A-Z][a-z]+\b"),
        re.compile(r"(?i)\bWrite-Host\b"),
        re.compile(r"(?i)\bNew-Object\b"),
        re.compile(r"(?i)-ExecutionPolicy\b"),
        re.compile(r"(?i)\bInvoke-Expression\b"),
        re.compile(r"(?i)\b#requires\b"),
        re.compile(r"(?i)\bGet-ChildItem\b"),
        re.compile(r"(?i)\bforeach\b\s*\([^)]*\)\s*\{"),
        re.compile(r"(?i)\.ps1\b"),
        re.compile(r"(?i)-EncodedCommand\b"),
        re.compile(r"(?i)-eC\b"),
        re.compile(r"(?i)-ENCOD\b"),
        re.compile(r"(?i)\bpowershell(?:\.exe)?\b"),
        re.compile(r"(?i)\b(?:get|set|new|remove|start|stop|restart|suspend|resume|enable|disable|invoke|test|select|where|sort|group|compare|convert|export|import|out|write|read|clear|copy|rename|move|push|pop|resize|show|show|trace|wait|write)-[a-z]+\b"),
        re.compile(r"(?i)\bFromBase64String\b"),
        re.compile(r"(?i)\bhk(?:lm|cu):"),
        re.compile(r"(?i)\bStart-Process\b"),
    ),
    "python": (
        re.compile(r"(?m)^\s*def\s+\w+\s*\("),
        re.compile(r"(?m)^\s*import\s+\w+"),
        re.compile(r"(?m)^\s*from\s+[\w.]+\s+import\b"),
        re.compile(r"(?m)^\s*elif\s+"),
        re.compile(r"\b__name__\s*=="),
        re.compile(r"\bself\.\w+"),
        re.compile(r"(?m)^\s*class\s+\w+\s*[(:]"),
        re.compile(r"(?i)\bpython[0-9.]*\b"),
        re.compile(r"\btry\s*:\s*\n\s*\w[^\n]*\n\s*except\b"),
    ),
    "batch": (
        re.compile(r"(?im)^\s*@echo\s+off\b"),
        re.compile(r"(?i)%[A-Za-z_][\w]*%"),
        re.compile(r"(?im)^\s*goto\s+\w+"),
        re.compile(r"(?im)^:[A-Za-z_]\w*"),
        re.compile(r"(?i)\bset\s+/[ap] "),
        re.compile(r"(?im)^\s*if\s+(?:exist|defined|errorlevel)\b"),
        re.compile(r"(?i)\bcall\s+%"),
        re.compile(r"(?i)\bstart\s+\"[^\"]*\"\s+\S"),
        re.compile(r"\bcertutil\s+-"),
        re.compile(r"\bbitsadmin\b"),
        re.compile(r"\bschtasks\b"),
        re.compile(r"\breg\s+add\b"),
        re.compile(r"\bpowershell\s+(?:-c|-command|-e)"),
    ),
    "javascript": (
        re.compile(r"(?m)^\s*(?:var|let|const)\s+\w+\s*="),
        re.compile(r"=>\s*\{"),
        re.compile(r"\brequire\s*\(\s*['\"]"),
        re.compile(r"\bmodule\.exports\b"),
        re.compile(r"\bconsole\.log\b"),
        re.compile(r"\bfunction\s+\w+\s*\("),
        re.compile(r"\bdocument\.\w+"),
        re.compile(r"\bwindow\.onload\b"),
        re.compile(r"(?m);\s*$"),
        re.compile(r"\bfetch\s*\("),
        re.compile(r"\bXMLHttpRequest\b"),
        re.compile(r"\batob\s*\("),
        re.compile(r"\bString\.fromCharCode\s*\("),
        re.compile(r"\bchild_process\b"),
        re.compile(r"require\s*\(\s*['\"]fs['\"]"),
        re.compile(r"require\s*\(\s*['\"]http['\"]"),
        re.compile(r"require\s*\(\s*['\"]https['\"]"),
        re.compile(r"require\s*\(\s*['\"]vm['\"]"),
        # ES Module markers
        re.compile(r"(?m)^\s*import\s+\w+\s+from\s+['\"]"),
        re.compile(r"(?m)^\s*export\s+(?:default\s+)?\w+"),
        re.compile(r"\bimport\.meta\b"),
    ),
    "shell": (
        re.compile(r"(?m)^#!\s*(?:/bin/|/usr/bin/env\s+)(?:ba|z|da|k)?sh\b"),
        re.compile(r"(?m)^\s*(?:if|while|for)\s+\[\[?\s"),
        re.compile(r"(?m)^\s*(?:fi|done|esac)\s*$"),
        re.compile(r"(?m)^\s*\w+\s*\(\)\s*\{"),
        re.compile(r"\bexport\s+[A-Za-z_]\w*="),
        re.compile(r"(?m)^\s*while\s+.*;\s*do\s*$"),
        re.compile(r"(?m)^\s*case\s+.*\s+in\s*$"),
        re.compile(r"(?m)^\s*(?:echo|printf)\s+[\"']?\$[\{\(]"),
        re.compile(r"\$\((?:\s*\w+[\s|&)]|\s*[A-Za-z_]\w*=)"),
        re.compile(r"(?m)^\s*readonly\s+\w+="),
        re.compile(r"\btrap\s+\w+\s*;"),
        re.compile(r"(?m)^\s*alias\s+\w+="),
    ),
}

# P3 (2026-11-17) bookkeeping fix: the two ``vbscript`` entries that used to
# follow this dict were a duplicate dictionary key -- the second literal
# silently overwrote the first at module load, so the effective marker set
# was whichever block happened to be last. The two lists are now merged
# (deduplicated) below. This key is not consumed by ``extract_script_features``
# (there is no ``detect_vbscript_score`` feature), so model feature vectors
# are unaffected.
_VBSCRIPT_MARKER_PATTERNS = [
    r"\bCreateObject\s*\(",
    r"\bGetObject\s*\(",
    r"\bWScript\s*\.",
    r"\bWScript\.Shell\b",
    r"\bADODB\.Stream\b",
    r"\bWinHttpRequest\b",
    r"\bWinHttp\b",
    r"\bXMLHTTP\b",
    r"\bxmlhttp\b",
    r"\b(?:RegRead|RegWrite|regread|regwrite)\b",
    r"\b(?:Eval|Execute|eval|execute)\s*\(",
    r"\bfileystemobject\b",
    r"\bFileSystemObject\b",
    r"\bdim\s+\w+\b",
    r"\bset\s+\w+\s*=",
    r"\bOn\s+Error\s+Resume\s+Next\b",
    r"\bon\s+error\s+resume\s+next\b",
    r"\bOption\s+Explicit\b",
    r"\boption\s+explicit\b",
]
_seen: set[str] = set()
_vbscript_markers: list[re.Pattern[str]] = []
for _pattern in _VBSCRIPT_MARKER_PATTERNS:
    _key = _pattern.lower().replace(" ", "")
    if _key not in _seen:
        _seen.add(_key)
        _vbscript_markers.append(re.compile(_pattern, re.I))
_TYPE_MARKERS["vbscript"] = tuple(_vbscript_markers)
del _seen, _vbscript_markers, _pattern, _key, _VBSCRIPT_MARKER_PATTERNS

#: How much an extension may move the score. Content is the signal; the name is
#: a hint, so it can only contribute rather than decide.
_EXT_HINT: dict[str, str] = {
    ".ps1": "powershell",
    ".psm1": "powershell",
    ".psd1": "powershell",
    ".py": "python",
    ".pyw": "python",
    ".bat": "batch",
    ".cmd": "batch",
    ".js": "javascript",
    ".jse": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".sh": "shell",
    ".bash": "shell",
    ".zsh": "shell",
    ".vbs": "vbscript",
    ".vbe": "vbscript",
}


#: Microsoft Script Encoder header. The body of an encoded script is
#: ciphertext, so no language marker can match it. The header is the content
#: evidence that a script exists; the encoder's own extension names the
#: language it was written in.
_ENCODED_SCRIPT_PREFIX = "#@~^"

#: WSF jobs declare the engine they host.
_WSF_LANGUAGE_RE = re.compile(
    r"language\s*=\s*[\"']\s*(jscript|javascript|vbscript|vbs)\s*[\"']", re.I
)

#: JScript / Windows Script Host idioms. Classifier-only: consulted by
#: :func:`detect_script_type` and never by :func:`extract_script_features`, so
#: the frozen model's feature values cannot drift. Without them a JScript file
#: is claimed by the vbscript marker set, which matches ``WScript`` and
#: ``CreateObject`` just as readily -- a .js full of WScript calls was reported
#: as vbscript.
_JSCRIPT_MARKERS: tuple[re.Pattern[str], ...] = tuple(
    re.compile(pattern, re.I)
    for pattern in (
        r"\bvar\s+[A-Za-z_$][\w$]*\s*=",
        r"\bfunction\s+[A-Za-z_$][\w$]*\s*\(",
        r"\bnew\s+ActiveXObject\s*\(",
        r"\bWScript\s*\.\s*CreateObject\s*\(",
        r"\bconsole\s*\.\s*log\s*\(",
        r"=>\s*\{",
        r"\bwindow\s*\.",
        r"\bdocument\s*\.",
    )
)


def _scores_for(text: str) -> dict[str, float]:
    scores: dict[str, float] = {}
    for kind, markers in _TYPE_MARKERS.items():
        hits = sum(1 for marker in markers if marker.search(text))
        scores[kind] = hits / len(markers)
    return scores


#: The generic verb-noun PowerShell markers. They are *kept* in
#: :data:`_TYPE_MARKERS` (``extract_script_features`` consumes the full set
#: for the frozen model's ``detect_powershell_score`` feature, so the feature
#: values must not drift), but :func:`detect_script_type` refuses to report
#: PowerShell when the ONLY PowerShell evidence is a generic verb-noun shape:
#: hyphenated prose such as ``set-up``/``start-work`` would otherwise become
#: PowerShell-eligible in a ``.ps1`` file on two accidental matches. Both
#: generic markers count as generic: the PascalCase-shaped one is compiled
#: case-insensitively, so ``set-up`` matches it just as it matches
#: ``Set-Item``. At least one *specific* PowerShell indicator (a variable,
#: ``param(``, ``[CmdletBinding``, an explicit cmdlet, ``#requires`` ...)
#: is required for a detection.
_GENERIC_PS_FRAGMENTS = (
    "[A-Z][a-z]+-[A-Z][a-z]+",
    "(?:get|set|new|remove|start|stop|restart|suspend|resume|enable|disable|invoke|test|select|where|sort|group|compare|convert|export|import|out|write|read|clear|copy|rename|move|push|pop|resize|show|show|trace|wait|write)-[a-z]+",
)
_PS_CORE_MARKERS: tuple[re.Pattern[str], ...] = tuple(
    marker
    for marker in _TYPE_MARKERS["powershell"]
    if not any(fragment in marker.pattern for fragment in _GENERIC_PS_FRAGMENTS)
)

#: Batch shell constructs that a PowerShell script does not contain. A file
#: holding these plus PowerShell content is a batch wrapper that dispatches
#: PowerShell, so the container language is batch -- the PowerShell-only model
#: must not score the wrapper as if it were a PowerShell script.
_BATCH_WRAPPER_RE = re.compile(
    r"(?im)^\s*@?echo\s+(?:off|on)\b"
    r"|%~?dp0"
    r"|^\s*(?:goto|call)\s+\S"
    r"|^\s*if\s+(?:exist|defined|errorlevel)\b"
)


def detect_script_type(raw: bytes, filename: str = "") -> tuple[str, float, str]:
    """Classify a script from its bytes, not from its name.

    Returns ``(detected_type, score, evidence)`` where ``score`` is the fraction
    of that language's markers found (0..1) and ``evidence`` names the markers
    that actually matched.

    The extension is only consulted when the bytes already contain *some*
    language evidence: it may break a tie between types the content supports, so
    ``evil.ps1`` holding a shell script is reported as ``shell`` rather than as
    PowerShell, but an empty or unreadable file is reported as ``unknown`` even
    though its name says ``.ps1``. A name alone is not detection.
    """
    text = _decode(raw)
    scan = text[:SCAN_LIMIT_BYTES]
    suffix = _suffix_of(filename)

    # An encoded script carries no readable language: report the header and the
    # extension that names the language, rather than "unknown" for a file whose
    # format is in fact identified.
    if scan.lstrip("\ufeff \t\r\n").startswith(_ENCODED_SCRIPT_PREFIX):
        hinted = _EXT_HINT.get(suffix)
        if hinted in {"javascript", "vbscript"}:
            return (
                hinted,
                0.5,
                "Microsoft Script Encoder header (#@~^); body encoded, "
                f"language from the {suffix} extension",
            )
        return (
            "unknown",
            0.0,
            "Microsoft Script Encoder header (#@~^) with no script extension",
        )

    # A WSF package names its engine; that is stronger evidence than marker
    # counts, which see only the markup around the hosted code.
    if suffix == ".wsf":
        declared = _WSF_LANGUAGE_RE.search(scan)
        if declared:
            engine = declared.group(1).lower()
            language = "javascript" if engine in {"jscript", "javascript"} else "vbscript"
            return language, 0.6, f'WSF job declares language="{engine}"'

    scores = _scores_for(scan)

    # PowerShell uses backticks (``) as escape characters. Obfuscated scripts
    # may insert backticks between characters of cmdlet names (e.g.,
    # ``S`e`R`v`i`c`e`` for ``Service``). Strip backticks before matching
    # PowerShell markers so such obfuscation is recognized.
    scan_no_backticks = scan.replace("`", "")
    ps_plain = scores["powershell"]
    ps_score_no_bt = _scores_for(scan_no_backticks).get("powershell", 0.0)
    # The text whose PowerShell evidence is strongest is the one the
    # specific-indicator check below must agree with.
    ps_text = scan_no_backticks if ps_score_no_bt > ps_plain else scan
    scores["powershell"] = max(ps_plain, ps_score_no_bt)

    # Generic-only PowerShell evidence is not detection (P3, 2026-11-17).
    # If the only matched PowerShell marker is the generic verb-noun
    # pattern, the "evidence" is indistinguishable from ordinary hyphenated
    # prose; require at least one specific indicator for a PowerShell score.
    if scores["powershell"] > 0.0 and not any(
        marker.search(ps_text) for marker in _PS_CORE_MARKERS
    ):
        scores["powershell"] = 0.0

    # A batch wrapper that dispatches PowerShell stays a batch file. Without
    # this, a .bat file with a couple of PowerShell lines out-scores the batch
    # container on marker fraction and is handed to the PowerShell-only model.
    if (
        scores["batch"] > 0.0
        and scores["powershell"] > 0.0
        and _BATCH_WRAPPER_RE.search(scan)
    ):
        ps_matches = sum(
            1 for marker in _TYPE_MARKERS["powershell"] if marker.search(ps_text)
        )
        return (
            "batch",
            round(scores["batch"], 6),
            "batch wrapper constructs present; embedded PowerShell markers "
            f"{ps_matches}/{len(_TYPE_MARKERS['powershell'])}",
        )

    # JScript is JavaScript, but its WSH idioms are also vbscript markers.
    # Score JavaScript from the classifier-only marker set so a .js file with
    # WScript/ActiveXObject calls is not reported as vbscript.
    jscript_hits = sum(1 for marker in _JSCRIPT_MARKERS if marker.search(scan))
    if jscript_hits:
        scores["javascript"] = max(
            scores.get("javascript", 0.0), jscript_hits / len(_JSCRIPT_MARKERS)
        )

    content_best = max(scores.values())
    if content_best <= 0.0:
        suffix = _suffix_of(filename)
        hint = _EXT_HINT.get(suffix)
        detail = f"extension hint {suffix} -> {hint}, unconfirmed by content" if hint else ""
        return "unknown", 0.0, f"no language markers matched; {detail}".rstrip("; ")

    suffix = _suffix_of(filename)
    hinted = _EXT_HINT.get(suffix)
    # The extension is a tie-breaker between languages the CONTENT supports,
    # never a vote that overrides content evidence (P3 fix, 2026-11-17).
    # The previous code applied the hint unconditionally, so a file named
    # ``*.ps1`` whose content was actually Batch or JavaScript could be
    # reported as PowerShell on the strength of +0.1 alone -- e.g. batch
    # content scored 0.077 vs PowerShell 0.0 -> hinted 0.1 -> "powershell".
    # The hint is now applied only when the hinted language already has
    # content evidence AND is at least tied for the content-best score; a
    # language with zero content markers can never be lifted into first
    # place by its name.
    if hinted and hinted in scores:
        hinted_score = scores[hinted]
        if hinted_score > 0.0 and hinted_score >= content_best:
            scores[hinted] = min(1.0, hinted_score + 0.1)

    best = max(scores, key=lambda key: scores[key])
    best_score = scores[best]
    if best_score <= 0.0:
        return "unknown", 0.0, "no language markers matched"

    scan_for_matching = scan_no_backticks if best == "powershell" else text[:SCAN_LIMIT_BYTES]
    if best == "javascript" and jscript_hits:
        evidence = f"{jscript_hits}/{len(_JSCRIPT_MARKERS)} JScript/WSH markers"
    else:
        matched = [
            pattern.pattern
            for pattern in _TYPE_MARKERS[best]
            if pattern.search(scan_for_matching)
        ]
        evidence = f"{len(matched)}/{len(_TYPE_MARKERS[best])} {best} markers"
    if best == hinted and scores[best] > content_best:
        evidence += f"; extension hint {suffix} broke a content tie"
    return best, round(scores[best], 6), evidence


def _suffix_of(filename: str) -> str:
    name = filename.replace("\\", "/").rsplit("/", 1)[-1]
    dot = name.rfind(".")
    return name[dot:].lower() if dot > 0 else ""


# --------------------------------------------------------------------------
# Extraction
# --------------------------------------------------------------------------


def _decode(raw: bytes) -> str:
    return raw.decode("utf-8", errors="replace")


def _shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for byte in data:
        counts[byte] += 1
    total = len(data)
    entropy = 0.0
    for count in counts:
        if count:
            probability = count / total
            entropy -= probability * math.log2(probability)
    return entropy


def extract_script_features(raw: bytes, filename: str = "") -> dict[str, float]:
    """Extract the v0.1.0 static script feature vector from raw file bytes.

    Pure, deterministic and side-effect free: no I/O, no execution, no
    subprocess. The returned dict has exactly the keys of
    :data:`malguard.ml.script_schema.FEATURE_NAMES`, every value finite.
    """
    text = _decode(raw)
    scan = text if len(raw) <= SCAN_LIMIT_BYTES else _decode(raw[:SCAN_LIMIT_BYTES])
    byte_size = len(raw)

    # ---- text statistics ------------------------------------------------
    # ``scan`` is the deterministic analysis window: the whole text for files
    # at or under SCAN_LIMIT_BYTES, otherwise the first SCAN_LIMIT_BYTES. Every
    # content measurement below uses it, so per-sample cost is bounded by the
    # window no matter how large the (malicious) file is; only ``byte_size``
    # keeps its true, full-file length. Entropy and the various ratios are
    # nearly unchanged by the cap because they are intensive (per-character)
    # quantities, and the cap is recorded in the schema contract.
    char_count = len(scan)
    lines = scan.splitlines()
    line_count = len(lines)
    max_line_length = max((len(line) for line in lines), default=0)
    avg_line_length = (sum(len(line) for line in lines) / line_count) if line_count else 0.0
    whitespace_count = sum(1 for char in scan if char.isspace())
    printable_count = sum(1 for char in scan if char == "\n" or char.isprintable())
    non_ascii_count = sum(1 for char in scan if ord(char) > 127)

    # ---- lexical statistics ---------------------------------------------
    token_count = 0
    identifier_count = 0
    numeric_literal_count = 0
    string_literal_count = 0
    comment_count = 0
    identifier_lengths: list[int] = []
    identifiers: set[str] = set()
    max_string_length = 0
    for match in _TOKEN_RE.finditer(scan):
        kind = match.lastgroup
        if kind in ("linecomment", "blockcomment"):
            comment_count += 1
        elif kind in ("dstring", "sstring"):
            string_literal_count += 1
            token_count += 1
            max_string_length = max(max_string_length, len(match.group()))
        elif kind == "number":
            numeric_literal_count += 1
            token_count += 1
        elif kind == "ident":
            identifier_count += 1
            token_count += 1
            value = match.group()
            identifier_lengths.append(len(value))
            identifiers.add(value)

    comment_ratio = (
        comment_count / (comment_count + token_count)
        if (comment_count + token_count)
        else 0.0
    )
    avg_token_length = (
        sum(identifier_lengths) / len(identifier_lengths) if identifier_lengths else 0.0
    )
    unique_identifier_ratio = (
        len(identifiers) / identifier_count if identifier_count else 0.0
    )
    short_identifier_ratio = (
        sum(1 for length in identifier_lengths if length <= 3) / len(identifier_lengths)
        if identifier_lengths
        else 0.0
    )

    # ---- entropy / encoding ---------------------------------------------
    base64_matches = _BASE64_RE.findall(scan)
    hex_matches = _HEX_RE.findall(scan)
    encoded_lengths = [len(value) for value in base64_matches]

    # ---- obfuscation -----------------------------------------------------
    escape_count = len(_ESCAPE_RE.findall(scan))
    escape_density = (escape_count / char_count * 1000.0) if char_count else 0.0
    char_code_count = sum(len(pattern.findall(scan)) for pattern in _CHAR_CODE_RES)
    concat_count = len(_CONCAT_RE.findall(scan))
    replace_chain_count = len(_REPLACE_RE.findall(scan))
    format_operator_count = len(_FORMAT_RE.findall(scan))

    # ---- language-specific ----------------------------------------------
    ps_counts = {
        name: sum(len(pattern.findall(scan)) for pattern in patterns)
        for name, patterns in _PS_INDICATORS.items()
    }
    cmdlet_tokens = {match.lower() for match in _SHELL_CMDLET_RE.findall(scan)}
    ps_counts["ps_distinct_cmdlets"] = len(cmdlet_tokens)
    ps_counts["ps_dangerous_cmdlet_hits"] = sum(
        1 for token in _SHELL_CMDLET_RE.findall(scan) if token.lower() in _DANGEROUS_CMDLETS
    )

    # ---- detection -------------------------------------------------------
    detection = _scores_for(scan)

    features: dict[str, float] = {
        # file/text statistics
        "byte_size": float(byte_size),
        "char_count": float(char_count),
        "line_count": float(line_count),
        "avg_line_length": float(avg_line_length),
        "max_line_length": float(max_line_length),
        "whitespace_ratio": (whitespace_count / char_count) if char_count else 0.0,
        "printable_ratio": (printable_count / char_count) if char_count else 0.0,
        "non_ascii_ratio": (non_ascii_count / char_count) if char_count else 0.0,
        # lexical statistics
        "token_count": float(token_count),
        "identifier_count": float(identifier_count),
        "numeric_literal_count": float(numeric_literal_count),
        "string_literal_count": float(string_literal_count),
        "comment_count": float(comment_count),
        "comment_ratio": float(comment_ratio),
        "avg_token_length": float(avg_token_length),
        "unique_identifier_ratio": float(unique_identifier_ratio),
        # entropy / encoding
        "byte_entropy": float(_shannon_entropy(raw[:SCAN_LIMIT_BYTES])),
        "char_diversity": (len(set(scan)) / char_count) if char_count else 0.0,
        "base64_like_count": float(len(base64_matches)),
        "hex_like_count": float(len(hex_matches)),
        "long_encoded_string_count": float(
            sum(1 for length in encoded_lengths if length >= 80)
        ),
        "max_encoded_run_length": float(max(encoded_lengths, default=0)),
        "url_count": float(len(_URL_RE.findall(scan))),
        "ip_address_count": float(len(_IP_RE.findall(scan))),
        # obfuscation
        "max_string_length": float(max_string_length),
        "escape_density": float(escape_density),
        "char_code_count": float(char_code_count),
        "concat_count": float(concat_count),
        "replace_chain_count": float(replace_chain_count),
        "short_identifier_ratio": float(short_identifier_ratio),
        "format_operator_count": float(format_operator_count),
        # detection
        "detect_powershell_score": float(detection["powershell"]),
        "detect_python_score": float(detection["python"]),
        "detect_batch_score": float(detection["batch"]),
        "detect_javascript_score": float(detection["javascript"]),
        "detect_shell_score": float(detection["shell"]),
        # provenance signals
        "has_shebang": 1.0 if scan.startswith("#!") else 0.0,
        "utf8_replacement_ratio": (
            scan.count("�") / char_count if char_count else 0.0
        ),
    }
    features.update({name: float(value) for name, value in ps_counts.items()})

    features["obfuscation_score"] = _obfuscation_score(features)
    return _complete(features)


#: The checks behind ``obfuscation_score``. Documented because a score nobody
#: can reconstruct is a number nobody can trust.
_OBFUSCATION_CHECKS = (
    ("base64_like_count", lambda value: value["base64_like_count"] > 0),
    ("hex_like_count", lambda value: value["hex_like_count"] > 0),
    ("long_string", lambda value: value["max_string_length"] > 400),
    ("char_code", lambda value: value["char_code_count"] > 0),
    ("escape_density", lambda value: value["escape_density"] > 5.0),
    ("replace_chain", lambda value: value["replace_chain_count"] > 2),
    ("short_identifiers", lambda value: value["short_identifier_ratio"] > 0.3),
    ("concat", lambda value: value["concat_count"] > 3),
    ("encoded_command", lambda value: value["ps_encoded_command_count"] > 0),
    ("long_line", lambda value: value["max_line_length"] > 500),
)


def _obfuscation_score(features: dict[str, float]) -> float:
    hits = sum(1 for _, check in _OBFUSCATION_CHECKS if check(features))
    return hits / len(_OBFUSCATION_CHECKS)


def _complete(features: dict[str, float]) -> dict[str, float]:
    """Force the contract: every key present, no strays, every value finite.

    This raises rather than defaults. :data:`MISSING_VALUE_POLICY` promises the
    caller always receives a full vector, and the honest way to keep that promise
    is to fail loudly when the extractor forgot a key -- silently filling it with
    0.0 would hand downstream code a feature that was never measured while the
    schema still claimed it had been. A stray key means a typo or a contract
    change nobody made, and is likewise not something to drop quietly.
    """
    absent = [name for name in FEATURE_NAMES if name not in features]
    if absent:
        raise ValueError(f"extractor did not produce contract keys: {absent}")
    stray = sorted(set(features) - set(FEATURE_NAMES))
    if stray:
        raise ValueError(f"extractor produced keys outside the contract: {stray}")
    complete = {name: float(features[name]) for name in FEATURE_NAMES}
    for name, value in complete.items():
        if value != value or value in (float("inf"), float("-inf")):
            raise ValueError(f"non-finite feature {name!r}: {value}")
    return complete


def feature_vector(raw: bytes, filename: str = "") -> list[float]:
    """The contract-ordered vector for ``raw``."""
    features = extract_script_features(raw, filename)
    return [features[name] for name in FEATURE_NAMES]


def sample_identity(raw: bytes) -> str:
    """SHA-256 of the raw bytes -- the project's sample-identity convention.

    Applied to scripts exactly as it is applied to PE and APK samples, so
    deduplication means the same thing everywhere: byte-identical files are the
    same sample, whatever they are called.
    """
    return hashlib.sha256(raw).hexdigest()


def missing(features: dict[str, float]) -> Sequence[str]:
    """Keys of the contract absent from ``features`` (an assertion helper)."""
    return [name for name in FEATURE_NAMES if name not in features]
