"""Script analyzers package.

Provides static script analysis including the multi-signal risk analyzer
(:mod:`malguard.analyzers.script.risk_analyzer`) that works across all five
supported script languages (PowerShell, Python, JavaScript, Batch, VBScript)
without executing any sample.

Also provides dedicated, language-specific detection engines:
- JavaScript: :mod:`malguard.analyzers.script.javascript`
- Batch: :mod:`malguard.analyzers.script.batch`
"""

from .batch import (
    BatchDetectorResult,
    BatchFinding,
    analyze_batch_file,
    analyze_batch_text,
    batch_result_to_dict,
)
from .javascript import (
    JSDetectorResult,
    JSFinding,
    analyze_javascript_file,
    analyze_javascript_text,
    js_result_to_dict,
)
from .risk_analyzer import (
    StaticFinding,
    StaticRiskResult,
    analyze_script_file,
    analyze_script_language,
    static_result_to_dict,
)

__all__ = [
    "StaticFinding",
    "StaticRiskResult",
    "analyze_script_file",
    "analyze_script_language",
    "static_result_to_dict",
    "JSDetectorResult",
    "JSFinding",
    "analyze_javascript_file",
    "analyze_javascript_text",
    "js_result_to_dict",
    "BatchDetectorResult",
    "BatchFinding",
    "analyze_batch_file",
    "analyze_batch_text",
    "batch_result_to_dict",
]
