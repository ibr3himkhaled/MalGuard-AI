"""Behavior probes: ppt gate, non-ps1 script gate, win32 subtype resolution."""
from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, r"D:\MalGuard")
sys.path.insert(0, r"D:\MalGuard\src")

out = {}

from malguard.ml.pe_schema import FEATURE_NAMES as PE
from malguard.ml.inference import InferenceService
svc = InferenceService()
f = {n: 0.0 for n in PE}
f["machine"] = 332
f["dd_15_size"] = 0
d = svc.route(f, file_type="pe")
out["win32_resolution"] = {"model": d.model_label, "outcome": str(d.outcome)}

# script service: a .bat and a .js file must be language-ineligible (static only)
import malguard.mobile.script_inference as sc
for name, content in (("probe.bat", b"@echo off\r\ndel /q C:\\x\r\n"),
                      ("probe.js", b"var x = 1; WScript.Echo(x);\n"),
                      ("probe.ps1", b"Get-Process | Out-File x.txt\n")):
    p = Path(tempfile.gettempdir()) / name
    p.write_bytes(content)
    r = sc.ScriptInferenceService().analyze(p)
    out[f"script_{name}"] = {"status": r.status, "ai_scored": r.ai_scored,
                             "language": r.detected_language, "eligible": r.language_eligible,
                             "ml_error": (r.ml_error or "")[:90]}
    p.unlink()

# legacy office: .ppt must be withheld by the executor's extension gate
from malguard.execution.executor import AnalysisExecutor
import inspect
src = inspect.getsource(AnalysisExecutor._predict_legacy_office)
out["ppt_gate_present"] = (".ppt" not in src and "legacy Excel model scores .xls files only" in src)

# legacy word: doc path exists
out["word_path_present"] = "return self._predict_legacy_word(storage_path, file_name)" in src

print(json.dumps(out, indent=1, default=str))
