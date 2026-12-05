"""Script route validation after activation: scoring, threshold, isolation.

Benign fixtures only (written to a temp dir); no sample execution.
"""
from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, r"D:\MalGuard")
sys.path.insert(0, r"D:\MalGuard\src")

from malguard.mobile.script_inference import (  # noqa: E402
    RESULT_LIKELY_BENIGN,
    RESULT_SUSPICIOUS,
    ScriptInferenceService,
)

results = []


def check(name, condition, detail):
    results.append({"test": name, "pass": bool(condition), "detail": detail})
    print(("PASS" if condition else "FAIL"), name, "|", detail)


tmp = Path(tempfile.mkdtemp(prefix="script_route_val_"))
svc = ScriptInferenceService()


def run(name: str, content: bytes):
    p = tmp / name
    p.write_bytes(content)
    return svc.analyze(p)


# 1. PowerShell content: AI must now score
ps = b"Invoke-Expression $args[0]\nGet-Process | Out-File C:\\temp\\x.txt\n"
r = run("benign_smoke.ps1", ps)
check("powershell scored by AI", r.ai_scored is True,
      f"ai_scored={r.ai_scored} inference_status={r.inference_status} "
      f"prob={r.probability} pred={r.prediction} thr={r.threshold}")
check("frozen threshold honored", r.threshold == 0.4617879934803036, f"thr={r.threshold}")
if r.probability is not None:
    expected = RESULT_SUSPICIOUS if r.probability >= r.threshold else RESULT_LIKELY_BENIGN
    check("prediction matches threshold rule", r.prediction == expected,
          f"p={r.probability} -> {expected} (got {r.prediction})")
r_again = run("benign_smoke2.ps1", ps)
check("deterministic", r.probability == r_again.probability,
      f"{r.probability} == {r_again.probability}")

# 2. Non-PowerShell languages: static-only, never scored by the model
for name, content, lang in [
    ("clean.py", b"import os\nprint('hi')\n", "python"),
    ("clean.js", b"const fs = require('fs');\nconsole.log(fs);\n", "javascript"),
    ("clean.bat", b"@echo off\necho hello\n", "batch"),
    ("clean.vbs", b"Dim x\nx = 1\nWScript.Echo x\n", "vbscript"),
]:
    r2 = run(name, content)
    check(f"{lang} stays static-only", r2.ai_scored is False,
          f"ai_scored={r2.ai_scored} inference_status={r2.inference_status}")

# 3. Content-vs-extension contradiction: batch content in .ps1 must NOT reach the PS model
r3 = run("tricky.ps1", b"@echo off\necho hello\n")
check("batch content in .ps1 refused for AI", r3.ai_scored is False,
      f"ai_scored={r3.ai_scored} inference_status={r3.inference_status}")

# 4. PowerShell content in .js extension: content wins -> eligible
r4 = run("tricky.js", b"Get-Process | Format-Table\nWrite-Host x\n")
check("PS content in .js eligible", r4.ai_scored is True,
      f"ai_scored={r4.ai_scored} inference_status={r4.inference_status}")

# 5. Empty input: safe behavior
r5 = run("empty.ps1", b"")
check("empty input safe", r5.ai_scored is False or (r5.probability is not None),
      f"ai_scored={r5.ai_scored} pred={r5.prediction}")

out = {"tests": results, "all_pass": all(t["pass"] for t in results)}
ev = Path(r"D:\MalGuard\experiments\ai_ml_production_activation")
(ev / "script_route_validation.json").write_text(json.dumps(out, indent=2), encoding="utf-8")
print("ALL PASS" if out["all_pass"] else "SOME FAILED")
