"""Live production-invocation coverage audit (2026-11-17, post-activation).

Probes the real code paths — no documentation consulted. Read-only.
Evidence: coverage_audit_2026-11-17.json beside this script.
"""
from __future__ import annotations

import inspect
import json
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, r"D:\MalGuard")
sys.path.insert(0, r"D:\MalGuard\src")

out = {"date": "2026-11-17", "probes": {}}

# 1. registry active map ---------------------------------------------------
from malguard.ml.registry.model_registry import ModelRegistry  # noqa: E402

reg = ModelRegistry(Path(r"D:\MalGuard\models"))
active = {}
for a in ("pe", "elf", "pdf", "legacy_office", "legacy_word",
          "legacy_powerpoint", "powerpoint_ooxml", "universal"):
    rec = reg.get_active_for_analyzer(a)
    active[a] = {"name": rec.name if rec else None,
                 "version": rec.version if rec else None} if rec else None
out["registry_active"] = active

# 2. PE subtype resolution -------------------------------------------------
from malguard.ml.pe_schema import FEATURE_NAMES as PE  # noqa: E402
from malguard.ml.inference import InferenceService  # noqa: E402

svc = InferenceService()
f = {n: 0.0 for n in PE}
f["machine"] = 332
d = svc.route(f, file_type="pe")
out["probes"]["pe_win32"] = {"model": str(d.model_label), "outcome": str(d.outcome)}

# 3. executor legacy-office gates (source-level, current state) ------------
from malguard.execution.executor import AnalysisExecutor  # noqa: E402

src = inspect.getsource(AnalysisExecutor._predict_legacy_office)
out["probes"]["legacy_gates"] = {
    "doc_routed_to_word": "return self._predict_legacy_word(storage_path, file_name)" in src,
    "xls_routed_to_excel": '"legacy_office", "legacy Excel"' in src,
    "ppt_branch": "_LEGACY_PPT_SUFFIXES" in src and "_predict_legacy_ppt" in src,
}
src_pptx = inspect.getsource(AnalysisExecutor._predict_pptx_ooxml)
out["probes"]["ooxml_gate"] = {
    "presentationml_sniff": "_is_presentationml_package" in src_pptx,
    "non_presentation_withheld": "not PresentationML" in src_pptx,
}
# enforcement flag read (fail-closed) still present
src_flag = inspect.getsource(AnalysisExecutor._report_only_flag)
out["probes"]["enforcement_flag"] = {"report_only_read": 'meta.get("report_only")' in src_flag}

# 4. production sidecar states ---------------------------------------------
import hashlib  # noqa: E402

models = Path(r"D:\MalGuard\models")
side_states = {}
for name in ("ppt_candidate_v0.1.0", "pptx_candidate_v0.6.0",
             "pptx_candidate_v0.5.0", "office_shared_candidate_v0.3.0"):
    m = json.loads((models / f"{name}.json").read_text(encoding="utf-8-sig"))
    sha = hashlib.sha256((models / f"{name}.joblib").read_bytes()).hexdigest()
    side_states[name] = {"active": m.get("is_active"),
                         "report_only": m.get("report_only"),
                         "sha256_prefix": sha[:16]}
out["sidecars"] = side_states

# 5. script service live probe ---------------------------------------------
import malguard.mobile.script_inference as sc  # noqa: E402

for fname, content in (
        ("probe_audit.ps1", b"Get-Process | Out-File x.txt\n"),
        ("probe_audit.bat", b"@echo off\r\ndel /q C:\\x\r\n"),
        ("probe_audit.js", b"var x = 1; WScript.Echo(x);\n")):
    p = Path(tempfile.gettempdir()) / fname
    p.write_bytes(content)
    r = sc.ScriptInferenceService().analyze(p)
    out["probes"][f"script_{fname}"] = {
        "status": r.status, "ai_scored": r.ai_scored,
        "language": r.detected_language, "eligible": r.language_eligible}
    p.unlink()

# 6. static analyzers wired -------------------------------------------------
from malguard.core.analyzer_router import AnalyzerRouter  # noqa: E402
from malguard.common.constants import FileType  # noqa: E402

router = AnalyzerRouter()
wired = {}
for ft in FileType:
    try:
        an = router.get_analyzer(ft.value)
        wired[ft.value] = type(an).__name__ if an else None
    except Exception:  # noqa: BLE001
        wired[ft.value] = "NOT_SUPPORTED"
out["analyzer_router"] = wired

# 7. APK service ML confirmation --------------------------------------------
src_apk = inspect.getsource(
    __import__("malguard.mobile.apk_inference", fromlist=["x"]).ApkInferenceService)
out["probes"]["apk_ml"] = {"xgboost_scoring": "xgb" in src_apk or
                           "predict" in src_apk}

dest = Path(r"D:\MalGuard\experiments\model_naming_standardization"
            r"\coverage_audit_2026-11-17.json")
dest.write_text(json.dumps(out, indent=1), encoding="utf-8")
print(json.dumps(out, indent=1, default=str))
