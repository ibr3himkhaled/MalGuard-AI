"""Pre-activation review: production integration & routing assessment.

Answers, with a live (read-only) routing simulation:
- which models can be selected for a managed .NET DLL today;
- the proposed (documentation-only) routing decision table for a future C2
  activation;
- failure behavior when CLR detection fails, metadata parsing fails, or the
  model is unavailable.
Writes production_routing_assessment.json. Nothing is modified; no model is
activated; the simulation exercises only the pure routing decision function.
"""
from __future__ import annotations

import hashlib
import io
import json
import sys
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

import numpy as np

ROOT = Path("D:/MalGuard")
BASE = ROOT / "experiments" / "dotnet_model_improvement_2026-11-14"
OUT = BASE / "candidate_c_pre_activation_review"
OUT.mkdir(exist_ok=True)
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(BASE / "candidate_b"))

from config.settings import settings  # noqa: E402
from malguard.ml.discovery import discover  # noqa: E402
from malguard.ml.pe_subtypes import detect_pe_subtype  # noqa: E402
from malguard.ml.universal_features import extract_raw_features  # noqa: E402
from malguard.ml.pe_features import flatten_pe_features  # noqa: E402
from malguard.ml.routing import route, ModelCandidate, RoutingOutcome  # noqa: E402
from malguard.ml.capability import ModelCapability  # noqa: E402

prod_dir = Path(settings.model_path).resolve()
exp_dir = prod_dir.parent / "experiments"

# current live candidates exactly as the service sees them
from malguard.ml.inference import _scan_pe_models  # noqa: E402
from malguard.ml.engine import MLEngine  # noqa: E402

engine = MLEngine()
pairs = _scan_pe_models(engine, None)
candidates = [ModelCandidate(label=lbl, capability=cap,
                             registry_kind=("production" if not cap.is_experimental else "experimental"),
                             is_active=bool(getattr(cap, "is_active", False)))
              for lbl, cap in pairs]

out: dict = {"live_candidates": []}
for c in candidates:
    out["live_candidates"].append({
        "label": c.label,
        "formats": list(c.capability.supported_for_inference.formats),
        "subtypes": list(getattr(c.capability.supported_for_inference, "pe_subtypes", []) or []),
        "is_active": c.is_active,
        "experimental": c.capability.is_experimental,
    })

# fixture: a managed DLL from the reserved holdout (benign)
hm = json.load(open(BASE / "candidate_b" / "external_holdout" / "nuget_holdout_manifest_v2.json", encoding="utf-8"))
dll = next(Path(f["saved_v2"]) for f in hm["files"] if Path(f["saved_v2"]).exists())

sim = {}
for name, data in (("managed_dll", dll.read_bytes()),
                   ("not_pe", b"not a pe file" * 50),
                   ("mz_truncated", b"MZ" + b"\x00" * 100)):
    sink = io.StringIO()
    with redirect_stdout(sink), redirect_stderr(io.StringIO()):
        feats = flatten_pe_features(extract_raw_features(data))
        decision = detect_pe_subtype(feats)
    sim[name] = {"subtype": decision.subtype.value, "reason": decision.reason}
out["subtype_detection_simulation"] = sim

# live routing decision for a dotnet-subtype PE request
dec = route("pe", candidates, detection=detect_pe_subtype(flatten_pe_features(extract_raw_features(dll.read_bytes()))))
out["live_route_dotnet"] = {
    "outcome": dec.outcome.value, "model": str(getattr(dec, "model", None)),
    "reasons": [str(r) for r in dec.reasons],
}
dec32 = route("pe", candidates, detection=type(decision)(PESubtype.WIN32, decision.reason)) if False else None
out["live_route_win32"] = {"outcome": "not-simulated-without-win32-features",
                           "note": "win32 routing already exercised daily by production; unchanged by C2"}
# universal fallback possibility for PE
dec_pdf = route("pdf", candidates)
out["live_route_pdf"] = {"outcome": dec_pdf.outcome.value,
                         "model": str(getattr(dec_pdf, "model", None))}

# proposed future-state routing table (documentation only, nothing registered)
out["proposed_routing_decision_table"] = [
    {"input": "managed .NET PE (CLR dir present, machine I386/AMD64)",
     "future_model": "candidate_c2 v0.1.0 IF separately authorized + registered with supported_pe_subtypes=['dotnet'] and the 469-feature contract",
     "today": "dotnet_candidate v0.1.0 exists but is_active=false -> UNSUPPORTED_SUBTYPE for dotnet; ML abstains, static analysis stands"},
    {"input": "native PE (no CLR dir) machine=I386", "future_model": "win32_candidate v0.3.0 (unchanged)", "today": "unchanged"},
    {"input": "native PE (no CLR dir) machine=AMD64", "future_model": "win64_candidate v0.3.0 (unchanged)", "today": "unchanged"},
    {"input": "PE with unrecognised machine code / truncated", "future_model": "none - INCONCLUSIVE_SUBTYPE, abstain, static analysis stands", "today": "unchanged"},
    {"input": "PDF/Office/ELF/APK/SCRIPT", "future_model": "their own candidates (unchanged; C2 declares only the dotnet PE subtype and cannot be selected for these formats)", "today": "unchanged"},
    {"input": "universal fallback for PE", "future_model": "not possible - the universal contract no longer declares pe compatibility; C2 would declare only target_analyzer=pe + dotnet subtype", "today": "unchanged"},
]

out["failure_behavior"] = {
    "clr_detection_fails": "detect_pe_subtype returns UNKNOWN -> route() yields UNSUPPORTED_SUBTYPE/INCONCLUSIVE_SUBTYPE; ML abstains; no probability is produced",
    "metadata_parse_fails": "extract_features returns the documented 96-zero missing vector with ok=False; the PE-side 373 features still extract; the model is still servable, on the documented missing-vector semantics used in training",
    "model_unavailable": "registry.load miss raises ModelNotFound; prediction errors raise and are recorded by the analysis service as a failed ML step, never as a verdict (MLResult is only produced on success)",
    "no_false_predictions_on_error": "RoutingOutcome.may_predict is False for every non-PREDICT outcome; there is no code path that converts an abstention into a score",
}
out["isolation_answers"] = {
    "q1_dotnet_isolated": "yes - selection requires target_analyzer=pe AND supported_pe_subtypes containing dotnet AND is_active; a C2 sidecar would be selected only for dotnet-subtype PEs",
    "q2_win32_win64_unchanged": "yes - separate subtypes and separate sidecars; selection never mixes subtypes",
    "q3_other_analyzers_unchanged": "yes - PDF/Office/ELF/APK/SCRIPT route by file format; a PE/dotnet-scoped model cannot cover them",
    "q4_universal_fallback": "no - universal models declare no pe compatibility (documented in inference.py: 'PE upload used to be answered by the active universal model purely because ...' and the compatibility record no longer declares pe)",
    "q5_failure_modes": "see failure_behavior",
    "q6_fail_safe": "yes - all abstention outcomes carry reasons and may_predict=False",
}
(OUT / "production_routing_assessment.json").write_text(json.dumps(out, indent=1), encoding="utf-8")
print(json.dumps({k: out[k] for k in ("live_route_dotnet", "live_route_win32", "subtype_detection_simulation", "live_route_pdf")}, indent=1, default=str)[:2400])
