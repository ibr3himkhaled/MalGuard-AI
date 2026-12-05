"""Update the registered inactive office_shared_candidate v0.3.0 sidecar with
the corrected measured slice metrics (the registration ran once with stale
draft metrics before the final evaluation numbers were in).
"""
import json
import os
import tempfile
from pathlib import Path
import sys

sys.path.insert(0, r"D:\MalGuard")

from malguard.ml.registry.model_registry import ModelRegistry  # noqa: E402

p = Path(ModelRegistry().model_dir) / "office_shared_candidate_v0.3.0.json"
meta = json.loads(p.read_text(encoding="utf-8-sig"))
prov = meta["provenance"]
prov["powerpoint_slice_metrics"] = {
    "ppt_ole_declared": {"n": 326, "malicious": 29, "recall": 0.966,
                         "fpr": 0.0067},
    "pptx_family_declared": {"n": 269, "malicious": 37, "recall": 0.865,
                             "fpr": 0.0},
    "benign_pptm_flagged": ("1/7 unique (IN-SAMPLE: benign pptm rows are part "
                            "of training data; not independent evidence)"),
}
prov["evaluation_report"]["dataset_identity"] = (
    "MalGuard shared Office corpus (multi-source: PowerPoint corpus incl. "
    "112 MOD2SAD A-1 ppam recoveries, MalwareBazaar OOXML, Dike OLE, "
    "Contagio, NapierOne, benign pptm assets)")
meta["note"] = (
    "Shared Office candidate (document_malware schema v0.1.0 + "
    "document_type_code), retrained after MOD2SAD ppam recovery. Evaluated "
    "on PowerPoint slices (ppt recall 0.966 n=29, pptx-family recall 0.865 "
    "n=37 on its own split) but NOT serving: benign macro-pptm evidence is "
    "in-sample (1/7 flagged). Specialists remain the PowerPoint serving "
    "pair.")
meta["test_metrics"] = {"mcc": 0.9747, "false_positive_rate": 0.0053,
                        "recall": 0.9781}
meta["validation_metrics"] = {"mcc": 0.9833}
fd, tmp = tempfile.mkstemp(dir=str(p.parent), suffix=".tmp")
with os.fdopen(fd, "w", encoding="utf-8") as f:
    json.dump(meta, f, indent=2)
os.replace(tmp, p)
print("patched:", p.name)
