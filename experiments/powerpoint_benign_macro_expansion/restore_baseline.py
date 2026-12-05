"""Restore the Phase-1 baseline_state.json values (pptx 0.5.0 active)."""
import hashlib
import json
from pathlib import Path

P = Path(r"D:\MalGuard\experiments\powerpoint_benign_macro_expansion"
         r"\baseline_state.json")
state = json.loads(P.read_text(encoding="utf-8"))
for m in state["models"]:
    if m["name"] == "pptx_candidate" and m["version"] == "0.5.0":
        m["is_active"] = True
state["active_map"] = {
    "legacy_powerpoint": {"name": "ppt_candidate", "version": "0.1.0"},
    "powerpoint_ooxml": {"name": "pptx_candidate", "version": "0.5.0"},
}
state["note"] = ("Phase-1 snapshot values (2026-11-17); pptx active entry is "
                 "v0.5.0 as found at mission start. A post-mission re-run of "
                 "freeze_baseline.py would show v0.6.0 active; that state is "
                 "documented in the validation report instead.")
P.write_text(json.dumps(state, indent=1), encoding="utf-8")
print("baseline restored")
