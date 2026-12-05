"""Temporarily set the script sidecar is_active flag (A/B attribution helper).

Usage: python flip_script_active.py true|false
Uses the same atomic replace pattern as the activation script.
"""
from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path

SIDECAR = Path(r"D:\MalGuard\experiments\exp-009-script-model\powershell_candidate_v0.1.0.sidecar.json")

state = __import__("sys").argv[1].lower() in ("true", "1", "active")
meta = json.loads(SIDECAR.read_text(encoding="utf-8-sig"))
if meta["is_active"] != state:
    meta["is_active"] = state
    fd, tmp = tempfile.mkstemp(dir=str(SIDECAR.parent), suffix=".tmp")
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(meta, f, indent=2)
    os.replace(tmp, SIDECAR)
print("script sidecar is_active ->", json.loads(SIDECAR.read_text(encoding="utf-8-sig"))["is_active"])
