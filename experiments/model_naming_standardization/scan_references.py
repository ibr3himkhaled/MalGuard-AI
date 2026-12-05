"""Reference inventory: where each model identifier is referenced."""
from __future__ import annotations

import json
import subprocess
from pathlib import Path

ROOT = Path(r"D:\MalGuard")
ACTDIR = ROOT / "experiments" / "model_naming_standardization"

NAMES = [
    "candidate_c2",
    "pdf_malware_candidate",
    "legacy_excel_macro_robust_candidate",
    "legacy_word_macro_robust_candidate",
    "ember_elf_candidate",
    "script_candidate",
    "apk_candidate",
    "win32_candidate",
    "win64_candidate",
    "dotnet_candidate",
]

# Areas: production code, tests, config, docs (exclude experiments and .venv, .git)
AREAS = {
    "production_code": ["malguard", "src"],
    "tests": ["tests"],
    "config_root": ["config", "*.py", "*.md", "*.toml"],
    "docs": ["docs"],
    "experiments_scripts": [],  # scanned separately, informational only
}

def count(name: str, paths: list[str], globs: bool = False) -> dict:
    hits: dict[str, int] = {}
    for base in paths:
        p = ROOT / base
        if p.exists():
            args = ["git", "-C", str(ROOT), "grep", "-c", name, "--", base]
            r = subprocess.run(args, capture_output=True, text=True)
            for line in r.stdout.splitlines():
                if ":" in line:
                    f, c = line.rsplit(":", 1)
                    hits[f] = int(c)
    return hits

inventory = {}
for name in NAMES:
    per_area = {}
    for area, paths in AREAS.items():
        if paths:
            h = count(name, paths)
            if h:
                per_area[area] = {"files": len(h), "refs": sum(h.values()),
                                  "top_files": sorted(h.items(), key=lambda kv: -kv[1])[:10]}
    inventory[name] = per_area
    total = sum(v["refs"] for v in per_area.values())
    print(f"{name}: total tracked-code refs={total} " +
          " | ".join(f"{a}:{v['refs']} in {v['files']} files" for a, v in per_area.items()))

(ACTDIR / "reference_inventory_raw.json").write_text(json.dumps(inventory, indent=2), encoding="utf-8")
print("written: reference_inventory_raw.json")
