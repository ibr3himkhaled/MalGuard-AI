"""Verify no stale references to old canonical names remain in active code/tests."""
from pathlib import Path
import subprocess

ROOT = Path(r"D:\MalGuard")
OLD = ["candidate_c2", "pdf_malware_candidate", "legacy_excel_macro_robust_candidate",
       "legacy_word_macro_robust_candidate", "script_candidate"]

# Active scope: production code + tests + config + current tooling scripts
scope = []
for base in ["malguard", "src", "tests", "config"]:
    for p in (ROOT / base).rglob("*.py"):
        scope.append(p)
for p in [ROOT / "scripts" / "evaluation" / "script_engine_evaluator.py"]:
    if p.exists():
        scope.append(p)

stale = []
for p in scope:
    t = p.read_text(encoding="utf-8", errors="replace")
    for name in OLD:
        if name in t:
            for i, line in enumerate(t.splitlines(), 1):
                if name in line and "formerly" not in line and "formerly_registered" not in line:
                    stale.append(f"{p.relative_to(ROOT)}:{i}: {line.strip()[:120]}")

if stale:
    print("STALE REFERENCES:")
    for s in stale:
        print(" ", s)
else:
    print("CLEAN: no stale references to old canonical names in active code/tests")
