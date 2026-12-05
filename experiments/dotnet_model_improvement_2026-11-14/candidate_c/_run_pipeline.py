import subprocess
import sys

BASE = r"D:\MalGuard\experiments\dotnet_model_improvement_2026-11-14\candidate_c"
PY = r"D:\MalGuard\.venv\Scripts\python.exe"
steps = [
    BASE + r"\features\build_dataset_c.py",
    BASE + r"\splits\build_splits_c.py",
    BASE + r"\dataset\coverage_analysis.py",
    BASE + r"\training\train_c.py",
    BASE + r"\evaluation\evaluate_c.py",
]
for s in steps:
    print("=== STEP", s, flush=True)
    r = subprocess.run([PY, "-X", "utf8", "-u", s])
    if r.returncode != 0:
        print("FAILED:", s, "rc=", r.returncode, flush=True)
        sys.exit(1)
print("ALL STEPS DONE")
