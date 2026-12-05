"""Pre-flight: classify every demo fixture through the real detector (no app)."""
import importlib.util as u
import sys
from pathlib import Path

sys.path.insert(0, r"D:\MalGuard")
sys.path.insert(0, r"D:\MalGuard\src")

spec = u.spec_from_file_location("run_demo_mod", r"D:\MalGuard\experiments\final_release_demo\run_demo.py")
m = u.module_from_spec(spec)
spec.loader.exec_module(m)

from malguard.core.file_type_detector import file_type_detector

for s in m.SCENARIOS:
    data = s["builder"]()
    name = s["posted_name"]
    det = file_type_detector.detect_from_bytes(data, name)
    valid = getattr(det, "valid", None)
    ft = getattr(det, "file_type", None)
    ft = getattr(ft, "value", ft)
    err = getattr(det, "error", None)
    print(f"{s['key']:26s} {name:42s} -> {ft} valid={valid} err={err}")
