import sys
sys.path.insert(0, r"D:\MalGuard")
sys.path.insert(0, r"D:\MalGuard\src")
from malguard.ml.script_features import detect_script_type, _scores_for, _decode, _PS_CORE_MARKERS

prose = b"Please set-up the report before the start-up meeting tomorrow.\r\n"
t = _decode(prose)
s = _scores_for(t)
print("full scores:", {k: round(v, 4) for k, v in s.items() if v})
core_hits = [m.pattern for m in _PS_CORE_MARKERS if m.search(t)]
print("core PS hits:", core_hits)
print("detect:", detect_script_type(prose, "memo.ps1"))
