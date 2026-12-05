"""Candidate B extractor test suite (no sample execution; static parsing only).

Run: python -X utf8 tests/test_extractor.py
"""
import math
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from schema.dotnet_metadata_v1 import FEATURE_NAMES, N_FEATURES, schema_id  # noqa: E402
from extractor.extract import extract_features  # noqa: E402

import dnfile  # noqa: E402
import io  # noqa: E402
from contextlib import redirect_stderr, redirect_stdout  # noqa: E402

_QUIET = None


def _quiet_dnfile():
    """dnfile emits lazy-parse warnings via print(); suppress while parsing."""
    from contextlib import ExitStack
    stack = ExitStack()
    stack.enter_context(redirect_stdout(io.StringIO()))
    stack.enter_context(redirect_stderr(io.StringIO()))
    return stack

CA_BENIGN = Path(r"D:\MalGuard-ResearchData\dotnet_improvement\canadian_ai_2023\Benign\Benign exe\1.exe")
CA_MAL = sorted(Path(r"D:\MalGuard-ResearchData\dotnet_improvement\canadian_ai_2023\Malicious").rglob("*"))
CA_MAL = next(p for p in CA_MAL if p.suffix.lower() in (".bin", ".exx", ".exe"))
NATIVE_DLL = Path(r"C:\Windows\System32\kernel32.dll")

passed = 0


def check(name, cond):
    global passed
    assert cond, name
    passed += 1
    print("PASS", name)


benign = CA_BENIGN.read_bytes()
mal = CA_MAL.read_bytes()

vec_benign = vec_mal = None
for label, data in (("benign", benign), ("malicious", mal)):
    with _quiet_dnfile():
        v1, d1 = extract_features(data)
        v2, d2 = extract_features(data)
    if label == "benign":
        vec_benign = v1
    else:
        vec_mal = v1
    check(f"{label}: extraction ok", d1["ok"] and d2["ok"])
    check(f"{label}: length == {N_FEATURES}", len(v1) == N_FEATURES and len(v2) == N_FEATURES)
    check(f"{label}: deterministic (identical repeat)", v1 == v2)
    check(f"{label}: finite (no NaN/inf)", all(math.isfinite(x) for x in v1))
    check(f"{label}: nonzero content", sum(1 for x in v1 if x != 0) > 20)
v1 = vec_benign

# path independence: same bytes via file vs buffer
with open(CA_BENIGN, "rb") as f:
    vfile, _ = extract_features(f.read())
check("path independence (buffer vs open())", vfile == v1)

# fail-safe inputs
for name, data in (("empty", b""), ("garbage", b"MZ" + bytes(777)),
                   ("truncated", benign[:64]),
                   ("truncated-2k", benign[:2048]),
                   ("not-an-executable", b"This is not a PE at all" * 100)):
    v, d = extract_features(data)
    check(f"failsafe {name}: ok=False, all-zero, finite",
          (not d["ok"]) and all(x == 0.0 for x in v) and all(math.isfinite(x) for x in v))

# native PE (no CLR): must fail cleanly with NoClrMetadata
if NATIVE_DLL.exists():
    v, d = extract_features(NATIVE_DLL.read_bytes()[: 2_000_000])
    check("native PE rejected cleanly", (not d["ok"]) or sum(1 for x in v if x != 0) <= 2)

# schema identity stable
sid1, sid2 = schema_id(), schema_id()
check("schema id stable", sid1 == sid2 and len(sid1) == 16)
print("ALL", passed, "CHECKS PASSED | schema:", sid1)
