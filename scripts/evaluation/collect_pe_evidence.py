"""Evidence collector for docs/ml/PE_INFERENCE_VALIDATION.md (M3).

Usage:
    python -m scripts.evaluation.collect_pe_evidence
    python -m scripts.evaluation.collect_pe_evidence --out FILE

Checks, in order:
  A. feature-vector parity vs the training flattener, over real signed Windows
     binaries (a legitimate class-0 smoke set -- not a malware corpus)
  B. required / optional feature key counts
  C. xgboost split usage for the two salt-dependent string features
  D. always-zero features that never split
  E. per-feature gain importances
  F. zero-gain contract features
  G. cross-process determinism of the feature vector
  H. proof that the legacy salted ``hash()`` is not deterministic

Read-only: it reads system binaries and model artifacts, and writes only the
output JSON.
"""

from __future__ import annotations

import argparse
import ast
import json
import os
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import numpy as np  # noqa: E402

from malguard.ml.inference import InferenceService  # noqa: E402
from malguard.ml.universal_features import (  # noqa: E402
    extract_raw_features,
    extract_universal_features,
    flatten_features,
)
from malguard.ml.universal_schema import REQUIRED_KEYS  # noqa: E402

SOURCES = REPO_ROOT / "train_universal.py"
tree = ast.parse(SOURCES.read_text(encoding="utf-8"))
_ns: dict = {"np": np}
for _n in tree.body:
    if isinstance(_n, ast.FunctionDef) and _n.name in ("safe_float", "flatten_features"):
        exec(compile(ast.Module([_n], []), str(SOURCES), "exec"), _ns)
ref_flatten = _ns["flatten_features"]

SAMPLES = [
    "kernel32.dll",
    "ntdll.dll",
    "cmd.exe",
    "shell32.dll",
    "advapi32.dll",
    "user32.dll",
    "ws2_32.dll",
    "crypt32.dll",
    "ole32.dll",
    "gdi32.dll",
    "where.exe",
    "notepad.exe",
]
SYSTEM32 = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32"
DEFAULT_OUT = (
    REPO_ROOT / "docs" / "audit" / "evidence" / "m3" / "pe_inference_samples.json"
)

_ap = argparse.ArgumentParser(description=__doc__)
_ap.add_argument("--out", type=Path, default=DEFAULT_OUT, help="output JSON path")
_args = _ap.parse_args()
OUT_PATH = _args.out
OUT_PATH.parent.mkdir(parents=True, exist_ok=True)

print("=== A. vector parity vs independently generated reference ===")
svc = InferenceService()
total_keys = 0
total_diff = 0
rows = []
for name in SAMPLES:
    p = SYSTEM32 / name
    if not p.exists():
        print(f"  SKIP {name}")
        continue
    bytez = p.read_bytes()
    raw = extract_raw_features(bytez)
    if not raw:
        print(f"  RAW-FAIL {p.name}")
        continue
    ref = ref_flatten(raw)
    ours = flatten_features(raw)
    diff = sorted(k for k in ref if float(ref[k]) != float(ours[k]))
    feats = extract_universal_features(bytez)
    missing = sorted(REQUIRED_KEYS - set(feats))
    result = svc.predict(feats, file_type="pe")
    total_keys += len(ref)
    total_diff += len(diff)
    rows.append(
        {
            "file": p.name,
            "bytes": len(bytez),
            "raw_keys": len(raw),
            "flat_keys": len(ours),
            "missing_required": missing,
            "diff_vs_reference": diff,
            "prediction": int(result.prediction),
            "confidence": round(float(result.confidence), 6),
            "model": f"{result.model_name}:{result.model_version}",
            "schema_id": result.schema_id,
            "feature_schema_id": result.feature_schema_id,
        }
    )
    print(
        f"  {p.name:<20} keys={len(ours):>4} missing_req={len(missing)} "
        f"diff={diff} pred={result.prediction} conf={result.confidence:.6f}"
    )
print(f"  TOTAL keys compared={total_keys} differing={total_diff}")
OUT_PATH.write_text(json.dumps(rows, indent=2), encoding="utf-8")
print("wrote", OUT_PATH)

print("=== B. required / optional counts ===")
print("  required:", len(REQUIRED_KEYS))

print("=== C. xgboost string-feature evidence ===")
import joblib  # noqa: E402

clf = joblib.load(REPO_ROOT / "models" / "xgboost_v1.0.joblib")
booster = clf.get_booster()
meta = json.loads((REPO_ROOT / "models" / "xgboost_v1.0.json").read_text(encoding="utf-8"))
names = meta["feature_names"]
df = booster.trees_to_dataframe()
total_gain = float(df["Gain"].sum())
string_idx = [f"f{names.index(n)}" for n in ("machine", "subsystem")]
for feat in ("machine", "subsystem"):
    sub = df[df["Feature"] == f"f{names.index(feat)}"]
    print(
        f"  {feat:<12} nodes={len(sub):>4} gain={sub['Gain'].sum():>12.1f} "
        f"share={sub['Gain'].sum() / total_gain:.4%} splits={sorted(set(sub['Split']))[:12]}"
    )
print(f"  total_gain={total_gain:.1f}")
print(
    "  machine+subsystem share = "
    f"{df[df['Feature'].isin(string_idx)]['Gain'].sum() / total_gain:.4%}"
)

print("=== D. always-zero features that never split ===")
ALWAYS_ZERO = [
    "ac_parse_error",
    "ac_self_signed",
    "bent_min",
    "dd_0_size",
    "dd_0_virtual",
    "dd_8_size",
    "dd_8_virtual",
    "dd_9_size",
    "dd_9_virtual",
    "dd_12_size",
    "dd_12_virtual",
    "dd_15_size",
    "dd_15_virtual",
    "file_align",
    "size_of_headers",
    "size_of_image",
    "str_clipboard",
    "str_download",
    "timestamp",
    "vc_0_size",
    "vc_1_size",
]
for feat in ALWAYS_ZERO:
    if feat not in names:
        continue
    sub = df[df["Feature"] == f"f{names.index(feat)}"]
    print(f"  {feat:<20} nodes={len(sub):>4} gain={sub['Gain'].sum():>10.4f}")

print("=== E. top importances (sum of gain per feature) ===")
gain_by_feature = df[df["Feature"] != "leaf"].groupby("Feature")["Gain"].sum()


def _gain(name: str) -> float:
    key = f"f{names.index(name)}"
    value = gain_by_feature.get(key, 0.0)
    return float(value) if value == value else 0.0


imp = {name: _gain(name) for name in names}
for k, v in sorted(imp.items(), key=lambda kv: -kv[1])[:15]:
    print(f"  {k:<24} {v:.6f}")

print("=== F. zero-gain contract features ===")
print(" ", sorted(k for k, v in imp.items() if v == 0.0))

print("=== G. cross-process determinism ===")
import subprocess  # noqa: E402
import textwrap  # noqa: E402

_code = textwrap.dedent(
    """
    import hashlib, sys
    repo, sample = sys.argv[1], sys.argv[2]
    sys.path.insert(0, repo)
    from malguard.ml.universal_features import extract_universal_features
    from malguard.ml.universal_schema import FEATURE_NAMES
    b = open(sample, "rb").read()
    f = extract_universal_features(b)
    vec = ",".join("%.10g" % float(f.get(n, 0.0)) for n in FEATURE_NAMES)
    print(hashlib.sha256(vec.encode()).hexdigest())
    """
)
_determinism_sample = SYSTEM32 / "kernel32.dll"
_outs = []
for _seed in ("1", "987654321", "31337"):
    _env = dict(os.environ)
    _env["PYTHONHASHSEED"] = _seed
    _r = subprocess.run(
        [sys.executable, "-c", _code, str(REPO_ROOT), str(_determinism_sample)],
        capture_output=True,
        text=True,
        env=_env,
        cwd=str(REPO_ROOT),
        check=True,
    )
    _outs.append(_r.stdout.strip())
print("  vector sha256 per PYTHONHASHSEED:", _outs)
print("  identical:", len(set(_outs)) == 1)

print("=== H. legacy hash() is NOT deterministic (why the deviation exists) ===")
_hash = []
for _seed in ("1", "987654321"):
    _env = dict(os.environ)
    _env["PYTHONHASHSEED"] = _seed
    _r = subprocess.run(
        [sys.executable, "-c", "print(hash('IMAGE_FILE_MACHINE_I386') % 65536)"],
        capture_output=True,
        text=True,
        env=_env,
        check=True,
    )
    _hash.append(_r.stdout.strip())
print("  hash('IMAGE_FILE_MACHINE_I386') % 65536 ->", _hash)
print("  identical:", len(set(_hash)) == 1)
