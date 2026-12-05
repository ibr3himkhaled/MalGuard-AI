"""dotnet pre-activation audit, step 2: rewrite the exp-001 (schema 1.1.0) cache
into 1.2.0 value semantics for the two re-encoded columns, re-run the production
subtype detector per row, reproduce exp-006's exact split, verify the
fingerprint.

Evaluation-only. Writes intermediate arrays into the audit directory only.
"""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from malguard.ml.pe_constants import MACHINE_CODES, SUBSYSTEM_CODES  # noqa: E402
from malguard.ml.pe_subtypes import detect_pe_subtype  # noqa: E402
from malguard.ml.training.preparation import deduplicate  # noqa: E402
from malguard.ml.training.selection import make_temporal_split  # noqa: E402
from malguard.ml.universal_features import stable_string_key  # noqa: E402
from scripts.ml.score_incumbent import _DedupeView  # noqa: E402

AUDIT = Path(__file__).resolve().parent
E412 = ROOT / "experiments" / "exp-002-pe-dotnet-win64" / "cache"
KEY = "e412ee4ac6809f43"
EXP1 = ROOT / "experiments" / "exp-001-dotnet-pe" / "cache"
KEY1 = "0699bcd0478898a7"
EXPECT_FINGERPRINT = "0b128fd3a1d870118f1f1a97599f5f46"
EXPECT = {"dotnet": 328097, "win64": 633419, "win32": 3219, "unknown": 1526}

# ---------------------------------------------------------------- corpus arrays
meta = json.loads((E412 / f"meta-{KEY}.json").read_text(encoding="utf-8"))
corpus = {
    "meta": meta,
    "y": np.load(E412 / f"y-{KEY}.npy"),
    "ids": np.load(E412 / f"id-{KEY}.npy"),
    "codes": np.load(E412 / f"split-{KEY}.npy"),
    "weeks": np.load(E412 / f"week-{KEY}.npy"),
    "subtypes": np.load(E412 / f"subtype-{KEY}.npy"),
    "feature_names": list(meta["feature_names"]),
}

kept, dedup_audit = deduplicate(_DedupeView(corpus))
print("dedup kept:", int(kept.size), "(expect 966261)")

# ------------------------------------------------- exp-001 matrix (1.1.0 values)
meta1 = json.loads((EXP1 / f"meta-{KEY1}.json").read_text(encoding="utf-8"))
X1 = np.memmap(
    EXP1 / f"X-{KEY1}.f64", dtype="<f8", mode="r", shape=(meta1["n_rows"], 373)
)
names1 = list(meta1["feature_names"])
assert names1 == corpus["feature_names"], "column order mismatch between caches"
mi, si, ci = names1.index("machine"), names1.index("subsystem"), names1.index("dd_15_size")

# join: e412 physical row -> exp-001 row
lut = np.full(len(corpus["ids"]), -1, dtype=np.int64)
exp1_pos = {}
for i, k in enumerate(np.load(EXP1 / f"id-{KEY1}.npy").tolist()):
    if k not in exp1_pos:
        exp1_pos[k] = i
for j, k in enumerate(corpus["ids"].tolist()):
    lut[j] = exp1_pos.get(k, -1)
print("join coverage:", int((lut >= 0).sum()), "of", len(lut))
missing = kept[lut[kept] < 0]
print("kept rows with no exp-001 vector:", int(missing.size))

# digest -> canonical rewrite tables (1.1.0 stable_string_key(name) -> canonical code)
rev_m = {float(stable_string_key(n)): float(c) for n, c in MACHINE_CODES.items()}
rev_m[0.0] = float(MACHINE_CODES["IMAGE_FILE_MACHINE_UNKNOWN"])  # missing/0 -> UNKNOWN
rev_s = {float(stable_string_key(n)): float(c) for n, c in SUBSYSTEM_CODES.items()}
rev_s[0.0] = float(SUBSYSTEM_CODES["IMAGE_SUBSYSTEM_UNKNOWN"])

mvals = np.unique(X1[:, mi])
mmap = {float(v): rev_m.get(float(v), np.nan) for v in mvals}
smap = {float(v): rev_s.get(float(v), np.nan) for v in np.unique(X1[:, si])}
print("machine values:", {k: v for k, v in mmap.items()})
print("subsystem unmapped:", [k for k, v in smap.items() if np.isnan(v)])

# ------------------------- production subtype detection on every exp-001 row
# exp-001's cache covers every distinct sample of the Dot_Net source files plus
# the challenge set; exp-006's remaining 7,302 dotnet rows survive only as
# Win64-file representatives and have no vector on disk, so the exact split
# cannot be reproduced -- the identical temporal week cut is applied to the
# covered subset instead (documented limitation).
n_rows1 = meta1["n_rows"]
det1 = np.empty(n_rows1, dtype="S16")
mach1 = np.empty(n_rows1, dtype=np.float64)
mcol = np.asarray(X1[:, mi])
ccol = np.asarray(X1[:, ci])
for i in range(n_rows1):
    m = mmap.get(float(mcol[i]), np.nan)
    mach1[i] = m
    det1[i] = detect_pe_subtype(
        {"machine": None if np.isnan(m) else m, "dd_15_size": float(ccol[i])}
    ).subtype.value.encode()
u, c = np.unique(det1, return_counts=True)
print("exp-001 row subtype counts:", dict(zip(u.tolist(), c.tolist())))

# a kept row is dotnet iff its sample's vector detects dotnet
kept_det = np.full(kept.size, b"novector", dtype="S16")
kept_mach = np.full(kept.size, np.nan, dtype=np.float64)
jk = lut[kept]
cov = jk >= 0
kept_det[cov] = det1[jk[cov]]
kept_mach[cov] = mach1[jk[cov]]
print("kept with vector:", int(cov.sum()), "| subtype counts:",
      dict(zip(*[x.tolist() for x in np.unique(kept_det, return_counts=True)])))

# ------------------------------------------------------------------ exact split
inside = kept[kept_det == b"dotnet"]
print("dotnet kept (covered):", int(inside.size), "(exp-006 full: 328097)")
codes = corpus["codes"]
train_source = inside[codes[inside] == 0]
test_source = inside[codes[inside] == 1]
challenge_source = inside[codes[inside] == 2]
print("train/test/challenge:", int(train_source.size), int(test_source.size), int(challenge_source.size))
print("(exp-006 full: 266819 / 60436 / 842 within train/test/challenge partitions)")

train_fit, validation, report = make_temporal_split(
    train_source, corpus["weeks"], validation_fraction=0.15
)
print("temporal: train", int(train_fit.size), "val", int(validation.size))
print("(exp-006 full: 226441 / 40378)")
print("report:", json.dumps(report)[:400])


class _Bundle:
    train, validation, test, challenge = train_fit, validation, test_source, challenge_source


payload = {
    "train": train_fit.tolist(),
    "validation": validation.tolist(),
    "test": test_source.tolist(),
    "challenge": challenge_source.tolist(),
    "extra": report,
}
fp = hashlib.sha256(
    json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
).hexdigest()
print("fingerprint:", fp)
print("fingerprint match:", fp == EXPECT_FINGERPRINT)

np.savez_compressed(
    AUDIT / "recon_split.npz",
    kept=kept,
    kept_det=kept_det,
    mach_kept=kept_mach,
    train=train_fit,
    validation=validation,
    test=test_source,
    challenge=challenge_source,
    lut=lut,
    det1=det1,
    mach1=mach1,
)
print("saved", AUDIT / "recon_split.npz")
