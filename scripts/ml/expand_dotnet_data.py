#!/usr/bin/env python
""".NET dataset expansion, independent-source intake, and re-evaluation.

One script, eleven phases, three stop conditions:

``DOTNET_CANDIDATE_V02_CREATED``, ``DOTNET_DATA_EXPANSION_BLOCKED``,
``DOTNET_TRAINING_BLOCKED`` (plus ``SMOKE_RUN`` for ``--smoke`` rehearsals).

Phases
------
1.  Audit the current .NET corpus (frozen exp-006 cache) and the v0.1.0
    candidate artifact without modifying either.
2.  Bounded source search: local datasets first, then one pinned independent
    source; every rejected source keeps its reason.
3.  Stream the accepted independent source (DikeDataset PE subset at the
    pinned ref) into memory only: CLR-header screen, bounded download,
    per-file sha256 verification, extraction, production subtype detection.
4.  Global deduplication (first-occurrence-wins, conflicts excluded, EMBER
    ids take precedence over the independent source).
5.  Safe-PE validation coverage: required-key policy, finite vectors,
    production subtype detection for every retained row.
6.  Splits with fingerprints: TRAIN / VALIDATION / IN_DISTRIBUTION_TEST /
    TEMPORAL_HOLDOUT / INDEPENDENT_HOLDOUT / CHALLENGE_PROBE.  The
    independent source is held out **in full**: no independent-source row
    enters training or validation (Phase 8 of the sprint contract).
7.  Three fixed LightGBM configs (the v0.1.0 family); validation MCC selects
    one config only.
8.  Threshold from validation only; each evaluation split scored exactly
    once per model (guarded by ``SplitAccessCounter``).
9.  Old-vs-new comparison, leakage checks and per-architecture slices.
10. Candidate ``dotnet_candidate v0.2.0`` written only if the a-priori
    justification rule holds; never activated, never replaces v0.1.0.
11. Machine-readable record: ``experiments/dotnet_data_expansion.json``.

Production safety: this script never writes into ``models/``, never touches
the active universal model, and never modifies v0.1.0 artifacts; sha256 of
those files is recorded before and after, and the run fails closed if any
byte changed.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import struct
import sys
import time
import traceback
import urllib.error
import urllib.request
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import numpy as np  # noqa: E402

from malguard.ml.models.lightgbm_model import LightGBMModel  # noqa: E402
from malguard.ml.pe_constants import MACHINE_CODES  # noqa: E402
from malguard.ml.pe_features import flatten_pe_features, vectorize_pe_record  # noqa: E402
from malguard.ml.pe_schema import FEATURE_NAMES, PE_SCHEMA, REQUIRED_KEYS  # noqa: E402
from malguard.ml.pe_subtypes import detect_pe_subtype  # noqa: E402
from malguard.ml.universal_features import extract_raw_features  # noqa: E402
from scripts.ml.rebaseline_universal import (  # noqa: E402
    SplitAccessCounter,
    choose_threshold,
    metrics_report,
)

# --------------------------------------------------------------------------
# Fixed constants (the protocol; only --smoke changes any bound).
# --------------------------------------------------------------------------

CACHE_DIR = ROOT / "experiments" / "exp-002-pe-dotnet-win64" / "cache"
CACHE_KEY = "e412ee4ac6809f43"
V010_JOBLIB = ROOT / "experiments" / "dotnet_candidate_v0.1.0.joblib"
V010_JSON = ROOT / "experiments" / "dotnet_candidate_v0.1.0.json"
V010_SIDECAR = ROOT / "experiments" / "exp-006-dotnet-model" / "dotnet_candidate.sidecar.json"
EXP006_EVAL = ROOT / "experiments" / "exp-006-dotnet-model" / "evaluation.json"
EXP006_PROV = ROOT / "experiments" / "exp-006-dotnet-model" / "provenance.json"
ACTIVE_UNIVERSAL = ROOT / "models" / "xgboost_v1.0.joblib"
OUT_JSON = ROOT / "experiments" / "dotnet_data_expansion.json"
OUT_JSON_SMOKE = ROOT / "experiments" / "dotnet_data_expansion.smoke.json"
V020_JOBLIB = ROOT / "experiments" / "dotnet_candidate_v0.2.0.joblib"
V020_JSON = ROOT / "experiments" / "dotnet_candidate_v0.2.0.json"
REPORT_MD = ROOT / "docs" / "ml" / "DOTNET_DATA_EXPANSION_REPORT.md"

#: Pinned DikeDataset ref, identical to datasets/dike_ole/PROVENANCE.json.
DIKE_PIN = "5200762e5db1d33b77a125a6964fed49b3c2dd2d"
DIKE_OWNER_REPO = "iosifache/DikeDataset"
DIKE_API = f"https://api.github.com/repos/{DIKE_OWNER_REPO}"
DIKE_RAW = f"https://raw.githubusercontent.com/{DIKE_OWNER_REPO}"
USER_AGENT = "MalGuard-dotnet-data-expansion/1.0"

SEED = 20261004

#: Temporal cuts over the EMBER week id (int, step 7). Reproduces the v0.1.0
#: protocol exactly (train <= 739088, validation 739095-739144) and splits
#: the provider test period into weeks 1-6 (in-distribution test) and
#: weeks 7-12 (temporal holdout).
WEEK_TRAIN_MAX = 739088
WEEK_VAL_RANGE = (739095, 739144)
WEEK_TEST_EARLY = (739151, 739186)
WEEK_TEST_LATE = (739193, 739228)

#: Three fixed configurations in the v0.1.0 model family (LightGBM).
#: Nothing beyond these is searched.  The wrapper exposes n_estimators,
#: max_depth and learning_rate only; v0.1.0's winning ``lightgbm_default``
#: set num_leaves=63, which is not settable through the wrapper, so c1 is
#: the closest reproducible capacity match (400 trees, lr 0.1, default
#: leaves, unbounded depth).
CONFIGS: list[dict[str, Any]] = [
    {"label": "c1_lgb_400_d-1_lr010", "n_estimators": 400, "max_depth": -1,
     "learning_rate": 0.1},
    {"label": "c2_lgb_400_d8_lr010", "n_estimators": 400, "max_depth": 8,
     "learning_rate": 0.1},
    {"label": "c3_lgb_600_d-1_lr005", "n_estimators": 600, "max_depth": -1,
     "learning_rate": 0.05},
]

#: Independent-source intake bounds (a priori; everything is streamed to
#: memory only because the data disk has no room for a checkout).
SCREEN_STRIDE = 1          # full CLR-header screen of every .exe in the tree
ROUND2_TRIGGER = 400       # (no-op at stride 1; kept for the smoke stride)
DOWNLOAD_CAP = 1500        # hard cap on full downloads
MAX_FILE_BYTES = 12 * 1024 * 1024
HEADER_PREFIX = 4096
HTTP_WORKERS = 6
DOWNLOAD_CHUNK = 64
DIKE_POOL_MIN_FOR_HOLDOUT = 100

#: A-priori gates for writing dotnet_candidate v0.2.0 (justify_candidate).
HOLDOUT_RULE_MIN_ROWS = 40
HOLDOUT_RULE_MIN_POSITIVES = 5
TEST_MCC_TOLERANCE = 0.02
HOLDOUT_FPR_TOLERANCE = 0.02
HOLDOUT_MCC_TOLERANCE = 0.05

SMOKE_EMBER_CAPS = {"train": 60_000, "validation": 15_000,
                    "test_early": 8_000, "test_late": 8_000,
                    "challenge_probe": 400}
SMOKE_SCREEN_STRIDE = 64
SMOKE_DOWNLOAD_CAP = 12

#: Correctness anchors recorded by exp-006. Reproducing them validates the
#: whole dedup -> detect -> split pipeline against the incumbent's protocol.
EXP006_ANCHORS = {
    "distinct_samples": 966_261,
    "train_rows_dotnet": 226_441,
    "validation_rows_dotnet": 40_378,
    "test_rows_dotnet": 60_436,
    "challenge_rows_dotnet": 842,
}

EVAL_SPLITS = ("test_early", "test_late", "challenge_probe")

#: Human names for machine codes in the per-architecture slices.
MACHINE_NAMES: dict[float, str] = {float(v): k for k, v in MACHINE_CODES.items()}


def _log(msg: str) -> None:
    print(f"[expand_dotnet] {msg}", flush=True)


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _git_head() -> str:
    try:
        import subprocess

        out = subprocess.run(
            ["git", "-C", str(ROOT), "rev-parse", "HEAD"],
            capture_output=True, text=True, timeout=20, check=True,
        )
        return out.stdout.strip()
    except Exception:  # noqa: BLE001
        return "unknown"


def _protected_hashes() -> dict[str, str]:
    paths = (
        V010_JOBLIB, V010_JSON, V010_SIDECAR, EXP006_EVAL, EXP006_PROV,
        ACTIVE_UNIVERSAL,
        ROOT / "experiments" / "exp-006-dotnet-model" / "exp-006-dotnet-model.joblib",
        ROOT / "experiments" / "win32_candidate_v0.1.0.joblib",
        ROOT / "experiments" / "win32_candidate_v0.1.0.json",
        ROOT / "experiments" / "win32_candidate_v0.2.0.joblib",
        ROOT / "experiments" / "win32_candidate_v0.2.0.json",
        ROOT / "experiments" / "win64_candidate_v0.1.0.joblib",
        ROOT / "experiments" / "win64_candidate_v0.1.0.json",
        ROOT / "experiments" / "win64_candidate_v0.2.0.joblib",
        ROOT / "experiments" / "win64_candidate_v0.2.0.json",
        ROOT / "experiments" / "elf_malware_candidate_v0.1.0.joblib",
        ROOT / "experiments" / "elf_malware_candidate_v0.1.0.json",
    )
    return {
        str(p.relative_to(ROOT)): _sha256_file(p)
        for p in paths if p.exists()
    }


# --------------------------------------------------------------------------
# Pure protocol helpers (side-effect free so the offline tests can import).
# --------------------------------------------------------------------------


def dedup_first_occurrence(ids: np.ndarray, y: np.ndarray) -> dict[str, Any]:
    """First-occurrence-wins dedup; conflicting labels exclude the group.

    Returns retained original row indices plus the audit trail (multiplicity
    histogram, conflict groups) the report needs.
    """
    if len(ids) != len(y):
        raise ValueError("ids and y must have equal length")
    order = np.argsort(ids, kind="stable")
    sids = ids[order]
    sy = y[order]
    starts = np.flatnonzero(np.r_[True, sids[1:] != sids[:-1]])
    sizes = np.diff(np.r_[starts, len(sids)])
    ymin = np.minimum.reduceat(sy, starts)
    ymax = np.maximum.reduceat(sy, starts)
    conflict = ymin != ymax
    keep_sorted = np.ones(len(sids), dtype=bool)
    if conflict.any():
        keep_sorted &= ~np.repeat(conflict, sizes)
    first = np.zeros(len(sids), dtype=bool)
    first[starts] = True
    keep_sorted &= first
    retained_idx = np.sort(order[keep_sorted])
    hist: Counter[int] = Counter(int(s) for s in sizes)
    return {
        "retained_idx": retained_idx,
        "physical_rows": int(len(ids)),
        "distinct_samples": int(len(starts)),
        "duplicate_groups": int(np.sum(sizes > 1)),
        "duplicated_rows_removed": int(len(ids) - len(retained_idx)
                                       - int(np.sum(sizes[conflict]))),
        "label_conflict_groups": int(np.sum(conflict)),
        "label_conflict_rows": int(np.sum(sizes[conflict])),
        "multiplicity_histogram": {str(k): int(v) for k, v in sorted(hist.items())},
    }


def split_fingerprint(ids: np.ndarray, labels: np.ndarray) -> str:
    """sha256 over sorted ``<id>:<label>`` lines (recipe recorded in report)."""
    h = hashlib.sha256()
    pairs = sorted(
        (i.decode() if isinstance(i, (bytes, np.bytes_)) else str(i), int(lab))
        for i, lab in zip(ids, labels)
    )
    for id_, lab in pairs:
        h.update(f"{id_}:{lab}\n".encode())
    return h.hexdigest()


def fingerprint_recipes(ids: np.ndarray, labels: np.ndarray) -> dict[str, str]:
    """Alternative recipes for the inherited exp-006 split fingerprint.

    The inherited value's recipe was never recorded; several plausible
    candidates are computed and the audit records which (if any) match
    instead of assuming one.
    """
    pairs = sorted(
        (i.decode() if isinstance(i, (bytes, np.bytes_)) else str(i), int(lab))
        for i, lab in zip(ids, labels)
    )
    joined_nl = "\n".join(f"{id_}:{lab}" for id_, lab in pairs).encode()
    ids_only = "\n".join(sorted(id_ for id_, _ in pairs)).encode()
    sizes = f"{len(pairs)}"
    return {
        "sha256_sorted_id_label_newline": hashlib.sha256(joined_nl).hexdigest(),
        "sha256_sorted_id_label_newline_32":
            hashlib.sha256(joined_nl).hexdigest()[:32],
        "sha256_sorted_ids_newline_32": hashlib.sha256(ids_only).hexdigest()[:32],
        "sha256_sorted_ids_concat_32":
            hashlib.sha256("".join(sorted(id_ for id_, _ in pairs)).encode()).hexdigest()[:32],
        "md5_sorted_id_label_newline": hashlib.md5(joined_nl).hexdigest(),  # noqa: S324
        "sha256_row_count": hashlib.sha256(sizes.encode()).hexdigest()[:32],
    }


def assign_ember_split(week: int, cache_split_code: int) -> str:
    """Map one retained cache row to its split name."""
    if cache_split_code == 2:
        return "challenge_probe"
    if week <= WEEK_TRAIN_MAX:
        return "train"
    if WEEK_VAL_RANGE[0] <= week <= WEEK_VAL_RANGE[1]:
        return "validation"
    if WEEK_TEST_EARLY[0] <= week <= WEEK_TEST_EARLY[1]:
        return "test_early"
    if WEEK_TEST_LATE[0] <= week <= WEEK_TEST_LATE[1]:
        return "test_late"
    return "unassigned"


def stride_sample(seq: list[Any], stride: int, offset: int = 0) -> list[Any]:
    """Deterministic stride selection preserving input order."""
    if stride <= 1:
        return list(seq)
    return [x for i, x in enumerate(seq) if i % stride == offset]


def screen_pe_clr(prefix: bytes) -> tuple[str, int | None, bool | None]:
    """Classify a streamed file prefix for PE validity and CLR presence.

    Returns ``(category, machine_code, has_clr)`` where category is one of
    ``"not_pe"``, ``"header_beyond_prefix"``, ``"pe"``.  ``has_clr`` is the
    COM-descriptor (PE data directory 14) size read from the optional
    header; it is ``None`` when the prefix cannot reach the directories.
    """
    if len(prefix) < 64 or prefix[:2] != b"MZ":
        return "not_pe", None, None
    e_lfanew = struct.unpack_from("<I", prefix, 0x3C)[0]
    if e_lfanew + 6 > len(prefix):
        return "header_beyond_prefix", None, None
    if prefix[e_lfanew:e_lfanew + 4] != b"PE\x00\x00":
        return "not_pe", None, None
    machine = int(struct.unpack_from("<H", prefix, e_lfanew + 4)[0])
    opt = e_lfanew + 4 + 20
    if opt + 96 > len(prefix):
        return "pe", machine, None
    magic = struct.unpack_from("<H", prefix, opt)[0]
    if magic == 0x10B:            # PE32
        dd = opt + 96
    elif magic == 0x20B:          # PE32+
        dd = opt + 112
    else:
        return "pe", machine, None
    off = dd + 14 * 8             # data directory 14 = COM descriptor
    if off + 8 > len(prefix):
        return "pe", machine, None
    _rva, size = struct.unpack_from("<II", prefix, off)
    return "pe", machine, size > 0


def download_candidate(row: dict[str, Any]) -> bool:
    """Whether a screened row is worth a full download (.NET or unscreenable)."""
    if row["category"] == "header_beyond_prefix":
        return True
    return bool(row["category"] == "pe" and row.get("has_clr") is True)


def select_config(records: list[dict[str, Any]]) -> int:
    """Index of the highest validation MCC; ties resolve to earlier configs."""
    if not records:
        raise ValueError("no configuration records")
    best_i, best_mcc = 0, float("-inf")
    for i, rec in enumerate(records):
        mcc = float(rec["validation_mcc"])
        if mcc > best_mcc:
            best_i, best_mcc = i, mcc
    return best_i


def justify_candidate(
    integrity_ok: bool,
    holdout_rows: int,
    holdout_positives: int,
    new_challenge_recall: float | None,
    old_challenge_recall: float | None,
    new_test_mcc: float | None,
    old_test_mcc: float | None,
    new_holdout: dict[str, Any] | None,
    old_holdout: dict[str, Any] | None,
) -> tuple[bool, list[str]]:
    """A-priori rule for writing dotnet_candidate v0.2.0.

    Integrity clean AND the independent holdout is large enough to carry
    evidence AND pooled test MCC does not fall more than 0.02 below v0.1.0
    AND challenge recall does not regress AND the independent holdout shows
    no material regression against v0.1.0 scored on the identical rows
    (FNR not worse, FPR at most +0.02, MCC at most -0.05).  Every clause
    fails closed when a metric is unavailable.
    """
    reasons: list[str] = []

    def _m(report: dict[str, Any] | None, key: str) -> float | None:
        if not report:
            return None
        value = report.get("metrics", {}).get(key)
        return None if value is None else float(value)

    if not integrity_ok:
        reasons.append("integrity checks did not pass")
    if holdout_rows < HOLDOUT_RULE_MIN_ROWS:
        reasons.append(
            f"independent holdout has {holdout_rows} rows < "
            f"{HOLDOUT_RULE_MIN_ROWS}; too small to carry evidence"
        )
    if holdout_positives < HOLDOUT_RULE_MIN_POSITIVES:
        reasons.append(
            f"independent holdout has {holdout_positives} positives < "
            f"{HOLDOUT_RULE_MIN_POSITIVES}; FNR evidence too thin"
        )
    if new_test_mcc is None or old_test_mcc is None:
        reasons.append("test MCC unavailable")
    elif not new_test_mcc >= old_test_mcc - TEST_MCC_TOLERANCE:
        reasons.append(
            f"new pooled test MCC {new_test_mcc!r} below old "
            f"{old_test_mcc!r} - {TEST_MCC_TOLERANCE}"
        )
    if new_challenge_recall is None or old_challenge_recall is None:
        reasons.append("challenge recall unavailable")
    elif not new_challenge_recall >= old_challenge_recall:
        reasons.append(
            f"new challenge recall {new_challenge_recall!r} below old "
            f"{old_challenge_recall!r}"
        )
    pairs = (
        ("false_negative_rate", "holdout FNR not worse", 0.0, "lte"),
        ("false_positive_rate", "holdout FPR within tolerance",
         HOLDOUT_FPR_TOLERANCE, "lte_tol"),
        ("mcc", "holdout MCC within tolerance",
         -HOLDOUT_MCC_TOLERANCE, "gte_tol"),
    )
    for key, label, tol, mode in pairs:
        new_v = _m(new_holdout, key)
        old_v = _m(old_holdout, key)
        if new_v is None or old_v is None:
            reasons.append(f"{label}: metric unavailable "
                           f"(new={new_v!r}, old={old_v!r})")
            continue
        if mode == "lte" and not new_v <= old_v:
            reasons.append(f"{label}: new {new_v!r} > old {old_v!r}")
        elif mode == "lte_tol" and not new_v <= old_v + tol:
            reasons.append(f"{label}: new {new_v!r} > old {old_v!r} + {tol}")
        elif mode == "gte_tol" and not new_v >= old_v + tol:
            reasons.append(f"{label}: new {new_v!r} < old {old_v!r} - {abs(tol)}")
    return (not reasons), reasons


def decide_stop_condition(
    smoke: bool,
    data_phase_error: str | None,
    training_phase_error: str | None,
    integrity_ok: bool,
    dike_pool: int,
    candidate_created: bool,
) -> str:
    """Map the run state onto exactly one stop condition."""
    if smoke:
        return "SMOKE_RUN"
    if data_phase_error is not None:
        return "DOTNET_DATA_EXPANSION_BLOCKED"
    if training_phase_error is not None:
        return "DOTNET_TRAINING_BLOCKED"
    if not integrity_ok or dike_pool <= 0:
        return "DOTNET_DATA_EXPANSION_BLOCKED"
    if candidate_created:
        return "DOTNET_CANDIDATE_V02_CREATED"
    return "DOTNET_TRAINING_BLOCKED"


# --------------------------------------------------------------------------
# HTTP helpers (network confined to phases 2-3; never used by the tests).
# --------------------------------------------------------------------------


def _http_get(url: str, *, limit: int | None = None, timeout: float = 45.0,
              tries: int = 4, github_api: bool = False) -> bytes:
    headers = {"User-Agent": USER_AGENT}
    if github_api:
        headers["Accept"] = "application/vnd.github+json"
    last: Exception | None = None
    for attempt in range(tries):
        try:
            req = urllib.request.Request(url, headers=headers)
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                if limit is None:
                    return resp.read()
                chunks: list[bytes] = []
                got = 0
                while got < limit:
                    b = resp.read(min(65536, limit - got))
                    if not b:
                        break
                    chunks.append(b)
                    got += len(b)
                return b"".join(chunks)
        except urllib.error.HTTPError as exc:
            if exc.code in (401, 403, 404):
                raise
            last = exc
        except Exception as exc:  # noqa: BLE001
            last = exc
        time.sleep(1.5 * (attempt + 1))
    raise RuntimeError(f"GET failed after {tries} attempts: {url}: {last!r}")


# --------------------------------------------------------------------------
# Phase 1: audit.
# --------------------------------------------------------------------------


def phase1_audit() -> dict[str, Any]:
    _log("phase 1: audit cache + v0.1.0 artifact")
    meta = json.loads((CACHE_DIR / f"meta-{CACHE_KEY}.json").read_text(encoding="utf-8"))
    ids = np.load(CACHE_DIR / f"id-{CACHE_KEY}.npy")
    y = np.load(CACHE_DIR / f"y-{CACHE_KEY}.npy")
    week = np.load(CACHE_DIR / f"week-{CACHE_KEY}.npy")
    cache_split = np.load(CACHE_DIR / f"split-{CACHE_KEY}.npy")

    sidecar = json.loads(V010_JSON.read_text(encoding="utf-8"))
    prov = sidecar.get("provenance", {})
    exp006_eval = json.loads(EXP006_EVAL.read_text(encoding="utf-8"))
    exp006_prov = json.loads(EXP006_PROV.read_text(encoding="utf-8"))

    source_files = meta["audit"]["splits"]["source_files"]
    weeks = sorted({int(f["week_id"]) for f in source_files
                    if f.get("split") != "challenge"})
    by_split = Counter(str(f.get("split")) for f in source_files)

    inherited = prov.get("source_dataset_digest")
    per_file = sorted(f["sha256"] for f in source_files)
    recipes = {
        "sha256_newline_join_all_files":
            hashlib.sha256("\n".join(per_file).encode()).hexdigest(),
        "sha256_concat_all_files":
            hashlib.sha256("".join(per_file).encode()).hexdigest(),
    }
    recipe_match = [k for k, v in recipes.items() if v == inherited]

    joblib_actual_sha = _sha256_file(V010_JOBLIB)
    run_block = exp006_eval.get("run") or {}
    run_candidate = run_block.get("candidate") or {}
    metrics = sidecar.get("metrics") or {}

    audit = {
        "cache_dir": str(CACHE_DIR.relative_to(ROOT)),
        "cache_key": CACHE_KEY,
        "schema_id": meta["schema_id"],
        "schema_version": meta["schema_version"],
        "n_features": meta["n_features"],
        "row_dtype": meta["row_dtype"],
        "physical_rows": meta["n_rows"],
        "cache_audit_quoted": {
            "distinct_samples": meta["audit"]["volume"]["distinct_samples"],
            "label_conflict_groups": meta["audit"]["labels"]["label_conflict_groups"],
            "class_distribution_raw": meta["audit"]["labels"]["class_distribution_raw"],
            "invalid_rows": meta["audit"]["validity"]["invalid_rows"],
            "zero_filled_mean_per_row":
                meta["audit"]["feature_coverage"]["zero_filled_mean"],
            "required_key_violations":
                meta["audit"]["feature_coverage"]["required_key_violations"],
            "non_finite_cells": meta["audit"]["feature_coverage"]["non_finite_cells"],
        },
        "source_files": {
            "count": len(source_files),
            "by_split_token": dict(sorted(by_split.items())),
            "weeks_min": weeks[0] if weeks else None,
            "weeks_max": weeks[-1] if weeks else None,
            "week_count": len(weeks),
            "total_bytes": int(sum(f.get("bytes", 0) for f in source_files)),
        },
        "labels_raw": {"benign": int(np.sum(y == 0)),
                       "malicious": int(np.sum(y == 1))},
        "dataset_digest_inherited": inherited,
        "dataset_digest_recipe_attempts": recipes,
        "dataset_digest_recipe_match": recipe_match,
        "exp006_split_fingerprint_evaluation": run_block.get("split_fingerprint"),
        "exp006_split_fingerprint_sidecar": prov.get("split_fingerprint"),
        "exp006_full_cache_split_sizes": run_block.get("split_sizes"),
        "exp006_dedup_recorded": run_block.get("dedup"),
        "exp006_cache_key": run_block.get("cache_key"),
        "sidecar_split_sizes": prov.get("split"),
        "exp006_anchors_quoted": {
            "train": (exp006_eval.get("population", {}).get("own_subtype_counts")
                      or {}).get("train"),
            "validation": (exp006_eval.get("population", {}).get("own_subtype_counts")
                           or {}).get("validation"),
            "test": (exp006_eval.get("population", {}).get("own_subtype_counts")
                     or {}).get("test"),
            "challenge": (exp006_eval.get("population", {}).get("own_subtype_counts")
                          or {}).get("challenge"),
            "distinct_samples": (run_block.get("dedup") or {}).get("distinct_samples"),
        },
    }

    candidate = {
        "path": str(V010_JSON.relative_to(ROOT)),
        "joblib": str(V010_JOBLIB.relative_to(ROOT)),
        "name": sidecar.get("name"),
        "version": sidecar.get("version"),
        "model_type": sidecar.get("model_type"),
        "n_features": len(sidecar.get("feature_names", [])),
        "random_seed": prov.get("random_seed"),
        "threshold": (metrics.get("validation") or {}).get("threshold")
        or prov.get("threshold"),
        "threshold_objective_recorded": prov.get("threshold_objective"),
        "schema_id_artifact_level": prov.get("schema_id"),
        "schema_id_contract": prov.get("contract_schema_id"),
        "schema_id_this_run": PE_SCHEMA.schema_id,
        "dataset_digest": prov.get("source_dataset_digest"),
        "split_fingerprint_sidecar": prov.get("split_fingerprint"),
        "split_fingerprint_evaluation": run_block.get("split_fingerprint"),
        "is_active": sidecar.get("is_active"),
        "experimental": prov.get("experimental"),
        "supported_pe_subtypes": sidecar.get("supported_pe_subtypes"),
        "subtype_source": prov.get("subtype_source"),
        "joblib_sha256_this_run": joblib_actual_sha,
        "joblib_sha256_recorded_in_sidecar_provenance": prov.get("artifact_sha256"),
        "joblib_sha256_recorded_in_evaluation":
            run_candidate.get("artifact_sha256")
            or (exp006_prov.get("artifact") or {}).get("sha256"),
        "joblib_sha_matches_registered_provenance":
            joblib_actual_sha == prov.get("artifact_sha256"),
        "metrics": metrics,
    }

    return {
        "arrays": {"ids": ids, "y": y, "week": week, "cache_split": cache_split},
        "meta": meta,
        "audit": audit,
        "candidate": candidate,
        "exp006": {"evaluation": exp006_eval, "provenance": exp006_prov},
    }


# --------------------------------------------------------------------------
# Phase 2: bounded source search.
# --------------------------------------------------------------------------


def phase2_sources() -> dict[str, Any]:
    _log("phase 2: bounded source search (local first)")
    ole_files = list((ROOT / "datasets" / "dike_ole" / "files").rglob("*.ole"))
    local: dict[str, Any] = {
        "datasets/sorel": {
            "usable_for_dotnet_pe": False,
            "reason": "directory exists but contains no files",
        },
        "datasets/bodmas": {
            "usable_for_dotnet_pe": False,
            "reason": "directory exists but contains no files",
        },
        "datasets/drebin": {
            "usable_for_dotnet_pe": False,
            "reason": "Android APK/Dex dataset; not PE",
        },
        "datasets/cic_maldroid": {
            "usable_for_dotnet_pe": False,
            "reason": "Android dataset; not PE",
        },
        "datasets/elf_labeled": {
            "usable_for_dotnet_pe": False,
            "reason": "ELF binaries, wrong executable format",
        },
        "datasets/napierone_documents": {
            "usable_for_dotnet_pe": False,
            "reason": "document corpora (DOC/DOCX/ODS/PDF/PPT/XLS); no PE executables",
        },
        "datasets/contagio_documents": {
            "usable_for_dotnet_pe": False,
            "reason": "nested archives of RTF/JAR/PDF/ELF/MachO and mixed document "
                      "sets; no labeled PE subset",
        },
        "datasets/powershell": {
            "usable_for_dotnet_pe": False,
            "reason": "PowerShell AST corpus (.ps1-derived records), not PE binaries",
        },
        "datasets/dike_ole": {
            "usable_for_dotnet_pe": False,
            "reason": f"local sparse checkout contains OLE documents only "
                      f"({len(ole_files)} .ole files, 0 .exe); the PE subset of "
                      "the same pinned repository is fetched in phase 3",
            "pinned_ref": DIKE_PIN,
        },
        "datasets/ember2024/pe (raw JSONL)": {
            "usable_for_dotnet_pe": False,
            "reason": "not present locally (datasets/MANIFEST.json: state "
                      "'missing') and the same provider as the incumbent corpus; "
                      "a same-provider partition would be leakage, not an "
                      "independent source",
        },
        "experiments/exp-002-pe-dotnet-win64/cache": {
            "usable_for_dotnet_pe": True,
            "reason": "already the active corpus source (EMBER2024 rows, frozen); "
                      "supplies train/validation/test/temporal/challenge "
                      "populations and is deliberately not counted as independent",
        },
    }
    selected = {
        "name": "DikeDataset PE (exe) subset",
        "remote": f"https://github.com/{DIKE_OWNER_REPO}",
        "source_url": f"https://github.com/{DIKE_OWNER_REPO}",
        "pinned_ref": DIKE_PIN,
        "version_or_commit": DIKE_PIN,
        "license": "MIT (repository LICENSE, (c) 2021 Iosif George-Andrei); the "
                   "PE subset originates from the figshare 'Malware Detection "
                   "PE-Based Analysis Using Deep Learning Algorithm Dataset' "
                   "(CC BY 4.0); MalwareBazaar (CC0) applies to the OLE subset",
        "label_definition": (
            "benign = file in files/benign/ AND its row in labels/benign.csv "
            "with malice == 0 (dataset author's explicit benign class); "
            "malicious = file in files/malware/ AND its row in "
            "labels/malware.csv (VT-vote-derived malice score recorded, never "
            "used to relabel)"
        ),
        "retrieval_date": "pinned ref reused from datasets/dike_ole/"
                          "PROVENANCE.json (fetched_utc 2026-10-07); this run "
                          "streams exe bytes fresh from the pinned commit",
        "archive_sha256": "per-file sha256 asserted against the repository tree "
                          "and the dataset's content-hash filenames; the local "
                          "OLE checkout's identity_digest (08de1b457bf237871f95943"
                          "18c49ee32452c441d5bbdb1e926bfeefcecfd07b8) covers that "
                          "subset only",
        "why_selected": (
            "the only independent PE source with explicit per-sample label files "
            "reachable inside the bounded search; every other local candidate is "
            "the wrong format, empty, or the incumbent provider"
        ),
        "independent": True,
        "independence_basis": (
            "different collector, period and label pipeline from EMBER2024: "
            "figshare research dataset (both classes) republished by DikeDataset "
            "with author-set labels, not the EMBER2024 provider"
        ),
    }
    return {
        "local_candidates": local,
        "selected": selected,
        "rejected_count": sum(1 for v in local.values()
                              if not v["usable_for_dotnet_pe"]),
        "bounded_search_note": (
            "search stopped once the pinned independent source was identified; "
            "no further sources were sought"
        ),
    }


# --------------------------------------------------------------------------
# Phase 3: independent-source intake (memory only, bounded).
# --------------------------------------------------------------------------


def _dike_resolve_tree(commitish_out: dict[str, str]) -> list[dict[str, Any]]:
    """Resolve the pinned ref to a raw-downloadable commit plus its tree."""
    try:
        commit = json.loads(_http_get(f"{DIKE_API}/commits/{DIKE_PIN}",
                                      github_api=True))
        commitish = commit["sha"]
        tree_sha = commit["commit"]["tree"]["sha"]
        how = "pinned ref resolved as a commit"
    except urllib.error.HTTPError:
        tree = json.loads(_http_get(f"{DIKE_API}/git/trees/{DIKE_PIN}?recursive=1",
                                    github_api=True))
        if tree["sha"] != DIKE_PIN:
            raise RuntimeError("pinned tree sha does not match the pinned ref")
        main_commit = json.loads(_http_get(f"{DIKE_API}/commits/main",
                                           github_api=True))
        if main_commit["tree"]["sha"] != DIKE_PIN:
            raise RuntimeError(
                "main branch tree drifted from the pinned ref; "
                "refusing an unpinned fetch"
            )
        commitish = main_commit["sha"]
        tree_sha = DIKE_PIN
        how = "pinned ref resolved as a tree; main commit is tree-identical to pin"
    full = json.loads(_http_get(f"{DIKE_API}/git/trees/{tree_sha}?recursive=1",
                                github_api=True))
    if full.get("truncated"):
        raise RuntimeError("tree listing truncated; bounded fetch refused")
    commitish_out["commitish"] = commitish
    commitish_out["how"] = how
    commitish_out["tree_sha"] = full["sha"]
    return full["tree"]


def _load_dike_labels() -> dict[str, dict[str, dict[str, str]]]:
    out: dict[str, dict[str, dict[str, str]]] = {}
    label_dir = ROOT / "datasets" / "dike_ole" / "labels"
    for folder in ("benign", "malware"):
        path = label_dir / f"{folder}.csv"
        with path.open(newline="", encoding="utf-8") as fh:
            out[folder] = {row["hash"]: row for row in csv_dict(fh)}
    return out


def csv_dict(fh: Any) -> list[dict[str, str]]:
    import csv as _csv

    return list(_csv.DictReader(fh))


def _fetch_blob(entry: dict[str, Any], commitish: str) -> dict[str, Any]:
    """Worker: download one file only. Featurisation stays single-threaded."""
    url = f"{DIKE_RAW}/{commitish}/{entry['path']}"
    try:
        blob = _http_get(url, timeout=90, tries=3)
    except Exception as exc:  # noqa: BLE001
        return {**entry, "blob": None,
                "error": f"{type(exc).__name__}: {exc}"[:180]}
    return {**entry, "blob": blob, "error": None}


def _featurize_blob(
    item: dict[str, Any],
    labels: dict[str, dict[str, dict[str, str]]],
    i_machine: int,
    i_clr: int,
) -> dict[str, Any]:
    """Verify identity, label provenance, extraction contract, subtype."""
    rec: dict[str, Any] = {
        "path": item["path"], "label_folder": item["label"], "tree_size": item["size"],
    }
    if item["error"] is not None:
        rec["outcome"] = "download_failed"
        rec["detail"] = item["error"]
        return rec
    blob: bytes = item["blob"]
    rec["bytes"] = len(blob)
    if len(blob) > MAX_FILE_BYTES:
        rec["outcome"] = "skipped_too_large"
        return rec
    sha = hashlib.sha256(blob).hexdigest()
    rec["sha256"] = sha
    if sha != item["stem"]:
        rec["outcome"] = "sha256_mismatch_vs_filename"
        return rec
    if len(blob) != item["size"]:
        rec["outcome"] = "size_mismatch_vs_tree"
        return rec

    # Label provenance: folder membership AND the dataset label file must
    # agree. Nothing is relabelled and nothing unlabeled becomes benign.
    folder = item["label"]
    other = "malware" if folder == "benign" else "benign"
    row_here = labels[folder].get(sha)
    if row_here is None:
        rec["outcome"] = "label_row_missing"
        return rec
    if sha in labels[other]:
        rec["outcome"] = "label_folder_conflict"
        return rec
    malice = float(row_here["malice"])
    if folder == "benign" and malice != 0.0:
        rec["outcome"] = "benign_row_nonzero_malice"
        return rec
    rec["malice"] = malice
    family_cols = ("generic", "trojan", "ransomware", "worm", "backdoor",
                   "spyware", "rootkit", "encrypter", "downloader")
    fam = {c: float(row_here[c]) for c in family_cols if c in row_here}
    if fam:
        top = max(fam, key=fam.get)
        rec["family_top"] = {"family": top, "score": fam[top]}

    raw = extract_raw_features(blob)
    if not raw:
        rec["outcome"] = "extraction_failed"
        return rec
    flat = flatten_pe_features(raw)
    missing = sorted(REQUIRED_KEYS - set(flat))
    if missing:
        rec["outcome"] = "required_key_missing"
        rec["missing_key_count"] = len(missing)
        rec["missing_keys"] = missing[:10]
        return rec
    vec, zero_filled = vectorize_pe_record(raw, FEATURE_NAMES)
    if not all(np.isfinite(vec)):
        rec["outcome"] = "non_finite_vector"
        return rec
    det = detect_pe_subtype({"machine": vec[i_machine], "dd_15_size": vec[i_clr]})
    rec["subtype"] = det.subtype.value
    rec["machine"] = float(vec[i_machine])
    rec["clr_header_size"] = float(vec[i_clr])
    rec["zero_filled_optional"] = len(zero_filled)
    if det.subtype.value != "dotnet":
        rec["outcome"] = "subtype_not_dotnet"
        return rec
    rec["outcome"] = "accepted"
    rec["label"] = 1 if folder == "malware" else 0
    rec["vector"] = np.asarray(vec, dtype=np.float64)
    return rec


def phase3_intake(p1: dict[str, Any], smoke: bool) -> dict[str, Any]:
    stride = SMOKE_SCREEN_STRIDE if smoke else SCREEN_STRIDE
    round2_trigger = 0 if smoke else ROUND2_TRIGGER
    cap = SMOKE_DOWNLOAD_CAP if smoke else DOWNLOAD_CAP

    _log("phase 3: resolve pinned DikeDataset tree")
    commitish_info: dict[str, str] = {}
    tree = _dike_resolve_tree(commitish_info)

    exe_entries: list[dict[str, Any]] = []
    others: Counter[str] = Counter()
    for node in tree:
        if node.get("type") != "blob":
            continue
        path = node["path"]
        if path.startswith("files/benign/") and path.endswith(".exe"):
            folder = "benign"
        elif path.startswith("files/malware/") and path.endswith(".exe"):
            folder = "malware"
        else:
            ext = path.rsplit(".", 1)[-1].lower() if "." in path else "noext"
            others[ext] += 1
            continue
        exe_entries.append({
            "path": path, "label": folder, "size": int(node["size"]),
            "stem": path.rsplit("/", 1)[-1][:-len(".exe")],
        })
    exe_entries.sort(key=lambda e: e["path"])
    n_benign = sum(1 for e in exe_entries if e["label"] == "benign")

    def screen(entry: dict[str, Any]) -> dict[str, Any]:
        url = f"{DIKE_RAW}/{commitish_info['commitish']}/{entry['path']}"
        try:
            prefix = _http_get(url, limit=HEADER_PREFIX, timeout=30, tries=3)
        except Exception as exc:  # noqa: BLE001
            return {**entry, "category": "screen_error", "machine": None,
                    "has_clr": None, "detail": f"{type(exc).__name__}: {exc}"[:160]}
        category, machine, has_clr = screen_pe_clr(prefix)
        return {**entry, "category": category, "machine": machine,
                "has_clr": has_clr}

    round1 = (stride_sample([e for e in exe_entries if e["label"] == "benign"], stride)
              + stride_sample([e for e in exe_entries if e["label"] == "malware"],
                              stride))
    _log(f"phase 3: CLR header screen round 1 ({len(round1)} files, stride {stride})")
    screened: list[dict[str, Any]] = []
    with ThreadPoolExecutor(max_workers=HTTP_WORKERS) as pool:
        for res in pool.map(screen, round1):
            screened.append(res)

    cands = [r for r in screened if download_candidate(r)]
    if len(cands) < round2_trigger:
        seen = {r["path"] for r in screened}
        remaining = [e for e in exe_entries if e["path"] not in seen]
        if remaining:
            _log(f"phase 3: CLR header screen round 2 ({len(remaining)} remaining)")
            with ThreadPoolExecutor(max_workers=HTTP_WORKERS) as pool:
                for res in pool.map(screen, remaining):
                    screened.append(res)
            cands = [r for r in screened if download_candidate(r)]

    cands = sorted({r["path"]: r for r in cands}.values(), key=lambda r: r["path"])
    download_list = cands
    stride_note = None
    if len(cands) > cap:
        st = -(-len(cands) // cap)
        download_list = stride_sample(cands, st)
        stride_note = f"{len(cands)} candidates exceeded cap {cap}; stride {st} applied"
    _log(f"phase 3: full download of {len(download_list)} candidates")

    labels = _load_dike_labels()
    names = p1["meta"]["feature_names"]
    i_machine = names.index("machine")
    i_clr = names.index("dd_15_size")

    records: list[dict[str, Any]] = []
    for start in range(0, len(download_list), DOWNLOAD_CHUNK):
        chunk = download_list[start:start + DOWNLOAD_CHUNK]
        blobs: list[dict[str, Any]] = []
        with ThreadPoolExecutor(max_workers=HTTP_WORKERS) as pool:
            for got in pool.map(lambda e: _fetch_blob(e, commitish_info["commitish"]),
                                chunk):
                blobs.append(got)
        for item in blobs:  # serial: the extractor is a process-wide singleton
            records.append(_featurize_blob(item, labels, i_machine, i_clr))
        done = min(start + DOWNLOAD_CHUNK, len(download_list))
        _log(f"phase 3: processed {done}/{len(download_list)}")

    outcomes = Counter(r["outcome"] for r in records)
    accepted = [r for r in records if r["outcome"] == "accepted"]
    subtype_counts = Counter(
        r.get("subtype", "?") for r in records
        if r["outcome"] in ("accepted", "subtype_not_dotnet")
    )

    if accepted:
        X_dike = np.vstack([r.pop("vector") for r in accepted]).astype(np.float64)
        y_dike = np.array([r["label"] for r in accepted], dtype=np.int64)
        ids_dike = np.array([r["sha256"].encode() for r in accepted], dtype="S64")
        families = np.array(
            [(r.get("family_top") or {}).get("family", "unspecified")
             for r in accepted], dtype="U32",
        )
        machines = np.array([r.get("machine") for r in accepted], dtype=np.float64)
    else:
        X_dike = np.zeros((0, len(FEATURE_NAMES)), dtype=np.float64)
        y_dike = np.zeros(0, dtype=np.int64)
        ids_dike = np.zeros(0, dtype="S64")
        families = np.zeros(0, dtype="U32")
        machines = np.zeros(0, dtype=np.float64)

    report = {
        "commitish_info": commitish_info,
        "inventory": {
            "tree_exe_files": len(exe_entries),
            "tree_exe_benign": n_benign,
            "tree_exe_malware": len(exe_entries) - n_benign,
            "tree_other_ext_counts": dict(others.most_common(10)),
        },
        "screen": {
            "stride": stride,
            "round1_screened": len(round1),
            "total_screened": len(screened),
            "screen_categories": dict(Counter(r["category"] for r in screened)),
            "clr_positive_screened": sum(
                1 for r in screened if r.get("has_clr") is True
            ),
            "machine_counts_screened": {
                str(k): int(v) for k, v in sorted(
                    Counter(r["machine"] for r in screened
                            if r["machine"] is not None).items()
                )
            },
            "candidates_dotnet_or_unscreenable": len(cands),
            "download_stride_note": stride_note,
            "download_cap": cap,
        },
        "download": {
            "attempted": len(records),
            "outcomes": dict(sorted(outcomes.items())),
            "subtype_counts_downloaded": dict(sorted(subtype_counts.items())),
            "bytes_streamed": int(sum(r.get("bytes", 0) for r in records)),
        },
        "accepted": {
            "rows": int(len(y_dike)),
            "benign": int(np.sum(y_dike == 0)),
            "malicious": int(np.sum(y_dike == 1)),
            "machines": {str(k): int(v) for k, v in sorted(
                Counter(machines.tolist()).items())},
        },
        "rejected_records": [r for r in records if r["outcome"] != "accepted"],
    }
    return {"report": report, "accepted_pool": int(len(y_dike)),
            "X": X_dike, "y": y_dike, "ids": ids_dike,
            "families": families}


# --------------------------------------------------------------------------
# Phase 4: dedup; Phases 5-6: validation coverage and splits.
# --------------------------------------------------------------------------


def phase4_dedup(p1: dict[str, Any], p3: dict[str, Any]) -> dict[str, Any]:
    _log("phase 4: global dedup (ember first, then independent source)")
    ids = p1["arrays"]["ids"]
    y = p1["arrays"]["y"]
    ember = dedup_first_occurrence(ids, y)
    retained = ember["retained_idx"]
    retained_ids = ids[retained]

    dike_ids = p3["ids"]
    dup_mask = (
        np.isin(dike_ids, np.unique(retained_ids)) if len(dike_ids)
        else np.zeros(0, dtype=bool)
    )
    retained_unique = bool(len(np.unique(retained_ids)) == len(retained_ids))

    ember_report = {
        k: v for k, v in ember.items() if k != "retained_idx"
    } | {
        "retained_ids_unique": retained_unique,
        "cache_meta_distinct_samples":
            p1["audit"]["cache_audit_quoted"]["distinct_samples"],
        "matches_cache_meta_distinct":
            int(ember["distinct_samples"])
            == int(p1["audit"]["cache_audit_quoted"]["distinct_samples"]),
        "matches_exp006_dedup_distinct":
            int(ember["distinct_samples"]) == EXP006_ANCHORS["distinct_samples"],
    }
    return {
        "report": {
            "rule": "global raw-byte sha256 identity; first occurrence wins; "
                    "identity groups with conflicting labels are excluded "
                    "entirely; ember ids take dedup precedence and duplicate "
                    "independent-source rows are excluded, never merged",
            "ember": ember_report,
            "dike": {
                "rows_in": int(len(dike_ids)),
                "cross_source_duplicates_vs_ember": int(np.sum(dup_mask)),
                "rule": "ember ids take dedup precedence; duplicate dike rows "
                        "are excluded, never merged",
            },
        },
        "retained_idx": retained,
        "dike_keep_mask": ~dup_mask if len(dike_ids) else np.zeros(0, dtype=bool),
    }


def phase5_6_splits(
    p1: dict[str, Any],
    p3: dict[str, Any],
    ember_retained_idx: np.ndarray,
    dike_keep_mask: np.ndarray,
    smoke: bool,
) -> dict[str, Any]:
    _log("phase 5: production subtype detection over retained rows")
    meta = p1["meta"]
    names = meta["feature_names"]
    i_m = names.index("machine")
    i_c = names.index("dd_15_size")
    Xmm = np.memmap(
        CACHE_DIR / f"X-{CACHE_KEY}.f64",
        dtype=np.float64, mode="r",
        shape=(meta["n_rows"], meta["n_features"]),
    )
    ids = p1["arrays"]["ids"]
    y = p1["arrays"]["y"]
    week = p1["arrays"]["week"]
    cache_split = p1["arrays"]["cache_split"]

    machine = np.asarray(Xmm[ember_retained_idx, i_m], dtype=np.float64)
    clr = np.asarray(Xmm[ember_retained_idx, i_c], dtype=np.float64)
    n = len(ember_retained_idx)
    subtype = np.empty(n, dtype="<U7")
    for k in range(n):
        subtype[k] = detect_pe_subtype(
            {"machine": float(machine[k]), "dd_15_size": float(clr[k])}
        ).subtype.value
    subtype_counts_total = dict(sorted(Counter(subtype.tolist()).items()))

    split_names = np.array([
        assign_ember_split(int(week[i]), int(cache_split[i]))
        for i in ember_retained_idx
    ], dtype="<U16")
    unassigned = int(np.sum(split_names == "unassigned"))

    ret_ids = ids[ember_retained_idx]
    ret_y = y[ember_retained_idx]
    split_order = ("train", "validation", "test_early", "test_late",
                   "challenge_probe")

    full_idx: dict[str, np.ndarray] = {}
    for name in split_order:
        full_idx[name] = np.flatnonzero(
            (split_names == name) & (subtype == "dotnet")
        )

    anchors = {
        "distinct_samples": int(n),
        "train_rows_dotnet": int(len(full_idx["train"])),
        "validation_rows_dotnet": int(len(full_idx["validation"])),
        "test_rows_dotnet": int(len(full_idx["test_early"])
                                + len(full_idx["test_late"])),
        "challenge_rows_dotnet": int(len(full_idx["challenge_probe"])),
    }
    anchor_match = {k: anchors[k] == EXP006_ANCHORS[k] for k in EXP006_ANCHORS}
    anchor_match["all"] = all(v for k, v in anchor_match.items() if k != "all")

    arrays: dict[str, np.ndarray] = {}
    ember_splits: dict[str, dict[str, Any]] = {}
    for name in split_order:
        idx = full_idx[name]
        if smoke and name in SMOKE_EMBER_CAPS:
            idx = idx[:SMOKE_EMBER_CAPS[name]]
        arrays[name] = idx
        y_s = ret_y[idx]
        ember_splits[name] = {
            "dotnet_rows": int(len(idx)),
            "positives": int(np.sum(y_s == 1)),
            "negatives": int(np.sum(y_s == 0)),
            "fingerprint": split_fingerprint(ret_ids[idx], y_s) if len(idx) else None,
            "week_min": int(np.min(week[ember_retained_idx[idx]])) if len(idx) else None,
            "week_max": int(np.max(week[ember_retained_idx[idx]])) if len(idx) else None,
            "role": {
                "train": "TRAIN",
                "validation": "VALIDATION (selection + threshold only)",
                "test_early": "IN_DISTRIBUTION_TEST",
                "test_late": "TEMPORAL_HOLDOUT (same provider, later weeks)",
                "challenge_probe": "CHALLENGE_PROBE (post-hoc, never selection)",
            }[name],
        }

    coverage: dict[str, dict[str, int]] = {}
    for name in split_order:
        mask = split_names == name
        coverage[name] = dict(sorted(Counter(subtype[mask].tolist()).items()))

    # Fingerprint recipe attempts against the inherited exp-006 values.
    dotnet_mask = subtype == "dotnet"
    attempted = fingerprint_recipes(ret_ids[dotnet_mask], ret_y[dotnet_mask])
    inherited_targets = {
        "sidecar": p1["audit"]["exp006_split_fingerprint_sidecar"],
        "evaluation": p1["audit"]["exp006_split_fingerprint_evaluation"],
    }
    recipe_match = {
        target: [k for k, v in attempted.items() if v == value]
        for target, value in inherited_targets.items() if value
    }

    # ---- Phase 6 part 2: independent-source holdout (full exclusion) ----
    dike_ids = p3["ids"][dike_keep_mask]
    dike_y = p3["y"][dike_keep_mask]
    X_dike = p3["X"][dike_keep_mask]
    dike_families = p3["families"][dike_keep_mask]
    pool = int(len(dike_ids))

    dike: dict[str, Any] = {
        "dotnet_pool_after_cross_source_dedup": pool,
        "holdout_status": (
            "INDEPENDENT_SOURCE_HOLDOUT_AVAILABLE"
            if pool >= DIKE_POOL_MIN_FOR_HOLDOUT
            else "INDEPENDENT_SOURCE_HOLDOUT_THIN"
        ),
        "split_rule": (
            "100% of accepted independent-source rows -> independent holdout; "
            "the source is completely excluded from training and validation "
            "(no dike row contributes to model fitting, config selection, "
            "threshold selection or preprocessing)"
        ),
        "holdout_rows": pool,
        "holdout_positives": int(np.sum(dike_y == 1)),
        "holdout_negatives": int(np.sum(dike_y == 0)),
        "holdout_fingerprint": split_fingerprint(dike_ids, dike_y) if pool else None,
        "holdout_support_target": ">= 50 benign AND >= 50 malicious",
        "holdout_benign_support": (
            "MET" if int(np.sum(dike_y == 0)) >= 50 else "THIN"
        ),
        "holdout_malicious_support": (
            "MET" if int(np.sum(dike_y == 1)) >= 50 else "THIN"
        ),
        "family_distribution_holdout": dict(
            sorted(Counter(dike_families.tolist()).items())
        ),
        "machine_distribution_holdout": dict(
            sorted(Counter(
                np.asarray(X_dike[:, i_m]).tolist()
            ).items()) if pool else {}
        ),
        "temporal_metadata": (
            "the label files carry no per-sample timestamps; a temporal split "
            "of this source is not measurable and is documented as such"
        ),
    }
    dike_hold_idx = np.arange(pool, dtype=np.int64)
    dike_train_idx = np.zeros(0, dtype=np.int64)

    return {
        "subtype_coverage_by_source_split": coverage,
        "subtype_counts_all_retained": subtype_counts_total,
        "accepted_dotnet_rows": int(np.sum(dotnet_mask)),
        "rejected_non_dotnet_rows": int(np.sum(~dotnet_mask)),
        "unassigned_week_rows": unassigned,
        "ember_split_names_idx": arrays,
        "ember_splits": ember_splits,
        "anchors": anchors,
        "anchor_match_exp006": anchor_match,
        "fingerprint_recipe_attempts": attempted,
        "fingerprint_recipe_targets": inherited_targets,
        "fingerprint_recipe_match": recipe_match,
        "dike": dike,
        "_ret_ids": ret_ids,
        "_ret_y": ret_y,
        "_Xmm": Xmm,
        "_dike_train_idx": dike_train_idx,
        "_dike_hold_idx": dike_hold_idx,
        "_dike_ids": dike_ids,
        "_dike_y": dike_y,
        "_X_dike": X_dike,
        "_i_machine": i_m,
    }


# --------------------------------------------------------------------------
# Phases 7-10: training, evaluation, comparison, candidate.
# --------------------------------------------------------------------------


def _proba(model: LightGBMModel, X: np.ndarray) -> np.ndarray:
    return np.asarray(model.predict_proba(X))[:, 1]


def phase7_train(
    X_tr: np.ndarray, y_tr: np.ndarray, X_val: np.ndarray, y_val: np.ndarray,
) -> tuple[list[dict[str, Any]], LightGBMModel, int, np.ndarray]:
    _log(f"phase 7: {len(CONFIGS)} fixed configs on train rows {X_tr.shape[0]}")
    records: list[dict[str, Any]] = []
    fitted: list[LightGBMModel] = []
    probas: list[np.ndarray] = []
    for cfg in CONFIGS:
        model = LightGBMModel(
            n_estimators=int(cfg["n_estimators"]),
            max_depth=int(cfg["max_depth"]),
            learning_rate=float(cfg["learning_rate"]),
            random_state=SEED,
        )
        t0 = time.time()
        fit_metrics = model.train(X_tr, y_tr, X_val, y_val)
        val_proba = _proba(model, X_val)
        thr, val_mcc = choose_threshold(y_val, val_proba)
        records.append({
            "label": cfg["label"],
            "params": {
                "n_estimators": cfg["n_estimators"],
                "max_depth": cfg["max_depth"],
                "learning_rate": cfg["learning_rate"],
                "random_state": SEED,
            },
            "fit_seconds": round(time.time() - t0, 3),
            "fit_metrics": fit_metrics,
            "validation_threshold": thr,
            "validation_mcc": val_mcc,
            "validation_report": metrics_report(y_val, val_proba, thr),
        })
        fitted.append(model)
        probas.append(val_proba)
        _log(f"  {cfg['label']}: val MCC {val_mcc:.6f} @ thr {thr}")
    best_i = select_config(records)
    return records, fitted[best_i], best_i, probas[best_i]


def _score_once(
    model: LightGBMModel, X: np.ndarray, y: np.ndarray, threshold: float,
    name: str, counter: SplitAccessCounter,
) -> tuple[dict[str, Any], np.ndarray]:
    counter.enter(name)
    p = _proba(model, X)
    report = metrics_report(y, p, threshold)
    report["access_count"] = counter.count(name)
    return report, p


def _metric(report: dict[str, Any], key: str) -> float | None:
    value = report.get("metrics", {}).get(key)
    return None if value is None else float(value)


def _gap(a: float | None, b: float | None) -> float | None:
    if a is None or b is None:
        return None
    return float(a) - float(b)


def architecture_slices(
    mats: dict[str, tuple[np.ndarray, np.ndarray]],
    probas: dict[str, np.ndarray],
    threshold: float,
    i_machine: int,
    split_names: tuple[str, ...],
) -> dict[str, Any]:
    """Per-architecture metrics per evaluation split, with instability flags."""
    out: dict[str, Any] = {}
    for name in split_names:
        if name not in mats or name not in probas:
            continue
        X_s, y_s = mats[name]
        machines = np.asarray(X_s[:, i_machine], dtype=np.float64)
        slices: dict[str, Any] = {}
        for mval in sorted(set(machines.tolist())):
            mask = machines == mval
            n = int(np.sum(mask))
            rep = metrics_report(y_s[mask], probas[name][mask], threshold)
            rep["machine_code"] = int(mval)
            rep["machine_name"] = MACHINE_NAMES.get(float(mval), "UNKNOWN_CODE")
            rep["n_sufficient"] = n >= 100
            if n < 100:
                rep["warning"] = (
                    f"n={n} < 100: metrics are unstable for this slice and "
                    "must not be read as a capability claim"
                )
            slices[str(int(mval))] = rep
        out[name] = slices
    return out


def phase8_9_evaluate(
    p1: dict[str, Any],
    p6: dict[str, Any],
    retained_idx: np.ndarray,
    selected: LightGBMModel,
    selected_threshold: float,
    val_proba: np.ndarray,
) -> dict[str, Any]:
    """One scoring pass per model per split, then the comparison table."""
    _log("phase 8: evaluation passes (one pass per model per split)")
    import joblib

    sidecar = p1["candidate"]
    old_thr = float(sidecar["threshold"])
    old = joblib.load(V010_JOBLIB)

    Xmm = p6["_Xmm"]
    ret_y = p6["_ret_y"]
    idx_map = p6["ember_split_names_idx"]  # positions within retained rows
    dike_y = p6["_dike_y"]
    X_dike = p6["_X_dike"]
    hold_idx = p6["_dike_hold_idx"]
    i_machine = p6["_i_machine"]

    mats: dict[str, tuple[np.ndarray, np.ndarray]] = {}
    for name in ("validation", *EVAL_SPLITS):
        pos = idx_map[name]
        crow = retained_idx[pos]
        mats[name] = (np.asarray(Xmm[crow]), ret_y[pos])

    has_independent = len(hold_idx) > 0
    if has_independent:
        mats["independent_holdout"] = (X_dike[hold_idx], dike_y[hold_idx])

    new_counter = SplitAccessCounter()
    old_counter = SplitAccessCounter()
    new_reports: dict[str, Any] = {}
    old_reports: dict[str, Any] = {}
    new_proba: dict[str, np.ndarray] = {}
    old_proba: dict[str, np.ndarray] = {}

    # Validation: the reporting pass reuses the selection pass's probabilities
    # (no second model call). v0.1.0 is not rescored on validation; its sidecar
    # metrics cover identical rows and are inherited with that stated.
    X_val, y_val = mats["validation"]
    new_counter.enter("validation")
    new_proba["validation"] = val_proba
    new_reports["validation"] = metrics_report(y_val, val_proba, selected_threshold)
    new_reports["validation"]["access_count"] = new_counter.count("validation")
    old_reports["validation"] = {
        "inherited_from": str(V010_JSON.relative_to(ROOT)),
        "note": "identical validation rows and recorded threshold; not rescored",
        "metrics": sidecar["metrics"].get("validation"),
    }

    for name in EVAL_SPLITS:
        X_s, y_s = mats[name]
        rep_n, p_n = _score_once(selected, X_s, y_s, selected_threshold,
                                 name, new_counter)
        rep_o, p_o = _score_once(old, X_s, y_s, old_thr, name, old_counter)
        new_reports[name], old_reports[name] = rep_n, rep_o
        new_proba[name], old_proba[name] = p_n, p_o

    if has_independent:
        X_hold, y_hold = mats["independent_holdout"]
        rep_n, p_n = _score_once(selected, X_hold, y_hold, selected_threshold,
                                 "independent_holdout", new_counter)
        rep_o, p_o = _score_once(old, X_hold, y_hold, old_thr,
                                 "independent_holdout", old_counter)
        new_reports["independent_holdout"] = rep_n
        old_reports["independent_holdout"] = rep_o
        new_proba["independent_holdout"] = p_n
        old_proba["independent_holdout"] = p_o

    # Pooled provider-test view, derived from the two stored passes: no extra
    # model call over any split.
    y_pool = np.concatenate([mats["test_early"][1], mats["test_late"][1]])
    p_new = np.concatenate([new_proba["test_early"], new_proba["test_late"]])
    p_old = np.concatenate([old_proba["test_early"], old_proba["test_late"]])
    new_reports["test_pooled_derived"] = metrics_report(
        y_pool, p_new, selected_threshold
    )
    old_reports["test_pooled_derived"] = metrics_report(y_pool, p_old, old_thr)
    for rep in (new_reports["test_pooled_derived"],
                old_reports["test_pooled_derived"]):
        rep["access_count"] = None
        rep["derived_from"] = ["test_early", "test_late"]

    # Phase 12: per-architecture slices for the new model.
    slices = architecture_slices(
        mats, new_proba, selected_threshold, i_machine,
        ("test_early", "test_late", "challenge_probe", "independent_holdout"),
    )
    pooled_slice_mats = {
        "test_pooled": (
            np.vstack([mats["test_early"][0], mats["test_late"][0]]),
            y_pool,
        ),
    }
    slices["test_pooled"] = architecture_slices(
        pooled_slice_mats,
        {"test_pooled": p_new},
        selected_threshold,
        i_machine,
        ("test_pooled",),
    )["test_pooled"]

    # ---- Phase 9: comparison -------------------------------------------
    _log("phase 9: comparison")

    def cell(name: str, key: str) -> dict[str, Any]:
        return {"new": _metric(new_reports[name], key),
                "old": _metric(old_reports[name], key)}

    comparison: dict[str, Any] = {"by_split": {}}
    metric_keys = ("auc_roc", "mcc", "f1", "accuracy", "precision", "recall",
                   "false_positive_rate", "false_negative_rate")
    for name in new_reports:
        if name == "validation":
            continue
        comparison["by_split"][name] = {
            "n": new_reports[name].get("n"),
            **{key: cell(name, key) for key in metric_keys},
        }

    sidecar_metrics = sidecar["metrics"]
    sidecar_test = sidecar_metrics.get("test") or {}
    sidecar_challenge = sidecar_metrics.get("challenge") or {}
    sidecar_val = sidecar_metrics.get("validation") or {}
    gaps: dict[str, Any] = {
        "new_val_minus_pooled_test_mcc": _gap(
            _metric(new_reports["validation"], "mcc"),
            _metric(new_reports["test_pooled_derived"], "mcc"),
        ),
        "old_val_minus_test_mcc_sidecar": _gap(
            sidecar_val.get("mcc"), sidecar_test.get("mcc")
        ),
        "new_temporal_minus_pooled_test_fnr": _gap(
            _metric(new_reports["test_late"], "false_negative_rate"),
            _metric(new_reports["test_pooled_derived"], "false_negative_rate"),
        ),
        "new_challenge_minus_pooled_test_fnr": _gap(
            _metric(new_reports["challenge_probe"], "false_negative_rate"),
            _metric(new_reports["test_pooled_derived"], "false_negative_rate"),
        ),
        "old_test_minus_challenge_fnr_sidecar": _gap(
            sidecar_test.get("false_negative_rate"),
            sidecar_challenge.get("false_negative_rate")
            if sidecar_challenge else None,
        ),
    }
    if has_independent:
        gaps["new_independent_minus_pooled_test_mcc"] = _gap(
            _metric(new_reports["independent_holdout"], "mcc"),
            _metric(new_reports["test_pooled_derived"], "mcc"),
        )
        gaps["new_independent_minus_pooled_test_fnr"] = _gap(
            _metric(new_reports["independent_holdout"], "false_negative_rate"),
            _metric(new_reports["test_pooled_derived"], "false_negative_rate"),
        )
        gaps["new_independent_minus_pooled_test_fpr"] = _gap(
            _metric(new_reports["independent_holdout"], "false_positive_rate"),
            _metric(new_reports["test_pooled_derived"], "false_positive_rate"),
        )
    comparison["gaps"] = gaps

    new_keys = ["validation", *EVAL_SPLITS]
    old_keys = list(EVAL_SPLITS)
    if has_independent:
        new_keys.append("independent_holdout")
        old_keys.append("independent_holdout")
    comparison["access_counts"] = {
        "new_model": {k: new_counter.count(k) for k in new_keys},
        "old_model": {k: old_counter.count(k) for k in old_keys},
    }

    # Same rows + same threshold as exp-006 must reproduce the recorded old
    # challenge recall exactly; a mismatch fails integrity.
    sidecar_challenge_recall = (
        sidecar_challenge.get("recall") if sidecar_challenge else None
    )
    old_challenge_recall = _metric(old_reports["challenge_probe"], "recall")
    challenge_exact_match = (
        sidecar_challenge_recall is not None
        and old_challenge_recall is not None
        and abs(float(sidecar_challenge_recall) - old_challenge_recall) < 1e-12
    )
    exp006_challenge = (
        ((p1["exp006"]["evaluation"].get("own_subtype") or {}).get("challenge") or {})
    )

    return {
        "thresholds": {
            "new": selected_threshold,
            "old": old_thr,
            "new_source": "validation argmax MCC, grid 0.01..0.99 step 0.01, "
                          "ties -> closest to 0.5",
            "old_source": "recorded in v0.1.0 artifact; objective recorded by "
                          "exp-006 as youden_j on validation",
        },
        "new_reports": new_reports,
        "old_reports": old_reports,
        "architecture_slices": slices,
        "comparison": comparison,
        "challenge_recall_crosscheck": {
            "sidecar_recorded": sidecar_challenge_recall,
            "exp006_evaluation_recorded": exp006_challenge.get("recall"),
            "rescored_this_run": old_challenge_recall,
            "exact_match": bool(challenge_exact_match),
            "anchor_source": "experiments/dotnet_candidate_v0.1.0.json "
                             "metrics.challenge.recall",
        },
        "_has_independent": has_independent,
    }


def phase10_candidate(
    p1: dict[str, Any],
    p6: dict[str, Any],
    p8: dict[str, Any],
    config_records: list[dict[str, Any]],
    selected_cfg_i: int,
    selected_threshold: float,
    selected: LightGBMModel,
    integrity: dict[str, Any],
    smoke: bool,
) -> dict[str, Any]:
    _log("phase 10: candidate decision")
    sidecar = p1["candidate"]
    old_challenge = (sidecar["metrics"].get("challenge") or {}).get("recall")
    old_challenge_source = ("experiments/dotnet_candidate_v0.1.0.json "
                            "metrics.challenge.recall")
    if old_challenge is None:
        old_challenge = _metric(p8["old_reports"]["challenge_probe"], "recall")
        old_challenge_source = "rescored this run (recorded anchor unavailable)"
    new_challenge = _metric(p8["new_reports"]["challenge_probe"], "recall")
    old_test_mcc = (sidecar["metrics"].get("test") or {}).get("mcc")
    new_test_mcc = _metric(p8["new_reports"]["test_pooled_derived"], "mcc")

    dike = p6["dike"]
    new_hold = p8["new_reports"].get("independent_holdout")
    old_hold = p8["old_reports"].get("independent_holdout")
    integrity_ok = bool(integrity["all_passed"])
    ok, reasons = justify_candidate(
        integrity_ok,
        int(dike["holdout_rows"]),
        int(dike["holdout_positives"]),
        new_challenge,
        None if old_challenge is None else float(old_challenge),
        new_test_mcc,
        None if old_test_mcc is None else float(old_test_mcc),
        new_hold,
        old_hold,
    )
    decision: dict[str, Any] = {
        "rule": (
            "integrity clean AND independent holdout >= "
            f"{HOLDOUT_RULE_MIN_ROWS} rows with >= {HOLDOUT_RULE_MIN_POSITIVES} "
            f"positives AND new pooled test MCC >= old - {TEST_MCC_TOLERANCE} "
            "AND new challenge recall >= old AND holdout non-inferiority vs "
            f"v0.1.0 (FNR <= old, FPR <= old + {HOLDOUT_FPR_TOLERANCE}, "
            f"MCC >= old - {HOLDOUT_MCC_TOLERANCE})"
        ),
        "integrity_ok": integrity_ok,
        "holdout_rows": int(dike["holdout_rows"]),
        "holdout_positives": int(dike["holdout_positives"]),
        "new_challenge_recall": new_challenge,
        "old_challenge_recall": old_challenge,
        "old_challenge_recall_source": old_challenge_source,
        "new_pooled_test_mcc": new_test_mcc,
        "old_pooled_test_mcc": old_test_mcc,
        "justified": ok,
        "unmet_reasons": reasons,
        "written": False,
        "activated": False,
        "never_replaces": "dotnet_candidate v0.1.0 remains the recorded "
                          "experimental candidate; this run does not modify it",
    }
    if smoke:
        decision["justified"] = False
        decision["unmet_reasons"] = reasons + ["smoke run never writes artifacts"]
        return decision
    if not ok:
        return decision

    import joblib

    payload = {
        "name": "dotnet_candidate",
        "version": "0.2.0",
        "model_type": "lightgbm",
        "target_analyzer": "pe",
        "is_active": False,
        "experimental_candidate": True,
        "created_utc": _utc_now(),
        "seed": SEED,
        "estimator": selected,
        "threshold": selected_threshold,
        "threshold_source": "validation argmax MCC (grid 0.01..0.99 step 0.01)",
        "feature_names": list(FEATURE_NAMES),
        "schema_id": PE_SCHEMA.schema_id,
        "schema_version": PE_SCHEMA.schema_version,
        "n_features": len(FEATURE_NAMES),
        "supported_pe_subtypes": ["dotnet"],
        "trained_subtypes": ["dotnet"],
        "selected_config": config_records[selected_cfg_i],
        "configs_considered": config_records,
        "dataset": {
            "expanded_dataset_digest": p6["dataset_digest_expanded"],
            "ember_corpus_digest_inherited": sidecar["dataset_digest"],
            "cache_key": CACHE_KEY,
            "train_rows_ember": p6["train_rows_ember"],
            "train_rows_independent_source": 0,
            "train_rows_note": (
                "the independent source is held out in full; training rows "
                "are the same EMBER2024 dotnet training weeks v0.1.0 used, "
                "and the material change of this candidate is its expanded "
                "evaluation foundation (independent + temporal evidence) and "
                "fixed selection protocol, not additional training rows"
            ),
        },
        "source_provenance": p6["source_provenance"],
        "label_provenance": p6["label_provenance"],
        "split_fingerprints": p6["split_fingerprints"],
        "holdout_independence": {
            "rule": "independent source completely excluded from training "
                    "and validation",
            "source_rows_in_training": 0,
            "source_rows_in_validation": 0,
        },
        "evaluations": p8["new_reports"],
        "comparison_to_v0_1_0": p8["comparison"],
        "safety": {
            "replaces_v0_1_0": False,
            "activation": "not performed by this script",
            "active_model_touched": False,
        },
    }
    joblib.dump(payload, V020_JOBLIB)
    joblib_sha = _sha256_file(V020_JOBLIB)
    sidecar_out = {k: v for k, v in payload.items() if k != "estimator"}
    sidecar_out["artifact_sha256"] = joblib_sha
    sidecar_out["artifact_path"] = str(V020_JOBLIB.relative_to(ROOT))
    V020_JSON.write_text(json.dumps(sidecar_out, indent=2, default=str),
                         encoding="utf-8")
    decision["written"] = True
    decision["joblib"] = str(V020_JOBLIB.relative_to(ROOT))
    decision["json"] = str(V020_JSON.relative_to(ROOT))
    decision["artifact_sha256"] = joblib_sha
    return decision


# --------------------------------------------------------------------------
# Integrity bundle and main.
# --------------------------------------------------------------------------


def _integrity(
    p6: dict[str, Any],
    p8: dict[str, Any],
    anchors_match: bool,
    dike_pool: int,
    artifacts_before: dict[str, str],
) -> dict[str, Any]:
    checks: dict[str, bool] = {
        "exp006_anchors_match": bool(anchors_match),
        "week_unassigned_rows_zero": p6["unassigned_week_rows"] == 0,
        "splits_nonempty": all(
            v["dotnet_rows"] > 0 for v in p6["ember_splits"].values()
        ),
        "all_split_fingerprints_present": all(
            v["fingerprint"] for v in p6["ember_splits"].values()
        ),
        "independent_source_rows_accepted": dike_pool > 0,
        "independent_holdout_fingerprint_present":
            bool(p6["dike"]["holdout_fingerprint"]),
        "challenge_rescore_matches_sidecar": bool(
            p8["challenge_recall_crosscheck"]["exact_match"]
        ),
        "feature_schema_matches_v01": p6["feature_schema_matches_v01"],
    }
    access = p8["comparison"]["access_counts"]
    checks["single_pass_new"] = all(v == 1 for v in access["new_model"].values())
    checks["single_pass_old"] = all(v == 1 for v in access["old_model"].values())
    artifacts_after = _protected_hashes()
    checks["protected_artifacts_byte_identical"] = artifacts_after == artifacts_before
    return {
        "checks": checks,
        "all_passed": all(checks.values()),
        "protected_artifacts_sha256_before": artifacts_before,
        "protected_artifacts_sha256_after": artifacts_after,
    }


def _leakage_report(
    p1: dict[str, Any],
    p4: dict[str, Any],
    p6: dict[str, Any],
) -> dict[str, Any]:
    """Phase 9: simple, reliable leakage controls with what cannot be measured."""
    ret_ids = p6["_ret_ids"]
    idx_map = p6["ember_split_names_idx"]
    split_names = ("train", "validation", "test_early", "test_late",
                   "challenge_probe")

    # Pairwise id overlap across ember splits (ids are unique post-dedup, so
    # this is a direct measurement rather than an assumption).
    id_sets = {name: ret_ids[idx_map[name]] for name in split_names}
    pairwise: dict[str, int] = {}
    names = list(split_names)
    for i, a in enumerate(names):
        for b in names[i + 1:]:
            key = f"{a}__vs__{b}"
            pairwise[key] = int(np.intersect1d(
                np.unique(id_sets[a]), np.unique(id_sets[b])
            ).size)

    ember_splits = p6["ember_splits"]
    temporal_chain = {
        "train_week_max": ember_splits["train"]["week_max"],
        "validation_week_min": ember_splits["validation"]["week_min"],
        "validation_week_max": ember_splits["validation"]["week_max"],
        "test_early_week_min": ember_splits["test_early"]["week_min"],
        "test_early_week_max": ember_splits["test_early"]["week_max"],
        "test_late_week_min": ember_splits["test_late"]["week_min"],
        "test_late_week_max": ember_splits["test_late"]["week_max"],
        "strictly_ordered": bool(
            ember_splits["train"]["week_max"] < ember_splits["validation"]["week_min"]
            <= ember_splits["validation"]["week_max"]
            < ember_splits["test_early"]["week_min"]
            <= ember_splits["test_early"]["week_max"]
            < ember_splits["test_late"]["week_min"]
            <= ember_splits["test_late"]["week_max"]
        ),
    }

    return {
        "sha256_overlap": {
            "cross_source_duplicates_vs_ember":
                p4["report"]["dike"]["cross_source_duplicates_vs_ember"],
            "note": "identity is raw-byte sha256 on both sides; ember ids are "
                    "provider sha256, dike ids are content sha256 asserted "
                    "against the repository tree",
        },
        "pairwise_split_id_overlap": pairwise,
        "pairwise_all_zero": all(v == 0 for v in pairwise.values()),
        "same_sample_different_filename": (
            "both providers name rows by content hash, so the same sample "
            "under different filenames collapses to one identity in the "
            "pre-split dedup; no filename is used as a key anywhere"
        ),
        "source_leakage": {
            "train": "ember only (independent source rows in training: 0)",
            "validation": "ember only (independent source rows in validation: 0)",
            "independent_holdout": "dike only",
            "rule": "the independent source is completely excluded from "
                    "training, validation, selection and thresholding",
        },
        "family_leakage": {
            "dike_family_distribution_holdout":
                p6["dike"]["family_distribution_holdout"],
            "malicious_independent_rows_in_training": 0,
            "note": "no family clustering was built (the sprint forbids it); "
                    "because 100% of the independent source is held out, no "
                    "family label from it can appear in training",
        },
        "temporal_leakage": temporal_chain,
        "cannot_be_measured": [
            "EMBER2024 label latency (label publication lag vs collection "
            "week) is not recorded in the cache",
            "the independent source carries no per-sample timestamps, so "
            "temporal ordering between it and the corpus is not measurable",
            "malware-family ground truth beyond the independent source's own "
            "top-family score column is not available for the provider corpus",
        ],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--smoke", action="store_true",
        help="fast end-to-end rehearsal; writes *.smoke.json and never writes "
             "candidate artifacts",
    )
    args = parser.parse_args()
    smoke = bool(args.smoke)
    t0 = time.time()

    artifacts_before = _protected_hashes()

    result: dict[str, Any] = {
        "run": {
            "script": "scripts/ml/expand_dotnet_data.py",
            "mode": "smoke" if smoke else "full",
            "generated_utc": _utc_now(),
            "git_head": _git_head(),
            "seed": SEED,
            "configs": CONFIGS,
        },
        "stop_condition": None,
        "stop_condition_detail": None,
        "decision_rules": {
            "stop_conditions": [
                "DOTNET_CANDIDATE_V02_CREATED",
                "DOTNET_DATA_EXPANSION_BLOCKED", "DOTNET_TRAINING_BLOCKED",
            ],
            "stop_condition_ladder": (
                "smoke -> SMOKE_RUN; data-phase exception, integrity failure "
                "or 0 independent rows -> DOTNET_DATA_EXPANSION_BLOCKED; "
                "training-phase exception -> DOTNET_TRAINING_BLOCKED; "
                "candidate written -> DOTNET_CANDIDATE_V02_CREATED; "
                "training completed but the candidate rule was not met -> "
                "DOTNET_TRAINING_BLOCKED (the allowed list has no "
                "'expanded-only' outcome)"
            ),
            "candidate_rule": (
                "integrity clean AND independent holdout >= "
                f"{HOLDOUT_RULE_MIN_ROWS} rows with >= "
                f"{HOLDOUT_RULE_MIN_POSITIVES} positives AND new pooled test "
                f"MCC >= old - {TEST_MCC_TOLERANCE} AND new challenge recall "
                ">= old AND holdout non-inferiority vs v0.1.0 "
                f"(FNR <= old, FPR <= old + {HOLDOUT_FPR_TOLERANCE}, "
                f"MCC >= old - {HOLDOUT_MCC_TOLERANCE})"
            ),
            "independent_holdout_rule": (
                "100% of accepted independent-source rows -> independent "
                "holdout; the source never enters training or validation; "
                f"status AVAILABLE iff pool >= {DIKE_POOL_MIN_FOR_HOLDOUT}"
            ),
            "blocked_rules": [
                "phase 1-6 exception -> DOTNET_DATA_EXPANSION_BLOCKED",
                "integrity failure or 0 independent rows accepted -> "
                "DOTNET_DATA_EXPANSION_BLOCKED",
                "phase 7-10 exception -> DOTNET_TRAINING_BLOCKED",
            ],
        },
        "phase_15_report": {
            "path": str(REPORT_MD.relative_to(ROOT)),
            "note": "written after this JSON from these literal values",
        },
    }

    data_error: str | None = None
    training_error: str | None = None
    p1: dict[str, Any] | None = None
    p3: dict[str, Any] | None = None
    p4: dict[str, Any] | None = None
    p6: dict[str, Any] | None = None
    p8: dict[str, Any] | None = None
    config_records: list[dict[str, Any]] = []
    candidate: dict[str, Any] | None = None
    integrity: dict[str, Any] = {"all_passed": False, "checks": {}}
    dike_pool = 0

    try:
        p1 = phase1_audit()
        result["phase_1_audit"] = p1["audit"]
        result["phase_1_candidate_baseline"] = {
            k: v for k, v in p1["candidate"].items() if k != "metrics"
        }
        result["phase_1_baseline_metrics"] = p1["candidate"]["metrics"]
        result["phase_2_sources"] = phase2_sources()
        p3 = phase3_intake(p1, smoke)
        result["phase_3_intake"] = p3["report"]
        p4 = phase4_dedup(p1, p3)
        result["phase_4_dedup"] = p4["report"]
        p6 = phase5_6_splits(p1, p3, p4["retained_idx"], p4["dike_keep_mask"], smoke)
        dike_pool = p6["dike"]["dotnet_pool_after_cross_source_dedup"]
        p6["feature_schema_matches_v01"] = (
            list(p1["meta"]["feature_names"])
            == list(p1["candidate"].get("_feature_names") or
                    json.loads(V010_JSON.read_text(encoding="utf-8"))["feature_names"])
        )
        result["phase_5_validation"] = {
            "policy": (
                "required keys must appear in the flattened record "
                "(flatten_pe_features always emits them) or the row is "
                "rejected; every vector must be finite; subtype decided by "
                "production detect_pe_subtype on machine + dd_15_size "
                "(CLR Runtime Header present => dotnet, before any machine "
                "test, so AnyCPU assemblies are not misfiled)"
            ),
            "subtype_coverage_by_source_split":
                p6["subtype_coverage_by_source_split"],
            "subtype_counts_all_retained": p6["subtype_counts_all_retained"],
            "accepted_dotnet_rows": p6["accepted_dotnet_rows"],
            "rejected_non_dotnet_rows": p6["rejected_non_dotnet_rows"],
            "unassigned_week_rows": p6["unassigned_week_rows"],
            "exp006_anchor_values": p6["anchors"],
            "exp006_anchor_match": p6["anchor_match_exp006"],
            "fingerprint_recipe_attempts": p6["fingerprint_recipe_attempts"],
            "fingerprint_recipe_targets": p6["fingerprint_recipe_targets"],
            "fingerprint_recipe_match": p6["fingerprint_recipe_match"],
        }
        result["phase_6_splits"] = {
            "week_rules": {
                "train_max": WEEK_TRAIN_MAX,
                "validation_range": list(WEEK_VAL_RANGE),
                "test_early_range": list(WEEK_TEST_EARLY),
                "test_late_range": list(WEEK_TEST_LATE),
                "challenge_probe": "cache split token == challenge, any week",
                "independent": "source-held-out dike rows, no week notion",
            },
            "split_labels": {
                "train": "TRAIN",
                "validation": "VALIDATION",
                "test_early": "IN_DISTRIBUTION_TEST",
                "test_late": "TEMPORAL_HOLDOUT (same provider)",
                "challenge_probe": "CHALLENGE_PROBE",
                "independent_holdout": "INDEPENDENT_SOURCE_HOLDOUT "
                                       "(source fully excluded from training "
                                       "and validation)",
            },
            "ember": p6["ember_splits"],
            "independent_source": p6["dike"],
        }
    except Exception as exc:  # noqa: BLE001
        data_error = f"{type(exc).__name__}: {exc}"
        result["data_phase_traceback"] = traceback.format_exc()
        _log(f"DATA PHASE FAILED: {data_error}")

    if data_error is None and p1 is not None and p4 is not None and p6 is not None:
        try:
            idx_map = p6["ember_split_names_idx"]
            ret_y = p6["_ret_y"]
            Xmm = p6["_Xmm"]
            retained_idx = p4["retained_idx"]

            tr_pos = idx_map["train"]
            val_pos = idx_map["validation"]
            X_tr = np.asarray(Xmm[retained_idx[tr_pos]])
            y_tr = ret_y[tr_pos]
            X_val = np.asarray(Xmm[retained_idx[val_pos]])
            y_val = ret_y[val_pos]
            d_tr = p6["_dike_train_idx"]
            if len(d_tr):
                X_tr = np.vstack([X_tr, p6["_X_dike"][d_tr]])
                y_tr = np.concatenate([y_tr, p6["_dike_y"][d_tr]])

            config_records, selected, selected_i, val_proba = phase7_train(
                X_tr, y_tr, X_val, y_val
            )
            selected_threshold = float(
                config_records[selected_i]["validation_threshold"]
            )
            p6["train_rows_ember"] = int(len(ret_y[tr_pos]))
            del X_tr, X_val
            result["phase_7_configs"] = {
                "configs": config_records,
                "selected_index": selected_i,
                "selected_label": config_records[selected_i]["label"],
                "selection_metric": "validation MCC only (no test access)",
                "train_rows_total": int(len(y_tr)),
                "train_rows_ember": p6["train_rows_ember"],
                "train_rows_independent_source": int(len(d_tr)),
                "validation_rows": int(len(y_val)),
                "model_family": "lightgbm (the v0.1.0 model family)",
            }

            p8 = phase8_9_evaluate(
                p1, p6, retained_idx, selected, selected_threshold, val_proba
            )
            if smoke:
                p8["challenge_recall_crosscheck"]["note"] = (
                    "smoke caps challenge_probe at "
                    f"{SMOKE_EMBER_CAPS['challenge_probe']} rows; the exact-match "
                    "crosscheck only applies to the full run over all 842 rows"
                )
            result["phase_8_evaluations"] = {
                "thresholds": p8["thresholds"],
                "new_model": p8["new_reports"],
                "old_model": p8["old_reports"],
                "challenge_recall_crosscheck": p8["challenge_recall_crosscheck"],
                "split_roles": {
                    "test_early": "in-distribution test",
                    "test_late": "temporal holdout (same provider)",
                    "independent_holdout": "independent-source holdout",
                    "challenge_probe": "post-hoc challenge probe",
                },
            }
            result["phase_8_architecture_slices"] = p8["architecture_slices"]
            result["phase_9_comparison"] = p8["comparison"]
            result["phase_9_leakage"] = _leakage_report(p1, p4, p6)

            # Identity and provenance bundles (needed by phase 10).
            h = hashlib.sha256()
            for id_ in sorted(p6["_ret_ids"]):
                h.update(b"ember2024:" + id_ + b"\n")
            for id_ in sorted(p6["_dike_ids"]):
                h.update(b"dike:" + id_ + b"\n")
            p6["dataset_digest_expanded"] = h.hexdigest()
            p6["split_fingerprints"] = {
                name: rec["fingerprint"]
                for name, rec in p6["ember_splits"].items()
            } | {
                "independent_holdout": p6["dike"]["holdout_fingerprint"],
            }
            p6["source_provenance"] = {
                "ember2024": {
                    "provider": "EMBER2024 via https://huggingface.co/datasets/"
                                "joyce8/EMBER2024",
                    "cache": str(CACHE_DIR.relative_to(ROOT)),
                    "cache_key": CACHE_KEY,
                    "corpus_digest_inherited": p1["candidate"]["dataset_digest"],
                    "role": "train / validation / test / temporal / challenge",
                    "independent": False,
                },
                "dike": {
                    "repository": f"https://github.com/{DIKE_OWNER_REPO}",
                    "pinned_ref": DIKE_PIN,
                    "commitish_used": p3["report"]["commitish_info"].get("commitish"),
                    "resolution": p3["report"]["commitish_info"].get("how"),
                    "tree_sha": p3["report"]["commitish_info"].get("tree_sha"),
                    "files_attempted": p3["report"]["download"]["attempted"],
                    "role": "independent holdout only (100% held out)",
                    "independent": True,
                },
            }
            p6["label_provenance"] = {
                "ember2024": "provider label field carried in the frozen cache "
                             "y array; cache audit records 0 label-conflict "
                             "groups; this run creates and changes no labels",
                "dike_benign": "file in files/benign AND present in "
                               "labels/benign.csv with malice == 0 (the dataset "
                               "author's explicit benign class)",
                "dike_malicious": "file in files/malware AND present in "
                                  "labels/malware.csv (VT-derived malice score "
                                  "recorded per sample, never used to relabel)",
                "forbidden": "no unlabeled, undetected or arbitrary program is "
                             "ever converted to benign",
            }

            # Phase 7 of the sprint contract: cardinality before/after.
            cache_audit = p1["audit"]["cache_audit_quoted"]
            dike_acc = p3["report"]["accepted"]
            result["cardinality"] = {
                "raw_count": int(p1["audit"]["physical_rows"]),
                "deduplicated_count": int(
                    p4["report"]["ember"]["distinct_samples"]
                ),
                "duplicates_removed": int(
                    p4["report"]["ember"]["duplicated_rows_removed"]
                ),
                "label_conflicts": int(
                    p4["report"]["ember"]["label_conflict_groups"]
                ),
                "invalid_samples": int(cache_audit["invalid_rows"]),
                "non_finite_cells": int(cache_audit["non_finite_cells"]),
                "required_key_violations": int(
                    cache_audit["required_key_violations"]
                ),
                "valid_dotnet_count_provider":
                    int(p6["accepted_dotnet_rows"]),
                "valid_dotnet_count_independent": int(dike_acc["rows"]),
                "independent_rows_after_cross_source_dedup": int(dike_pool),
                "class_balance_provider_dotnet": {
                    "benign": int(sum(s["negatives"] for s in
                                      p6["ember_splits"].values())),
                    "malicious": int(sum(s["positives"] for s in
                                         p6["ember_splits"].values())),
                },
                "class_balance_independent": {
                    "benign": int(dike_acc["benign"]),
                    "malicious": int(dike_acc["malicious"]),
                },
                "benign_to_malicious_ratio_provider": (
                    round(sum(s["negatives"] for s in p6["ember_splits"].values())
                          / max(1, sum(s["positives"] for s in
                                       p6["ember_splits"].values())), 4)
                ),
                "benign_to_malicious_ratio_independent": (
                    round(dike_acc["benign"] / max(1, dike_acc["malicious"]), 4)
                ),
                "source_count": 2,
                "samples_per_source": {
                    "ember2024_dotnet": int(p6["accepted_dotnet_rows"]),
                    "dike_dotnet": int(dike_acc["rows"]),
                },
                "benign_per_source": {
                    "ember2024_dotnet": int(sum(s["negatives"] for s in
                                                p6["ember_splits"].values())),
                    "dike_dotnet": int(dike_acc["benign"]),
                },
                "malicious_per_source": {
                    "ember2024_dotnet": int(sum(s["positives"] for s in
                                                p6["ember_splits"].values())),
                    "dike_dotnet": int(dike_acc["malicious"]),
                },
            }

            integrity = _integrity(
                p6, p8, p6["anchor_match_exp006"]["all"], dike_pool,
                artifacts_before,
            )
            result["integrity"] = integrity

            candidate = phase10_candidate(
                p1, p6, p8, config_records, selected_i, selected_threshold,
                selected, integrity, smoke,
            )
            result["phase_10_candidate"] = candidate
        except Exception as exc:  # noqa: BLE001
            training_error = f"{type(exc).__name__}: {exc}"
            result["training_phase_traceback"] = traceback.format_exc()
            _log(f"TRAINING PHASE FAILED: {training_error}")

    candidate_created = bool(candidate and candidate.get("written"))
    status = decide_stop_condition(
        smoke, data_error, training_error, integrity.get("all_passed", False),
        dike_pool, candidate_created,
    )
    if (not smoke and data_error is None and training_error is None
            and integrity.get("all_passed") and not candidate_created):
        result["stop_condition_detail"] = (
            "expansion and training completed but the a-priori candidate rule "
            "was not met; see phase_10_candidate.unmet_reasons. The dataset "
            "expansion itself is fully recorded in this file."
        )

    artifacts_after = _protected_hashes()
    safety = {
        "protected_artifacts_sha256_before": artifacts_before,
        "protected_artifacts_sha256_after": artifacts_after,
        "all_unchanged": artifacts_after == artifacts_before,
        "note": "active universal model, dotnet v0.1.0 candidate, exp-006 "
                "evidence, win32/win64/elf candidates, routing, UI, risk "
                "engine, Docker and CI are untouched",
    }
    if not safety["all_unchanged"]:
        status = "DOTNET_DATA_EXPANSION_BLOCKED"
        safety["violation"] = True
    result["production_safety"] = safety
    result["stop_condition"] = status
    result["elapsed_seconds"] = round(time.time() - t0, 3)

    out_path = OUT_JSON_SMOKE if smoke else OUT_JSON
    out_path.write_text(json.dumps(result, indent=2, default=str), encoding="utf-8")
    _log(f"stop condition: {status} -> {out_path}")
    if smoke:
        return 0
    return 0 if status == "DOTNET_CANDIDATE_V02_CREATED" else 1


if __name__ == "__main__":
    sys.exit(main())
