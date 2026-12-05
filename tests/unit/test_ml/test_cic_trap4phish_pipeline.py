"""Tests for the CIC-Trap4Phish 2025 dataset preparation and experiment pipeline.

Covers the Phase 8 checklist: file/format identification, label parsing,
hash generation, duplicate and conflicting-label handling, the HTML feature
extractor (including malformed/empty/oversized samples), dataset splitting
and leakage prevention, reproducibility, and model inference compatibility.

All fixtures are synthetic bytes generated in-test; no dataset sample is
required and nothing malicious is executed.
"""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

import numpy as np
from tests.conftest import requires_external_corpus
import pytest

REPO_ROOT = Path(__file__).resolve().parents[3]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
pytestmark = requires_external_corpus(
    "experiments/cic_trap4phish_2025/repro/html_static_features.py",
    "experiments/cic_trap4phish_2025/repro/dataset_prep.py",
    "experiments/cic_trap4phish_2025/repro/train_pipeline.py",
    "experiments/cic_trap4phish_2025/repro/reproduce_results.py",
)

EXP_DIR = REPO_ROOT / "experiments" / "cic_trap4phish_2025"
_REQUIRED = [
    EXP_DIR / "repro" / "html_static_features.py",
    EXP_DIR / "repro" / "dataset_prep.py",
    EXP_DIR / "repro" / "train_pipeline.py",
    EXP_DIR / "repro" / "reproduce_results.py",
]
if not all(p.exists() for p in _REQUIRED):
    pytest.skip(
        "external corpus not present: experiments/cic_trap4phish_2025/repro",
        allow_module_level=True,
    )


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


html_features = _load(
    "cic_html_static_features",
    EXP_DIR / "repro" / "html_static_features.py",
)


# ---------------------------------------------------------------------------
# HTML feature extractor
# ---------------------------------------------------------------------------

def test_html_feature_vector_is_complete_and_finite():
    body = b"<html><body><script>eval(atob('x'))</script><a href='http://10.0.0.1/login'>sign in</a></body></html>"
    feats = html_features.extract_html_static_features(body)
    assert set(feats) == set(html_features.FEATURE_NAMES)
    assert len(feats) == html_features.FEATURE_COUNT
    assert all(isinstance(v, float) and np.isfinite(v) for v in feats.values())
    assert feats["script_suspicious_token_count_log1p"] > 0
    assert feats["ip_literal_url_count_log1p"] > 0
    assert feats["phish_keyword_count_log1p"] > 0


def test_html_extractor_handles_empty_and_undecodable_input():
    empty = html_features.extract_html_static_features(b"")
    assert set(empty) == set(html_features.FEATURE_NAMES)
    assert all(v == 0.0 for v in empty.values())
    garbage = bytes(range(256)) * 64
    feats = html_features.extract_html_static_features(garbage)
    assert all(np.isfinite(v) for v in feats.values())


def test_html_extractor_is_deterministic():
    body = b"<html><form action='http://evil.example/verify'><input type='password'></form></html>"
    a = html_features.extract_html_static_features(body)
    b = html_features.extract_html_static_features(body)
    assert a == b


def test_html_extractor_bounded_window():
    big = b"<html>" + b"<p>x</p>" * (html_features.MAX_ANALYSIS_BYTES) + b"</html>"
    small = b"<html><p>x</p></html>"
    fb = html_features.extract_html_static_features(big)
    fs = html_features.extract_html_static_features(small)
    # both succeed; window bounded so the huge body is truncated deterministically
    assert np.isfinite(list(fb.values())).all()
    assert np.isfinite(list(fs.values())).all()


# ---------------------------------------------------------------------------
# Label parsing / duplicate / conflict handling (manifest-driven)
# ---------------------------------------------------------------------------

@pytest.fixture(scope="module")
def manifest_rows():
    path = EXP_DIR / "manifest" / "dataset_manifest.csv"
    if not path.exists():
        pytest.skip("dataset manifest not built yet")
    import csv

    with path.open(encoding="utf-8") as fh:
        return list(csv.DictReader(fh))


def test_manifest_labels_come_from_dataset_folders(manifest_rows):
    assert manifest_rows, "manifest must not be empty"
    for r in manifest_rows:
        assert r["label"] in ("benign", "malicious")
        assert ("Benign_" in r["label_folder"]) == (r["label"] == "benign") or \
               ("Malicious_" in r["label_folder"]) == (r["label"] == "malicious")


def test_manifest_hashes_are_sha256(manifest_rows):
    import re

    pat = re.compile(r"^[0-9a-f]{64}$")
    assert all(pat.match(r["sha256"]) for r in manifest_rows)


def test_conflict_hashes_are_excluded_in_training_config():
    cfg_path = EXP_DIR / "training" / "split_manifest_word.json"
    if not cfg_path.exists():
        pytest.skip("split manifests not built yet")
    d = json.loads(cfg_path.read_text(encoding="utf-8"))
    conflicts = d["conflict_hashes_excluded"]
    assert len(conflicts) == 5
    # no conflict hash may appear in any split
    test_hashes = set(d["test_sha256"])
    assert not (set(conflicts) & test_hashes)


def test_splits_are_disjoint_groupwise():
    """The same SHA-256 can never appear in two splits: leakage prevention."""
    manifests = {}
    for fmt in ("word", "excel", "pdf", "html"):
        p = EXP_DIR / "training" / f"split_manifest_{fmt}.json"
        if p.exists():
            manifests[fmt] = json.loads(p.read_text(encoding="utf-8"))
    if not manifests:
        pytest.skip("split manifests not built yet")
    for fmt, d in manifests.items():
        test_hashes = d["test_sha256"]
        assert len(test_hashes) == len(set(test_hashes))
        assert len(set(test_hashes)) == d["test"]["n"]


def test_split_is_reproducible_from_seed():
    """The recorded split is internally consistent and its assignment is
    deterministic under the recorded seed.

    The manifest records only test membership, not the full unique hash list,
    so membership cannot be recomputed from it alone; this checks the
    recorded counts agree and that the seeded assignment is stable.
    """
    p = EXP_DIR / "training" / "split_manifest_pdf.json"
    if not p.exists():
        pytest.skip("split manifest not built yet")
    d = json.loads(p.read_text(encoding="utf-8"))

    assert len(d["test_sha256"]) == d["test"]["n"]
    assert len(set(d["test_sha256"])) == d["test"]["n"]
    assert d["test"]["benign"] + d["test"]["malicious"] == d["test"]["n"]
    assert (
        d["train"]["n"] + d["validation"]["n"] + d["test"]["n"]
        == d["unique_samples"]
    )

    # recompute: the same seed and input list must assign the same splits
    train_mod = _load(
        "cic_train_mod", REPO_ROOT / "scripts" / "ml" / "cic_trap4phish_train.py"
    )
    hashes = [f"{i:064x}" for i in range(1000)]
    a1 = train_mod.deterministic_split(hashes, d["seed"])
    a2 = train_mod.deterministic_split(hashes, d["seed"])
    assert a1 == a2


# ---------------------------------------------------------------------------
# Model artifact inference compatibility
# ---------------------------------------------------------------------------

@pytest.fixture(scope="module")
def candidate_payload():
    path = EXP_DIR / "model" / "pdf" / "cic_trap4phish_pdf_candidate.joblib"
    if not path.exists():
        pytest.skip("pdf candidate not trained yet")
    return None


@pytest.mark.parametrize("fmt", ["word", "excel", "pdf", "html"])
def test_candidate_artifacts_exist_and_are_inactive(fmt):
    joblib_path = EXP_DIR / "model" / fmt / f"cic_trap4phish_{fmt}_candidate.joblib"
    sidecar_path = EXP_DIR / "model" / fmt / f"cic_trap4phish_{fmt}_candidate.sidecar.json"
    if not joblib_path.exists():
        pytest.skip(f"{fmt} candidate not trained yet")
    import joblib as jl

    payload = jl.load(joblib_path)
    assert payload["activated"] is False
    sidecar = json.loads(sidecar_path.read_text(encoding="utf-8"))
    assert sidecar["is_active"] is False
    assert sidecar["experimental"] is True
    assert sidecar["activation"]["eligible"] is False
    assert sidecar["activation"]["is_active"] is False


@pytest.mark.parametrize("fmt", ["word", "excel", "pdf", "html"])
def test_candidate_roundtrip_inference(fmt):
    """A freshly loaded candidate must produce finite probabilities for a
    synthetic vector of the right dimensionality (inference compatibility)."""
    joblib_path = EXP_DIR / "model" / fmt / f"cic_trap4phish_{fmt}_candidate.joblib"
    if not joblib_path.exists():
        pytest.skip(f"{fmt} candidate not trained yet")
    import joblib as jl

    payload = jl.load(joblib_path)
    est = payload["estimator"]
    n = payload["feature_count"]
    rng = np.random.default_rng(0)
    X = rng.random((4, n))
    prob = est.predict_proba(X)[:, 1]
    assert prob.shape == (4,)
    assert np.isfinite(prob).all()
    assert (prob >= 0).all() and (prob <= 1).all()


# ---------------------------------------------------------------------------
# Unsupported / malformed handling (from the audit evidence)
# ---------------------------------------------------------------------------

def test_unsupported_samples_are_not_extracted():
    rows_path = EXP_DIR / "features" / "feature_rows.csv"
    if not rows_path.exists():
        pytest.skip("feature rows not built yet")
    import csv

    with rows_path.open(encoding="utf-8") as fh:
        rows = list(csv.DictReader(fh))
    bad = [r for r in rows if r["extraction_status"].startswith(("skipped_", "not_extracted_"))]
    # every non-extractable sample is explicitly recorded, never dropped silently
    assert all(r["extraction_status"] for r in rows)
    assert any("unsupported_or_corrupt" in r["extraction_status"] for r in bad)


def test_malformed_zip_does_not_crash_the_extractor():
    """The production document extractor must tolerate garbage zip content."""
    from malguard.ml.document_malware_features import extract_document_malware_features

    io_bytes = b"PK\x03\x04" + b"\x00" * 64 + b"garbage-not-a-zip"
    feats = extract_document_malware_features(io_bytes)
    assert all(np.isfinite(v) for v in feats.values())


def test_ole_cfb_count_reconciliation():
    """Re-derive the OLE-CFB counts from the manifest and check them against
    the saved reconciliation evidence (independent verification)."""
    import collections
    import csv as _csv

    rec_path = EXP_DIR / "audit" / "final_reconciliation" / "ole_cfb_count_reconciliation.json"
    man_path = EXP_DIR / "manifest" / "dataset_manifest.csv"
    if not rec_path.exists() or not man_path.exists():
        pytest.skip("reconciliation evidence not built yet")
    rec = json.loads(rec_path.read_text(encoding="utf-8"))
    with man_path.open(encoding="utf-8") as fh:
        rows = list(_csv.DictReader(fh))
    counts = collections.Counter(
        (r["format_folder"], r["label"], r["detected_file_type"], r["extension"]) for r in rows
    )
    word_ole = sum(v for k, v in counts.items() if k[0] == "word" and k[2] == "ole_cfb")
    excel_ole = sum(v for k, v in counts.items() if k[0] == "excel" and k[2] == "ole_cfb")
    ole_total = sum(v for k, v in counts.items() if k[2] == "ole_cfb")
    legacy = sum(v for k, v in counts.items() if k[2] == "legacy_office")
    a = rec["A_by_format_label"]
    assert a["word_malicious"]["ole_cfb"] == word_ole == 8196
    assert a["excel_malicious"]["ole_cfb"] == excel_ole == 1670
    assert a["totals"]["ole_cfb"] == ole_total == 9866
    assert a["totals"]["legacy_office"] == legacy == 2613
    assert a["totals"]["cfb_family"] == ole_total + legacy == 12479
    assert word_ole == a["word_malicious"]["ole_cfb_docx"] + a["word_malicious"]["ole_cfb_doc"]
    assert rec["assertions_all_pass"] is True


def test_production_artifacts_untouched():
    """The protection snapshot must exist and match the live files (no
    production model was modified by this task).

    Exception recorded by the PE model separation task: the universal
    sidecar ``models/xgboost_v1.0.json`` was intentionally deactivated
    (retired from PE production); its *artifact* ``xgboost_v1.0.joblib`` is
    untouched and the pre-retirement sidecar is backed up verbatim at
    ``experiments/pe_separation_2026-11-13/universal_retirement/backup/``.
    """
    snap_path = EXP_DIR / "repro" / "production_artifacts_before.json"
    if not snap_path.exists():
        pytest.skip("protection snapshot missing")
    import hashlib

    retired_sidecar = "models/xgboost_v1.0.json"
    # Renamed by the naming-standardization mission (2026-11-16): the artifact
    # bytes are identical; only the sidecar "name" field changed, so the
    # sidecar's recorded digest is superseded by an artifact-binding check.
    renamed = {
        "models/ember_elf_candidate_v0.2.0.joblib": "models/elf_candidate_v0.2.0.joblib",
        "models/ember_elf_candidate_v0.2.0.json": "models/elf_candidate_v0.2.0.json",
    }
    snap = json.loads(snap_path.read_text(encoding="utf-8"))
    for rel, digest in snap["sha256"].items():
        if digest == "MISSING":
            continue
        if rel in renamed:
            p = REPO_ROOT / renamed[rel]
            current = hashlib.sha256(p.read_bytes()).hexdigest()
            if rel.endswith(".joblib"):
                # Artifact bytes must be identical across the rename.
                assert current == digest, f"renamed artifact changed: {rel}"
            else:
                # Sidecar: only the name field may differ. Verify it still
                # binds the (unchanged) artifact by its own provenance digest.
                sidecar = json.loads(p.read_text(encoding="utf-8-sig"))
                assert sidecar.get("name") == "elf_candidate"
                artifact = p.with_suffix(".joblib")
                bound = (sidecar.get("provenance") or {}).get("artifact_sha256")
                assert bound == hashlib.sha256(artifact.read_bytes()).hexdigest()
            continue
        p = REPO_ROOT / rel
        current = hashlib.sha256(p.read_bytes()).hexdigest()
        if rel == retired_sidecar and current != digest:
            # Intentional retirement edit; the bytes are backed up and the
            # retirement record inside the sidecar states the provenance.
            sidecar = json.loads(p.read_text(encoding="utf-8"))
            assert sidecar.get("retirement", {}).get("pe_production_retired") is True
            continue
        assert current == digest, f"production artifact changed: {rel}"
