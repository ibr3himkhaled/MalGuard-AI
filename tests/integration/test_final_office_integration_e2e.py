"""Final Office integration: API + GUI end-to-end for both legacy models.

Real upload path per fixture (all static; no Office, no macros), plus
dashboard model-listing checks. Records per-fixture evidence prints.
Unavailable fixtures are skipped honestly.
"""
from __future__ import annotations

import csv
import hashlib
import json
import os
import pickle
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient


REPO = Path(__file__).resolve().parents[2]
EVID = REPO / "experiments/govdocs1_macro_robustness/final_office_integration_2026-11-13"

# Both inputs are external to this checkout. Opening them at module level used to
# abort collection of the *whole* suite (and CI's test job) on any machine without
# the E: dataset volume. Skip the module instead, matching the
# REAL_SAMPLE_NOT_AVAILABLE convention used by the other dataset-backed tests.
# Override the corpus root with MALGUARD_GOVDOCS_DIR; it is never auto-downloaded.
_GOVDOCS = Path(os.environ.get("MALGUARD_GOVDOCS_DIR", r"E:\MalGuard_Datasets\Govdocs1_Pilot_10GiB"))
_INV_PATH = _GOVDOCS / "manifests/file_inventory.csv"
_IDX_PATH = REPO / "experiments/govdocs1_macro_robustness/repair_v2/cache/cic_path_index.pkl"

if not _INV_PATH.is_file():
    pytest.skip(
        "REAL_SAMPLE_NOT_AVAILABLE: Govdocs1 inventory on the E: volume is absent",
        allow_module_level=True,
    )
if not _IDX_PATH.is_file():
    pytest.skip(
        "REAL_SAMPLE_NOT_AVAILABLE: CIC path index cache is absent",
        allow_module_level=True,
    )

with open(_INV_PATH, encoding="utf-8") as _fh:
    inv = {r["sha256"]: r for r in csv.DictReader(_fh)}
with open(_IDX_PATH, "rb") as _fh:
    idx = pickle.load(_fh)


def _sha(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for c in iter(lambda: fh.read(1 << 20), b""):
            h.update(c)
    return h.hexdigest()


def _pick(filter_fn):
    for r in inv.values():
        if filter_fn(r) and Path(r["file"]).exists():
            return r["file"]
    return None


def _cic(filter_fn):
    for k, ps in idx.items():
        for p in ps:
            if filter_fn(k, p) and Path(p).exists():
                return p
    return None


FIXTURES = {
    "normal_xls": _pick(lambda r: Path(r["file"]).suffix == ".xls" and not r["macro_indicators"]),
    "malicious_xls": _cic(lambda k, p: k.endswith(".xls") and "Malicious" in p),
    "normal_doc": _pick(lambda r: Path(r["file"]).suffix == ".doc" and not r["macro_indicators"]),
    "malicious_doc": _cic(lambda k, p: k.endswith(".doc") and "Malicious" in p),
    "docx": _pick(lambda r: Path(r["file"]).suffix == ".docx"),
    "xlsx_valid": _pick(
        lambda r: Path(r["file"]).suffix == ".xlsx"
        and r.get("detected_container") == "zip"
    ),
    "pptx": _pick(lambda r: Path(r["file"]).suffix == ".pptx"),
    "ppt_legacy": (
        "E:/MalGuard-data/legacy_office_acceptance/run-20261019-041955/samples/"
        "malguard-format-validation.ppt"
    ),
}

EXPECT = {
    "normal_xls": ("excel_candidate", "legacy_office", (0, 1)),
    "malicious_xls": ("excel_candidate", "legacy_office", (1,)),
    "normal_doc": ("word_candidate", "legacy_office", (0, 1)),
    "malicious_doc": ("word_candidate", "legacy_office", (1,)),
    # Dedicated OOXML candidates (2026-11-18): structure selects the model.
    "docx": ("docx_candidate", "ooxml", (0,)),
    "xlsx_valid": ("xlsx_candidate", "ooxml", (0, 1)),
    "pptx": ("pptx_candidate", "ooxml", (0, 1)),
    "ppt_legacy": ("ppt_candidate", "legacy_office", (0, 1)),
}


def _upload_and_wait(client: TestClient, name: str, data: bytes, content_type: str) -> dict:
    r = client.post(
        "/api/v1/analyze/analyze",
        files={"file": (name, data, content_type)},
    )
    assert r.status_code == 200, r.text
    analysis_id = r.json()["analysis_id"]
    detail = None
    for _ in range(120):
        time.sleep(0.5)
        detail = client.get(f"/api/v1/analyze/{analysis_id}")
        if detail.status_code == 200 and detail.json().get("status") == "completed":
            break
    assert detail is not None and detail.status_code == 200, "analysis never completed"
    return detail.json()


@pytest.mark.parametrize("key", list(FIXTURES))
def test_office_end_to_end(client: TestClient, key: str) -> None:
    path = FIXTURES[key]
    if path is None or not Path(path).exists():
        pytest.skip(f"no existing fixture for {key}")
    want_model, want_file_type, want_pred = EXPECT[key]
    data = Path(path).read_bytes()
    done = _upload_and_wait(client, Path(path).name, data, "application/octet-stream")

    record = {
        "fixture": key,
        "file": Path(path).name,
        "sha256": _sha(str(path)),
        "detected_file_type": done.get("file_type"),
        "model_name": done.get("model_name"),
        "ml_prediction": done.get("ml_prediction"),
        "ml_confidence": done.get("ml_confidence"),
        "verdict": done.get("verdict"),
        "status": done.get("status"),
        "risk_score": done.get("risk_score"),
        "risk_level": done.get("risk_level"),
        "ml_error": done.get("ml_error"),
    }
    print("E2E", key, json.dumps(record, ensure_ascii=False))

    assert done["file_type"] == want_file_type, done["file_type"]
    if want_model is None:
        assert done["model_name"] is None, done["model_name"]
        assert done["ml_prediction"] is None
    else:
        assert done["model_name"] == want_model, done["model_name"]
        assert done["ml_prediction"] in want_pred
        assert done["ml_confidence"] is not None

    # dashboard detail page shows the correct model identity
    page = client.get(f"/dashboard/analysis/{done['analysis_id']}")
    assert page.status_code == 200, page.status_code
    if want_model is not None:
        assert want_model in page.text
    record["detail_page_ok"] = True
    with open(EVID / "gui_api_evidence.jsonl", "a", encoding="utf-8") as fh:
        fh.write(json.dumps(record, ensure_ascii=False) + "\n")


def test_dashboard_lists_both_office_models_active(client: TestClient) -> None:
    assert client.get("/dashboard/models").status_code == 200
    for analyzer, name in (
        ("legacy_office", "excel_candidate"),
        ("legacy_word", "word_candidate"),
    ):
        r = client.get(f"/api/v1/models/{analyzer}")
        assert r.status_code == 200
        models = r.json().get("models", [])
        active = [m for m in models if m.get("name") == name and m.get("is_active") is True]
        assert active, (analyzer, r.json())
