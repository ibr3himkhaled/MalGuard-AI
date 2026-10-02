"""G8 regression: the ``flat/`` JSONL copies must not come back.

Before G8 the adapter copied every canonical ``raw/`` split into ``flat/`` with
``shutil.copy2`` before vectorizing, and it did so *before* checking whether the
``.dat`` features already existed. The collection therefore carried
3,612,226,926 bytes of byte-identical duplicates, and any call that reached
vectorization recreated them.

G8 deleted the copies and made vectorization stage JSONL in a disposable
directory. These tests pin that behaviour without needing the real 10 GB
corpus, so the duplication cannot silently return.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

from malguard.datasets.adapters.ember2024_adapter import Ember2024Adapter

RAW_JSONL = (
    "2024-09-22_2024-09-28_APK_train.jsonl",
    "2024-09-29_2024-10-05_APK_test.jsonl",
)


def _row(label: int) -> str:
    return json.dumps({"label": label, "file_property": {}, "behavior": {}}) + "\n"


@pytest.fixture
def data_root(tmp_path: Path) -> Path:
    """A miniature datasets/ root with the real collection layout under it."""
    raw = tmp_path / "ember2024" / "apk" / "raw"
    raw.mkdir(parents=True)
    for name in RAW_JSONL:
        rows = 4 if "train" in name else 2
        (raw / name).write_text("".join(_row(i % 2) for i in range(rows)),
                                encoding="utf-8")
    return tmp_path


def _adapter(data_root: Path) -> Ember2024Adapter:
    return Ember2024Adapter(file_type="apk", data_dir=data_root)


def _flat_jsonl(data_root: Path) -> list[Path]:
    flat = data_root / "ember2024" / "apk" / "flat"
    return sorted(flat.glob("*.jsonl")) if flat.exists() else []


class _FakeExtractor:
    dim = 2568


def _fake_thrember(on_vectorize=None) -> object:
    class _Mod:
        PEFeatureExtractor = _FakeExtractor

        @staticmethod
        def create_vectorized_features(data_dir, **_k):
            if on_vectorize is not None:
                on_vectorize(Path(data_dir))
            for name in ("X_train.dat", "y_train.dat"):
                (Path(data_dir) / name).write_bytes(b"\x00" * 8)

    return _Mod


def test_ensure_vectorized_does_not_copy_jsonl_into_flat(data_root, monkeypatch):
    """The steady state: .dat present, so nothing is staged or vectorized."""
    adapter = _adapter(data_root)
    flat = data_root / "ember2024" / "apk" / "flat"
    flat.mkdir(parents=True, exist_ok=True)
    for name in ("X_train.dat", "y_train.dat", "X_test.dat", "y_test.dat"):
        (flat / name).write_bytes(b"\x00" * 16)

    calls: list[str] = []
    monkeypatch.setitem(sys.modules, "thrember",
                        _fake_thrember(calls.append))

    adapter._ensure_vectorized()

    assert calls == [], "vectorizer ran even though X_train.dat already exists"
    assert _flat_jsonl(data_root) == [], "JSONL was copied into flat/"


def test_vectorization_stages_jsonl_in_a_disposable_directory(data_root, monkeypatch):
    """Cold start: canonical splits are staged temporarily, never persisted."""
    adapter = _adapter(data_root)
    flat = data_root / "ember2024" / "apk" / "flat"
    staged: list[list[str]] = []

    def record(workspace: Path) -> None:
        staged.append(sorted(p.name for p in workspace.glob("*.jsonl")))

    monkeypatch.setitem(sys.modules, "thrember", _fake_thrember(record))

    adapter._ensure_vectorized()

    # the canonical splits were handed to the vectorizer...
    assert staged == [sorted(RAW_JSONL)]
    # the .dat output was kept...
    assert (flat / "X_train.dat").exists()
    assert (flat / "y_train.dat").exists()
    # ...and no JSONL was persisted in flat/.
    assert _flat_jsonl(data_root) == []


def test_vectorization_workspace_is_outside_the_collection(data_root, monkeypatch):
    """The staged copy must never sit inside datasets/ where it would persist."""
    adapter = _adapter(data_root)
    workspaces: list[Path] = []

    def record(workspace: Path) -> None:
        workspaces.append(workspace.resolve())

    monkeypatch.setitem(sys.modules, "thrember", _fake_thrember(record))
    adapter._ensure_vectorized()

    assert workspaces, "vectorizer was never called"
    for ws in workspaces:
        assert data_root.resolve() not in ws.parents
        assert not ws.exists(), "temporary workspace was left behind"


def test_jsonl_sources_points_at_canonical_raw_only(data_root):
    adapter = _adapter(data_root)
    raw = data_root / "ember2024" / "apk" / "raw"
    sources = adapter._jsonl_sources()
    assert sources, "no canonical sources found"
    for src in sources:
        assert src.parent == raw, f"{src} is not a canonical raw/ file"


def test_report_flags_reintroduced_duplicates(data_root):
    """The retained report is a tripwire: zero on a deduplicated tree."""
    adapter = _adapter(data_root)
    report = adapter._flatten_jsonl_files_report()
    assert report["flat_jsonl_files"] == 0
    assert report["duplicated_files"] == 0
    assert report["duplicated_bytes"] == 0
    assert report["raw_jsonl_files"] == len(RAW_JSONL)


def test_report_would_detect_a_reintroduced_copy(data_root):
    """Sanity-check the tripwire: it must actually fire on a real duplicate."""
    flat = data_root / "ember2024" / "apk" / "flat"
    flat.mkdir(parents=True, exist_ok=True)
    raw = data_root / "ember2024" / "apk" / "raw" / RAW_JSONL[0]
    (flat / RAW_JSONL[0]).write_bytes(raw.read_bytes())

    report = _adapter(data_root)._flatten_jsonl_files_report()
    assert report["flat_jsonl_files"] == 1
    assert report["duplicated_files"] == 1
    assert report["duplicated_bytes"] > 0
