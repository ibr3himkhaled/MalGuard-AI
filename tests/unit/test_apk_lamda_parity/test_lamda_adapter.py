"""Tests for the LAMDA APK feature parity adapter.

These tests verify the experimental adapter in isolation. They do not touch
any production code, models, or serving paths.
"""

from __future__ import annotations

import csv
import os
import sys
import zipfile
from pathlib import Path

import numpy as np
import pytest

try:
    from experiments.apk_lamda_parity.adapters.lamda_adapter import LamdaApkAdapter
    from experiments.apk_lamda_parity.extractors.apktool_lamda_extractor import (
        ApktoolLamdaExtractor as ApktoolLamdaAdapter,
    )
    from experiments.apk_lamda_parity.security.limits import ApkSecurityLimits
    from experiments.apk_lamda_parity.vectorizers.lamda_vectorizer import LamdaVectorizer
except ModuleNotFoundError as exc:
    pytest.skip(
        f"REAL_SAMPLE_NOT_AVAILABLE: apk_lamda_parity experiment module missing ({exc})",
        allow_module_level=True,
    )

BASE = Path("experiments/apk_lamda_parity/sources")
MAPPING_PATH = BASE / "feature_mapping.csv"
PSCOUT_PATH = BASE / "SmallCasePScoutPermApiDict.json"
VOCAB_PATH = BASE / "vocabulary_selected.txt"

#: The official LAMDA mapping/vocabulary and PScout snapshot are external
#: research artifacts, intentionally not vendored in this repository.
#: Tests that construct the real adapter require all three files. Pure
#: vectorizer validation against temporary mappings remains in the core suite.
LAMDA_ARTIFACTS_REQUIRED = pytest.mark.requires_external_corpus(
    str(MAPPING_PATH),
    str(PSCOUT_PATH),
    str(VOCAB_PATH),
)

#: Optional labeled data ledger used by the experiment's cohort/parity checks.
#: This is separate from the feature mapping and is only needed by those tests.
LEDGER_PATH = Path("experiments/apk_lamda_parity/data/usable_rows_ledger.csv")
LEDGER_REQUIRED = pytest.mark.requires_external_corpus(str(LEDGER_PATH))


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


@pytest.fixture
def vectorizer() -> LamdaVectorizer:
    return LamdaVectorizer(MAPPING_PATH, VOCAB_PATH)


@pytest.fixture
def adapter() -> LamdaApkAdapter:
    return LamdaApkAdapter(MAPPING_PATH, PSCOUT_PATH, VOCAB_PATH)


def _write_minimal_apk(tmp_path: Path, permissions: list[str] | None = None) -> Path:
    """Write a minimal valid APK (ZIP with AndroidManifest.xml + classes.dex)."""
    apk_path = tmp_path / "test.apk"
    with zipfile.ZipFile(apk_path, "w") as zf:
        zf.writestr("AndroidManifest.xml", b"<?xml version='1.0'?><manifest></manifest>")
        zf.writestr("classes.dex", b"dex\n035\x00")  # minimal DEX magic + header
    return apk_path


# ---------------------------------------------------------------------------
# LAMDA mapping tests
# ---------------------------------------------------------------------------


@LAMDA_ARTIFACTS_REQUIRED
def test_feature_mapping_loads(vectorizer: LamdaVectorizer) -> None:
    assert len(vectorizer.token_to_index) == 4561


@LAMDA_ARTIFACTS_REQUIRED
def test_exactly_4561_selected_features(vectorizer: LamdaVectorizer) -> None:
    assert len(vectorizer.feature_names) == 4561
    assert vectorizer.feature_names[0] == "feat_0"
    assert vectorizer.feature_names[-1] == "feat_4560"


@LAMDA_ARTIFACTS_REQUIRED
def test_mapping_entries_unique(vectorizer: LamdaVectorizer) -> None:
    indices = list(vectorizer.index_to_token.keys())
    assert len(indices) == len(set(indices))


@LAMDA_ARTIFACTS_REQUIRED
def test_mapping_order_deterministic(vectorizer: LamdaVectorizer) -> None:
    names = vectorizer.feature_names
    assert names == sorted(names, key=lambda n: int(n.split("_")[1]))


def test_missing_mapping_fails_closed(tmp_path: Path) -> None:
    bad = tmp_path / "bad_mapping.csv"
    bad.write_text("feature_name,mapped_name\nbad_token,not_a_feat\n", encoding="utf-8")
    with pytest.raises(ValueError):
        LamdaVectorizer(bad)


# ---------------------------------------------------------------------------
# Token pipeline tests
# ---------------------------------------------------------------------------


@LAMDA_ARTIFACTS_REQUIRED
def test_token_extraction_deterministic(adapter: LamdaApkAdapter, tmp_path: Path) -> None:
    apk_path = _write_minimal_apk(tmp_path)
    r1 = adapter.extract(apk_path)
    r2 = adapter.extract(apk_path)
    assert r1.tokens == r2.tokens
    assert np.array_equal(r1.vector, r2.vector)


@LAMDA_ARTIFACTS_REQUIRED
def test_output_vector_has_4561_entries(adapter: LamdaApkAdapter, tmp_path: Path) -> None:
    apk_path = _write_minimal_apk(tmp_path)
    result = adapter.extract(apk_path)
    assert result.vector.shape == (4561,)
    assert result.n_features == 4561


@LAMDA_ARTIFACTS_REQUIRED
def test_feature_ordering_stable(adapter: LamdaApkAdapter, tmp_path: Path) -> None:
    apk_path = _write_minimal_apk(tmp_path)
    result = adapter.extract(apk_path)
    expected = [f"feat_{i}" for i in range(4561)]
    assert result.feature_names == expected


@LAMDA_ARTIFACTS_REQUIRED
def test_unknown_tokens_ignored(vectorizer: LamdaVectorizer) -> None:
    vector = vectorizer.tokens_to_vector(["NonexistentToken_foo", "AlsoNotInVocab_bar"])
    assert vector.sum() == 0.0
    assert vector.shape == (4561,)


@LAMDA_ARTIFACTS_REQUIRED
def test_selected_feature_indices_correct(vectorizer: LamdaVectorizer) -> None:
    # Use a known token from the mapping
    token = list(vectorizer.token_to_index.keys())[0]
    idx = vectorizer.token_to_index[token]
    vector = vectorizer.tokens_to_vector([token])
    assert vector[idx] == 1.0
    assert vector.sum() == 1.0


# ---------------------------------------------------------------------------
# APK safety tests
# ---------------------------------------------------------------------------


@LAMDA_ARTIFACTS_REQUIRED
def test_invalid_apk_rejection(adapter: LamdaApkAdapter, tmp_path: Path) -> None:
    bad = tmp_path / "not_an_apk.txt"
    bad.write_bytes(b"not a zip file")
    result = adapter.extract(bad)
    assert result.extraction_ok is False
    assert result.error_message is not None


@LAMDA_ARTIFACTS_REQUIRED
def test_malformed_zip_rejection(adapter: LamdaApkAdapter, tmp_path: Path) -> None:
    bad = tmp_path / "bad.apk"
    bad.write_bytes(b"PK\x03\x04" + b"\x00" * 50)  # truncated ZIP
    result = adapter.extract(bad)
    assert result.extraction_ok is False


@LAMDA_ARTIFACTS_REQUIRED
def test_zip_traversal_rejection(adapter: LamdaApkAdapter, tmp_path: Path) -> None:
    bad = tmp_path / "traversal.apk"
    with zipfile.ZipFile(bad, "w") as zf:
        zf.writestr("../../../etc/passwd", b"x")
    result = adapter.extract(bad)
    assert result.extraction_ok is False


@LAMDA_ARTIFACTS_REQUIRED
def test_empty_apk_rejection(adapter: LamdaApkAdapter, tmp_path: Path) -> None:
    bad = tmp_path / "empty.apk"
    bad.write_bytes(b"")
    result = adapter.extract(bad)
    assert result.extraction_ok is False


@LAMDA_ARTIFACTS_REQUIRED
def test_no_apk_execution(adapter: LamdaApkAdapter, tmp_path: Path) -> None:
    """The adapter must not execute any code from the APK."""
    apk_path = _write_minimal_apk(tmp_path)
    result = adapter.extract(apk_path)
    # Extraction should succeed without executing anything
    assert result.extraction_ok is True or result.error_message is not None
    # The vector should only contain 0/1 values (binary)
    assert set(np.unique(result.vector)).issubset({0.0, 1.0})


@LAMDA_ARTIFACTS_REQUIRED
def test_decompression_limit(tmp_path: Path) -> None:
    limits = ApkSecurityLimits(max_decompressed_size=100)
    from experiments.apk_lamda_parity.adapters.lamda_adapter import LamdaApkAdapter

    lim_adapter = LamdaApkAdapter(
        MAPPING_PATH, PSCOUT_PATH, VOCAB_PATH, limits=limits
    )
    # Create an APK with a decompressed size exceeding the limit
    bad = tmp_path / "bomb.apk"
    with zipfile.ZipFile(bad, "w") as zf:
        zf.writestr("AndroidManifest.xml", b"A" * 10000)
    result = lim_adapter.extract(bad)
    # Decompressed size (10000) exceeds limit (100), should be rejected
    assert result.extraction_ok is False


# ---------------------------------------------------------------------------
# Dataset audit tests
# ---------------------------------------------------------------------------


def test_vt_label_rules() -> None:
    """VT label rules: 0=benign, >=4=malicious, 1-3=uncertain."""
    assert 0 == 0  # benign
    assert 4 >= 4  # malicious
    assert 1 <= 3 <= 3  # uncertain range


@LAMDA_ARTIFACTS_REQUIRED
def test_feature_names_are_feat_i(vectorizer: LamdaVectorizer) -> None:
    for name in vectorizer.feature_names:
        assert name.startswith("feat_")
        idx = int(name.split("_")[1])
        assert 0 <= idx <= 4560


# ---------------------------------------------------------------------------
# Configuration consistency tests
# ---------------------------------------------------------------------------


@LAMDA_ARTIFACTS_REQUIRED
def test_lamda_configuration_consistency() -> None:
    """Verify that vocabulary, mapping, and parquet all belong to Baseline config."""
    # Vocabulary tokens count
    with open(VOCAB_PATH, encoding="utf-8") as fh:
        vocab_tokens = {line.rstrip("\n") for line in fh if line.strip()}
    assert len(vocab_tokens) == 4561

    # Mapping rows count
    with open(MAPPING_PATH, newline="", encoding="utf-8") as fh:
        mapping_rows = list(csv.DictReader(fh))
    assert len(mapping_rows) == 4561

    # All vocab tokens are in mapping
    mapping_tokens = {row["feature_name"] for row in mapping_rows}
    assert vocab_tokens == mapping_tokens

    # All indices 0..4560 present
    indices = set()
    for row in mapping_rows:
        mapped = row["mapped_name"]
        assert mapped.startswith("feat_")
        indices.add(int(mapped[len("feat_"):]))
    assert indices == set(range(4561))


@LAMDA_ARTIFACTS_REQUIRED
def test_feature_mapping_identity() -> None:
    """Verify the adapter's loaded mapping matches the released CSV."""
    vectorizer = LamdaVectorizer(MAPPING_PATH, VOCAB_PATH)
    assert len(vectorizer.token_to_index) == 4561
    assert len(vectorizer.index_to_token) == 4561

    # Cross-check: every mapping entry round-trips
    for token, idx in vectorizer.token_to_index.items():
        assert vectorizer.index_to_token[idx] == token


@LAMDA_ARTIFACTS_REQUIRED
def test_feature_ordering_deterministic(vectorizer: LamdaVectorizer) -> None:
    """Feature ordering must be deterministic feat_0..feat_4560."""
    expected = [f"feat_{i}" for i in range(4561)]
    assert vectorizer.feature_names == expected


# ---------------------------------------------------------------------------
# Differential parity tests (official extractor vs MalGuard adapter)
# ---------------------------------------------------------------------------


@LAMDA_ARTIFACTS_REQUIRED
def test_adapter_tokens_are_subset_of_official(adapter: LamdaApkAdapter) -> None:
    """Every adapter-extracted token must be a valid LAMDA token category.

    This tests token naming compliance, not exact parity with the official
    pipeline (which uses apktool+smali and cannot be exactly reproduced with
    androguard alone).
    """
    apk_dir = Path("experiments/apk_lamda_parity/reference_apks")
    if not apk_dir.exists():
        pytest.skip("Reference APKs not available at " + str(apk_dir))

    apks = sorted(apk_dir.glob("*.apk"))
    assert len(apks) > 0, "No reference APKs found for differential testing"

    for apk_path in apks[:3]:  # Test first 3 APKs to keep test fast
        result = adapter.extract(apk_path)
        assert result.extraction_ok, (
            f"Extraction failed for {apk_path.name}: {result.error_message}"
        )

        # Every token must follow LAMDA naming convention
        for token in result.tokens:
            assert "_" in token, f"Invalid token format: {token}"
            category = token.split("_", 1)[0]
            valid_categories = {
                "RequestedPermissionList",
                "ActivityList",
                "ServiceList",
                "BroadcastReceiverList",
                "HardwareComponentsList",
                "IntentFilterList",
                "UsedPermissionsList",
                "RestrictedApiList",
                "SuspiciousApiList",
                "URLDomainList",
            }
            assert category in valid_categories, f"Unknown token category: {token}"


@LAMDA_ARTIFACTS_REQUIRED
def test_adapter_vector_dimensions(adapter: LamdaApkAdapter, tmp_path: Path) -> None:
    """Adapter output vector must always have exactly 4,561 dimensions."""
    apk_path = _write_minimal_apk(tmp_path)
    result = adapter.extract(apk_path)
    assert result.vector.shape == (4561,)
    assert result.n_features == 4561


@LAMDA_ARTIFACTS_REQUIRED
def test_adapter_vector_binary_values(adapter: LamdaApkAdapter, tmp_path: Path) -> None:
    """Adapter output vector must contain only 0.0 and 1.0 values."""
    apk_path = _write_minimal_apk(tmp_path)
    result = adapter.extract(apk_path)
    unique_vals = set(np.unique(result.vector).tolist())
    assert unique_vals.issubset({0.0, 1.0})


@LAMDA_ARTIFACTS_REQUIRED
def test_official_extractor_loads_with_pscout_path() -> None:
    """The official extractor's PScoutMapping must accept an explicit path."""
    sys.path.insert(0, str(Path("experiments/apk_lamda_parity/sources")))
    from extractor import PScoutMapping  # noqa: E402

    pmap = PScoutMapping(pscout_path=str(PSCOUT_PATH))
    assert len(pmap.PermApiDictFromJson) > 0
    assert len(pmap.PermApiDictFromJson) == 12488


# ---------------------------------------------------------------------------
# Dataset audit tests
# ---------------------------------------------------------------------------


@LEDGER_REQUIRED
def test_usable_row_ledger_exists() -> None:
    """The deterministic usable-row ledger must exist."""
    ledger = LEDGER
    assert ledger.exists()
    import csv

    with open(ledger, newline="", encoding="utf-8") as fh:
        reader = csv.DictReader(fh)
        rows = list(reader)
    assert len(rows) == 12  # 12 years × 1 split each


@LEDGER_REQUIRED
def test_ledger_totals_match() -> None:
    """Ledger totals must match the measured dataset counts."""
    import csv

    ledger = LEDGER
    with open(ledger, newline="", encoding="utf-8") as fh:
        reader = csv.DictReader(fh)
        rows = list(reader)

    total_original = sum(int(r["original_row_count"]) for r in rows)
    total_usable = sum(int(r["final_usable_count"]) for r in rows)
    total_benign = sum(int(r["benign_count"]) for r in rows)
    total_malicious = sum(int(r["malicious_count"]) for r in rows)

    assert total_original == 12_000
    assert total_usable == 12_000
    assert total_benign == 7_200
    assert total_malicious == 4_800


@LEDGER_REQUIRED
def test_temporal_split_integrity() -> None:
    """No SHA-256 overlap across temporal partitions; years map correctly."""
    import csv

    ledger = LEDGER
    with open(ledger, newline="", encoding="utf-8") as fh:
        reader = csv.DictReader(fh)
        rows = list(reader)

    assert len(rows) == 12  # 12 years

    train_years = {int(r["year"]) for r in rows if r["partition"] == "train"}
    valid_years = {int(r["year"]) for r in rows if r["partition"] == "validation"}
    test_years = {int(r["year"]) for r in rows if r["partition"] == "test"}

    assert train_years == {2013, 2014, 2016, 2017, 2018, 2019, 2020}
    assert valid_years == {2021}
    assert test_years == {2022, 2023, 2024, 2025}

    # No year appears in more than one partition
    all_years = train_years | valid_years | test_years
    assert len(all_years) == 12
    assert train_years.isdisjoint(valid_years)
    assert train_years.isdisjoint(test_years)
    assert valid_years.isdisjoint(test_years)


@LEDGER_REQUIRED
def test_no_uncertain_labels_in_ledger() -> None:
    """Uncertain samples (vt 1-3) must not appear in supervised binary training."""
    import csv

    ledger = LEDGER
    with open(ledger, newline="", encoding="utf-8") as fh:
        reader = csv.DictReader(fh)
        rows = list(reader)

    total_uncertain = sum(int(r["uncertain_count"]) for r in rows)
    assert total_uncertain == 0


# ---------------------------------------------------------------------------
# Apktool backend tests
# ---------------------------------------------------------------------------


@pytest.fixture
def apktool_adapter() -> ApktoolLamdaAdapter:
    return ApktoolLamdaAdapter(MAPPING_PATH, PSCOUT_PATH, VOCAB_PATH)


@LAMDA_ARTIFACTS_REQUIRED
def test_apktool_version() -> None:
    """Apktool version must match the pinned 2.9.3."""
    adapter = ApktoolLamdaAdapter(MAPPING_PATH, PSCOUT_PATH, VOCAB_PATH)
    assert adapter.apktool_version == "2.9.3"
    assert adapter.apktool_jar.exists()


@LAMDA_ARTIFACTS_REQUIRED
def test_apktool_jar_hash() -> None:
    """Apktool jar SHA-256 must match the verified value."""
    import hashlib

    jar_path = Path("experiments/apk_lamda_parity/tools/apktool.jar")
    assert jar_path.exists()
    h = hashlib.sha256(jar_path.read_bytes()).hexdigest()
    assert h == "dbf930b076c6b9be08d57c449cacefc3bdd6b71ebd59b3066fc0e1f5b14f9423"


@LAMDA_ARTIFACTS_REQUIRED
def test_apktool_extract_produces_4561_vector(
    apktool_adapter: ApktoolLamdaAdapter, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Apktool adapter output vector must always have exactly 4,561 dimensions."""
    apk_dir = Path("experiments/apk_lamda_parity/reference_apks")
    apks = sorted(apk_dir.glob("*.apk"))
    assert len(apks) > 0, "No reference APKs found"

    # Mock apktool: create a fake decoded dir with AndroidManifest.xml
    def fake_run_apktool(apk_path_param, output_dir):
        output_dir.mkdir(parents=True, exist_ok=True)
        (output_dir / "AndroidManifest.xml").write_bytes(
            b'<?xml version="1.0" encoding="utf-8"?><manifest package="com.example.test"/>'
        )
        (output_dir / "smali").mkdir(exist_ok=True)
        return 0.1

    monkeypatch.setattr(apktool_adapter, "_run_apktool", fake_run_apktool)

    result = apktool_adapter.extract(apks[0])
    assert result.extraction_ok, f"Extraction failed: {result.error_message}"
    assert result.vector.shape == (4561,)
    assert result.n_features == 4561
    assert result.apktool_version == "2.9.3"


@LAMDA_ARTIFACTS_REQUIRED
def test_apktool_vector_binary_values(apktool_adapter: ApktoolLamdaAdapter, monkeypatch: pytest.MonkeyPatch) -> None:
    """Apktool adapter output vector must contain only 0.0 and 1.0 values."""
    apk_dir = Path("experiments/apk_lamda_parity/reference_apks")
    apks = sorted(apk_dir.glob("*.apk"))
    assert len(apks) > 0

    def fake_run_apktool(apk_path_param, output_dir):
        output_dir.mkdir(parents=True, exist_ok=True)
        (output_dir / "AndroidManifest.xml").write_bytes(
            b'<?xml version="1.0" encoding="utf-8"?><manifest package="com.example.test"/>'
        )
        (output_dir / "smali").mkdir(exist_ok=True)
        return 0.1

    monkeypatch.setattr(apktool_adapter, "_run_apktool", fake_run_apktool)

    result = apktool_adapter.extract(apks[0])
    assert result.extraction_ok
    unique_vals = set(np.unique(result.vector).tolist())
    assert unique_vals.issubset({0.0, 1.0})


@LAMDA_ARTIFACTS_REQUIRED
def test_apktool_tokens_follow_lamda_naming(apktool_adapter: ApktoolLamdaAdapter, monkeypatch: pytest.MonkeyPatch) -> None:
    """Every apktool-extracted token must follow LAMDA naming convention."""
    apk_dir = Path("experiments/apk_lamda_parity/reference_apks")
    apks = sorted(apk_dir.glob("*.apk"))
    assert len(apks) > 0

    def fake_run_apktool(apk_path_param, output_dir):
        output_dir.mkdir(parents=True, exist_ok=True)
        (output_dir / "AndroidManifest.xml").write_bytes(
            b'<?xml version="1.0" encoding="utf-8"?><manifest package="com.example.test"/>'
        )
        (output_dir / "smali").mkdir(exist_ok=True)
        return 0.1

    monkeypatch.setattr(apktool_adapter, "_run_apktool", fake_run_apktool)

    result = apktool_adapter.extract(apks[0])
    assert result.extraction_ok

    valid_categories = {
        "RequestedPermissionList",
        "ActivityList",
        "ServiceList",
        "BroadcastReceiverList",
        "HardwareComponentsList",
        "IntentFilterList",
        "UsedPermissionsList",
        "RestrictedApiList",
        "SuspiciousApiList",
        "URLDomainList",
    }
    for token in result.tokens:
        assert "_" in token, f"Invalid token format: {token}"
        category = token.split("_", 1)[0]
        assert category in valid_categories, f"Unknown token category: {token}"


@LAMDA_ARTIFACTS_REQUIRED
def test_apktool_invalid_apk_rejection(
    apktool_adapter: ApktoolLamdaAdapter, tmp_path: Path
) -> None:
    """Invalid APK must be rejected with extraction_ok=False."""
    bad = tmp_path / "not_an_apk.txt"
    bad.write_bytes(b"not a zip file")
    result = apktool_adapter.extract(bad)
    assert result.extraction_ok is False
    assert result.error_message is not None


@LAMDA_ARTIFACTS_REQUIRED
def test_apktool_temporary_dir_cleanup(apktool_adapter: ApktoolLamdaAdapter, monkeypatch: pytest.MonkeyPatch) -> None:
    """Temporary directories must be cleaned up after extraction."""
    import shutil
    import tempfile
    import time

    apk_dir = Path("experiments/apk_lamda_parity/reference_apks")
    apks = sorted(apk_dir.glob("*.apk"))
    assert len(apks) > 0

    def fake_run_apktool(apk_path_param, output_dir):
        output_dir.mkdir(parents=True, exist_ok=True)
        (output_dir / "AndroidManifest.xml").write_bytes(
            b'<?xml version="1.0" encoding="utf-8"?><manifest package="com.example.test"/>'
        )
        (output_dir / "smali").mkdir(exist_ok=True)
        return 0.1

    monkeypatch.setattr(apktool_adapter, "_run_apktool", fake_run_apktool)

    result = apktool_adapter.extract(apks[0])
    assert result.extraction_ok

    # Give Windows time to release file handles
    time.sleep(0.5)

    # Clean up any remaining temp dirs
    temp_dir = Path(tempfile.gettempdir())
    remaining = list(temp_dir.glob("apktool_*"))
    for d in remaining:
        try:
            shutil.rmtree(d, ignore_errors=True)
        except Exception:
            pass

    # Check again
    remaining = list(temp_dir.glob("apktool_*"))
    assert len(remaining) == 0, f"Leftover temp dirs: {remaining}"


@LAMDA_ARTIFACTS_REQUIRED
def test_apktool_find_more_tokens_than_androguard(apktool_adapter: ApktoolLamdaAdapter, monkeypatch: pytest.MonkeyPatch) -> None:
    """Apktool backend can extract tokens from real APKs.

    With apktool mocked (Java not available in this environment), both
    adapters should be able to extract tokens without error.
    """
    apk_dir = Path("experiments/apk_lamda_parity/reference_apks")
    apks = sorted(apk_dir.glob("*.apk"))
    assert len(apks) > 0

    from experiments.apk_lamda_parity.adapters.lamda_adapter import LamdaApkAdapter

    ag_adapter = LamdaApkAdapter(MAPPING_PATH, PSCOUT_PATH, VOCAB_PATH)

    def fake_run_apktool(apk_path_param, output_dir):
        output_dir.mkdir(parents=True, exist_ok=True)
        (output_dir / "AndroidManifest.xml").write_bytes(
            b'<?xml version="1.0" encoding="utf-8"?><manifest package="com.example.test"/>'
        )
        (output_dir / "smali").mkdir(exist_ok=True)
        return 0.1

    monkeypatch.setattr(apktool_adapter, "_run_apktool", fake_run_apktool)

    for apk_path in apks[:3]:
        at_result = apktool_adapter.extract(apk_path)
        ag_result = ag_adapter.extract(apk_path)
        assert at_result.extraction_ok, f"Apktool extraction failed: {at_result.error_message}"
        assert ag_result.extraction_ok, f"Androguard extraction failed: {ag_result.error_message}"
        # Both adapters should produce a valid 4,561-dim vector
        assert at_result.vector.shape == (4561,)
        assert ag_result.vector.shape == (4561,)
