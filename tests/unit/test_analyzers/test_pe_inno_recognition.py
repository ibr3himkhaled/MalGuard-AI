"""Structural Inno Setup overlay recognition without vendor trust assumptions."""

from __future__ import annotations

import math
from collections import Counter
from pathlib import Path

import pefile
import pytest

from malguard.analyzers.pe.raw_record import build_pe_raw_record
from malguard.risk.engine import RiskEngine
from tests.support.inno_setup_fixture import (
    INNO_OFFSET_TABLE_MAGIC,
    build_inno_setup_pe,
)
from tests.support.minimal_pe import build_minimal_pe


def _shannon(data: bytes) -> float:
    counts = Counter(data)
    total = len(data)
    return -sum((count / total) * math.log2(count / total) for count in counts.values())


def _raw(path: Path) -> dict:
    return build_pe_raw_record(path)


def _write(tmp_path: Path, name: str, data: bytes) -> Path:
    target = tmp_path / name
    target.write_bytes(data)
    return target


def _assert_overlay_measurements(path: Path, record: dict) -> None:
    data = path.read_bytes()
    with pefile.PE(data=data, fast_load=True) as pe:
        offset = pe.get_overlay_data_start_offset()
    assert offset is not None
    tail = data[offset:]
    overlay = record["section"]["overlay"]
    assert overlay["offset"] == offset
    assert overlay["size"] == len(tail)
    assert overlay["size_ratio"] == len(tail) / len(data)
    assert overlay["entropy"] == pytest.approx(_shannon(tail), rel=1e-12)


def test_valid_inno_setup_structural_fixture_is_confirmed(tmp_path: Path) -> None:
    path = _write(tmp_path, "inno-valid.exe", build_inno_setup_pe())

    record = _raw(path)
    overlay = record["section"]["overlay"]

    assert overlay["container"] == "inno"
    assert overlay["container_confidence"] == "confirmed"
    evidence = overlay["container_evidence"]
    assert evidence["method"] == "inno_setup_loader_offset_table"
    assert evidence["table_version"] == 2
    assert evidence["table_offset"] is not None
    assert evidence["table_crc_valid"] is True
    assert evidence["bounds_valid"] is True
    assert evidence["setup_data_version"] == "6.7.0"
    assert evidence["setup_data_id_valid"] is True
    assert evidence["compressed_exe_header_valid"] is True
    assert evidence["overlay_offset_matches"] is True
    assert evidence["overlay_starts_with_zlib_id"] is True
    assert evidence["reasons"] == []
    assert overlay["offset"] == 1536
    _assert_overlay_measurements(path, record)


def test_version_one_inno_offset_table_is_confirmed(tmp_path: Path) -> None:
    path = _write(
        tmp_path,
        "inno-v1.exe",
        build_inno_setup_pe(
            table_version=1,
            setup_version="6.1.0",
            exe_header_layout="uint32",
        ),
    )

    overlay = _raw(path)["section"]["overlay"]

    assert overlay["container"] == "inno"
    assert overlay["container_confidence"] == "confirmed"
    assert overlay["container_evidence"]["table_version"] == 1
    assert overlay["container_evidence"]["setup_data_version"] == "6.1.0"


def test_malformed_inno_table_crc_is_probable_not_confirmed(tmp_path: Path) -> None:
    data = bytearray(build_inno_setup_pe())
    table_offset = data.find(INNO_OFFSET_TABLE_MAGIC)
    assert table_offset > 0
    data[table_offset + 63] ^= 0xFF
    path = _write(tmp_path, "inno-bad-crc.exe", bytes(data))

    record = _raw(path)
    overlay = record["section"]["overlay"]

    assert overlay["container"] == "inno"
    assert overlay["container_confidence"] == "probable"
    assert overlay["container_evidence"]["table_crc_valid"] is False
    assert "table_crc_invalid" in overlay["container_evidence"]["reasons"]
    _assert_overlay_measurements(path, record)


def test_truncated_inno_installer_is_probable_and_safe(tmp_path: Path) -> None:
    data = build_inno_setup_pe()
    path = _write(tmp_path, "inno-truncated.exe", data[:3000])

    record = _raw(path)
    overlay = record["section"]["overlay"]

    assert overlay["container"] == "inno"
    assert overlay["container_confidence"] == "probable"
    assert overlay["container_evidence"]["bounds_valid"] is False
    assert "offsets_out_of_bounds" in overlay["container_evidence"]["reasons"]
    _assert_overlay_measurements(path, record)


def test_generic_executable_with_large_high_entropy_overlay_stays_unrecognized(
    tmp_path: Path,
) -> None:
    payload = bytes((i * 131 + 17) % 256 for i in range(64 * 1024))
    path = _write(tmp_path, "generic-overlay.exe", build_minimal_pe() + payload)

    record = _raw(path)
    overlay = record["section"]["overlay"]

    assert overlay["container"] is None
    assert overlay.get("container_confidence") is None
    assert overlay["size"] == len(payload)
    _assert_overlay_measurements(path, record)
    result = RiskEngine().compute(
        {"entropy": 7.9},
        None,
        pe_evidence={"pe_layout": record["section"]},
    )
    entropy = next(f for f in result.breakdown if f.factor_name == "High Entropy")
    assert "no installer/archive container was recognized" in entropy.description
    assert entropy.contribution == 19.0


def test_unrelated_packed_executable_is_not_inno(tmp_path: Path) -> None:
    packed_tail = b"UPX!" + bytes((i * 97 + 5) % 256 for i in range(8192))
    path = _write(tmp_path, "packed.exe", build_minimal_pe() + packed_tail)

    overlay = _raw(path)["section"]["overlay"]

    assert overlay["container"] is None
    assert overlay.get("container_confidence") is None


def test_incidental_inno_string_in_executable_is_not_recognized(tmp_path: Path) -> None:
    overlay = b"Inno Setup is mentioned here, but this is not an installer structure."
    path = _write(tmp_path, "incidental-string.exe", build_minimal_pe() + overlay * 8)

    overlay_record = _raw(path)["section"]["overlay"]

    assert overlay_record["container"] is None
    assert overlay_record.get("container_confidence") is None


def test_conflicting_overlay_marker_is_probable_not_confirmed(tmp_path: Path) -> None:
    data = bytearray(build_inno_setup_pe())
    overlay_start = 1536
    data[overlay_start : overlay_start + 8] = b"NOT-ZLIB"
    path = _write(tmp_path, "inno-conflicting-overlay.exe", bytes(data))

    overlay = _raw(path)["section"]["overlay"]

    assert overlay["container"] == "inno"
    assert overlay["container_confidence"] == "probable"
    assert overlay["container_evidence"]["overlay_starts_with_zlib_id"] is False
    assert overlay["container_evidence"]["overlay_offset_matches"] is True
    assert "overlay_chunk_id_missing" in overlay["container_evidence"]["reasons"]


def test_supported_non_inno_installer_container_is_preserved(tmp_path: Path) -> None:
    payload = b"MSCF\x00\x00\x00\x00" + bytes(range(256)) * 8
    path = _write(tmp_path, "cab-overlay.exe", build_minimal_pe() + payload)

    overlay = _raw(path)["section"]["overlay"]

    assert overlay["container"] == "cab"
    assert overlay.get("container_confidence") is None
    _assert_overlay_measurements(path, _raw(path))


def test_overlay_measurements_are_preserved_on_confirmed_inno(tmp_path: Path) -> None:
    path = _write(tmp_path, "inno-measure.exe", build_inno_setup_pe())
    expected_data = path.read_bytes()
    expected_tail = expected_data[1536:]

    overlay = _raw(path)["section"]["overlay"]

    assert overlay["offset"] == 1536
    assert overlay["size"] == len(expected_tail)
    assert overlay["size_ratio"] == len(expected_tail) / len(expected_data)
    assert overlay["entropy"] == pytest.approx(_shannon(expected_tail), rel=1e-12)


def test_confirmed_inno_context_changes_wording_not_score() -> None:
    layout = {
        "offset": 4096,
        "size": 8192,
        "size_ratio": 0.9,
        "entropy": 7.99,
        "container": "inno",
        "container_confidence": "confirmed",
        "container_evidence": {
            "method": "inno_setup_loader_offset_table",
            "table_crc_valid": True,
            "setup_data_version": "6.7.0",
        },
    }
    result = RiskEngine().compute(
        {"entropy": 7.5},
        None,
        pe_evidence={"pe_layout": {"overlay": layout}},
    )
    finding = next(f for f in result.breakdown if f.factor_name == "High Entropy")
    assert "structurally verified inno container" in finding.description
    assert "6.7.0" in finding.description
    assert "no points are subtracted" in finding.description
    assert finding.contribution == 15.0


def test_probable_inno_context_is_explicitly_partial_not_confirmed() -> None:
    layout = {
        "offset": 4096,
        "size": 8192,
        "size_ratio": 0.9,
        "entropy": 7.99,
        "container": "inno",
        "container_confidence": "probable",
        "container_evidence": {"reasons": ["table_crc_invalid"]},
    }
    result = RiskEngine().compute(
        {"entropy": 7.5},
        None,
        pe_evidence={"pe_layout": {"overlay": layout}},
    )
    finding = next(f for f in result.breakdown if f.factor_name == "High Entropy")
    assert "probable inno" in finding.description
    assert "structurally verified" not in finding.description
    assert "context only, no points are subtracted" in finding.description
    assert finding.contribution == 15.0


def test_inno_fixture_table_magic_is_not_enough_for_zero_score() -> None:
    features: dict[str, float | int | str | bool] = {
        "entropy": 7.9,
        "suspicious_api_count": 4,
    }
    result = RiskEngine().compute(
        features,
        None,
        pe_evidence={
            "pe_layout": {
                "overlay": {
                    "offset": 0,
                    "size": 100,
                    "size_ratio": 0.9,
                    "entropy": 8.0,
                    "container": "inno",
                    "container_confidence": "confirmed",
                }
            }
        },
    )
    assert result.score > 0
    assert any(f.factor_name == "Suspicious API Imports" for f in result.breakdown)
