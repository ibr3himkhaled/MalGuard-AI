"""Focused APK archive-entropy and permission-evidence tests."""

from __future__ import annotations

import struct
import zipfile
from pathlib import Path

from malguard.analyzers.apk.archive import (
    inspect_apk_archive,
    shannon_entropy,
)
from malguard.analyzers.apk.permissions import (
    classify_permissions,
    parse_manifest_permissions,
)
from config.settings import settings


def _zip(path: Path, entries: list[tuple[str, bytes]], compression=zipfile.ZIP_DEFLATED) -> Path:
    with zipfile.ZipFile(path, "w", compression) as archive:
        for name, data in entries:
            archive.writestr(name, data)
    return path


def test_ordinary_apk_entries_are_measured_not_flagged(tmp_path: Path) -> None:
    apk = _zip(
        tmp_path / "normal.apk",
        [
            ("AndroidManifest.xml", b"\x03\x00\x08\x00" + b"\x00" * 64),
            ("classes.dex", b"dex\n035\x00" + bytes(range(256)) * 8),
            (
                "res/layout/main.xml",
                (
                    "<layout>"
                    + "".join(
                        f'<item id="{index}" token="{(index * 7919) % 104729:06d}"/>'
                        for index in range(200)
                    )
                    + "</layout>"
                ).encode("ascii"),
            ),
        ],
    )

    result = inspect_apk_archive(apk)

    assert result.readable is True
    assert result.entry_count == 3
    assert result.suspicious_entries == []
    assert result.max_entry_entropy is not None
    assert 0.0 <= result.max_entry_entropy <= 8.0
    assert result.manifest_payload is not None


def test_over_compressed_entry_is_flagged_separately(tmp_path: Path) -> None:
    apk = _zip(
        tmp_path / "bomb.apk",
        [
            ("AndroidManifest.xml", b"\x03\x00\x08\x00"),
            ("assets/padding.bin", b"\x00" * (1024 * 1024)),
        ],
    )

    result = inspect_apk_archive(apk)

    assert [entry.name for entry in result.suspicious_entries] == ["assets/padding.bin"]
    assert result.suspicious_entries[0].over_compressed is True


def test_path_traversal_name_is_recorded_but_never_extracted(tmp_path: Path) -> None:
    before = {path.name for path in tmp_path.iterdir()}
    apk = _zip(
        tmp_path / "traversal.apk",
        [("AndroidManifest.xml", b"\x03\x00\x08\x00"), ("../evil.txt", b"payload")],
    )

    result = inspect_apk_archive(apk)

    unsafe = [entry for entry in result.entries if entry.unsafe_name]
    assert [entry.name for entry in unsafe] == ["../evil.txt"]
    assert "evil.txt" not in {path.name for path in tmp_path.iterdir()}
    assert {path.name for path in tmp_path.iterdir()} == before | {"traversal.apk"}


def test_entry_budget_stops_inspection(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(settings, "max_archive_entries", 3)
    apk = _zip(
        tmp_path / "many.apk",
        [(f"assets/{index}.bin", b"x") for index in range(10)],
    )

    result = inspect_apk_archive(apk)

    # The declared central directory exceeds the bound, so the archive is not
    # enumerated at all. Refusing is the safe answer; inventing a partial count
    # from an attacker-controlled directory would not be.
    assert result.truncated is True
    assert result.reason == "max_archive_entries"
    assert result.entry_count == 0
    assert result.entries == []


def test_entropy_measurement_is_bounded_and_real() -> None:
    assert shannon_entropy(b"") == 0.0
    assert shannon_entropy(b"\x00" * 100) == 0.0
    assert 0.9 < shannon_entropy(bytes(range(256))) <= 8.0


def test_permissions_are_deduped_classified_and_preserved() -> None:
    records = classify_permissions(
        [
            "android.permission.CAMERA",
            "android.permission.CAMERA",
            "android.permission.INTERNET",
            "com.vendor.permission.SPECIAL",
        ],
        min_sdk=21,
        target_sdk=33,
    )

    assert [record.name for record in records] == [
        "android.permission.CAMERA",
        "android.permission.INTERNET",
        "com.vendor.permission.SPECIAL",
    ]
    assert records[0].dangerous is True
    assert records[0].category == "camera"
    assert records[0].short_name == "CAMERA"
    assert records[0].min_sdk == 21
    assert records[0].target_sdk == 33
    assert records[2].custom is True
    assert records[2].dangerous is False
    assert records[2].category == "custom"


def test_text_manifest_preserves_max_sdk_version() -> None:
    payload = (
        b'<manifest xmlns:android="http://schemas.android.com/apk/res/android">'
        b'<uses-sdk android:minSdkVersion="21" android:targetSdkVersion="33"/>'
        b'<uses-permission android:name="android.permission.CAMERA" '
        b'android:maxSdkVersion="28"/>'
        b'<uses-permission android:name="com.vendor.permission.SPECIAL"/>'
        b"</manifest>"
    )

    parsed = parse_manifest_permissions(payload)

    assert parsed.parsed is True
    assert parsed.min_sdk == 21
    assert parsed.target_sdk == 33
    camera = parsed.permissions[0]
    assert camera.name == "android.permission.CAMERA"
    assert camera.max_sdk_version == 28
    assert camera.dangerous is True
    assert parsed.permissions[1].custom is True


def test_binary_axml_manifest_is_parsed() -> None:
    payload = _build_axml()
    parsed = parse_manifest_permissions(payload)

    assert parsed.parsed is True
    assert parsed.min_sdk == 21
    assert parsed.target_sdk == 33
    names = [record.name for record in parsed.permissions]
    assert names == ["android.permission.CAMERA"]
    assert parsed.permissions[0].max_sdk_version == 28


def test_unreadable_manifest_is_unknown_not_empty() -> None:
    parsed = parse_manifest_permissions(b"<manifest breaking garbage")
    assert parsed.parsed is False
    assert parsed.permissions == []
    assert parsed.reason


def test_analyzer_exposes_structured_permissions_and_declares_extensions(tmp_path: Path) -> None:
    from malguard.analyzers.apk.analyzer import APKAnalyzer
    from malguard.analyzers.apk.features import APK_STATIC_FEATURE_NAMES
    from malguard.evidence.diagnostics import diagnose_features
    from malguard.ml.universal_schema import UNIVERSAL_SCHEMA

    manifest = (
        b'<manifest xmlns:android="http://schemas.android.com/apk/res/android">'
        b'<uses-sdk android:minSdkVersion="21" android:targetSdkVersion="33"/>'
        b'<uses-permission android:name="android.permission.CAMERA"/>'
        b'<uses-permission android:name="com.vendor.permission.SPECIAL"/>'
        b"</manifest>"
    )
    apk = _zip(
        tmp_path / "declared.apk",
        [("AndroidManifest.xml", manifest), ("classes.dex", b"dex\n035\x00")],
    )

    features = APKAnalyzer().extract_features(apk)

    assert features["apk_entropy_basis"] == "container"
    assert features["min_sdk"] == 21
    assert features["target_sdk"] == 33
    assert features["permission_count"] == 2
    assert features["dangerous_permissions"] == 1
    names = [record["name"] for record in features["permission_details"]]
    assert names == ["android.permission.CAMERA", "com.vendor.permission.SPECIAL"]
    assert features["permission_details"][1]["custom"] is True
    assert features["permission_manifest_parsed"] is True

    report = diagnose_features(
        features,
        contract=UNIVERSAL_SCHEMA,
        extended_names=APK_STATIC_FEATURE_NAMES,
    )
    assert report.unexpected_count == 0
    assert report.extended_count > 0
    assert report.missing_required_count == 0


def test_unparsed_manifest_values_are_marked_as_policy_defaults(tmp_path: Path, monkeypatch) -> None:
    from malguard.analyzers.apk import features as apk_features

    monkeypatch.setattr(apk_features, "_analyze_with_androguard", lambda _path: None)
    apk = _zip(
        tmp_path / "unparsed.apk",
        [("AndroidManifest.xml", b"not a manifest at all")],
    )
    defaults: set[str] = set()

    features = apk_features.extract_apk_features(apk, defaults_out=defaults)

    assert features["permission_manifest_parsed"] is False
    assert features["permission_manifest_reason"]
    for name in (
        "num_permissions",
        "dangerous_permissions",
        "permission_details",
        "num_activities",
        "num_api_calls",
        "min_sdk",
        "target_sdk",
    ):
        assert name in defaults


def test_parsed_permissions_are_not_marked_as_defaults(tmp_path: Path, monkeypatch) -> None:
    from malguard.analyzers.apk import features as apk_features

    monkeypatch.setattr(apk_features, "_analyze_with_androguard", lambda _path: None)
    manifest = (
        b'<manifest xmlns:android="http://schemas.android.com/apk/res/android">'
        b'<uses-permission android:name="android.permission.CAMERA"/>'
        b"</manifest>"
    )
    apk = _zip(tmp_path / "parsed.apk", [("AndroidManifest.xml", manifest)])
    defaults: set[str] = set()

    features = apk_features.extract_apk_features(apk, defaults_out=defaults)

    assert features["permission_manifest_parsed"] is True
    assert features["dangerous_permissions"] == 1
    assert "num_permissions" not in defaults
    assert "dangerous_permissions" not in defaults
    # Components still require androguard; they are defaults, not zeros.
    assert "num_activities" in defaults


def _build_axml() -> bytes:
    strings = [
        "manifest",
        "uses-sdk",
        "uses-permission",
        "name",
        "minSdkVersion",
        "targetSdkVersion",
        "maxSdkVersion",
        "android.permission.CAMERA",
    ]
    pool = _string_pool(strings)
    elements = b"".join(
        [
            _start_element(
                strings.index("manifest"),
                [],
            ),
            _start_element(
                strings.index("uses-sdk"),
                [
                    (strings.index("minSdkVersion"), 0x10, 21),
                    (strings.index("targetSdkVersion"), 0x10, 33),
                ],
            ),
            _start_element(
                strings.index("uses-permission"),
                [
                    (strings.index("name"), 0x03, strings.index("android.permission.CAMERA")),
                    (strings.index("maxSdkVersion"), 0x10, 28),
                ],
            ),
        ]
    )
    return struct.pack("<HHI", 0x0003, 8, 8 + len(pool) + len(elements)) + pool + elements


def _string_pool(strings: list[str]) -> bytes:
    data = b""
    offsets: list[int] = []
    for value in strings:
        offsets.append(len(data))
        encoded = value.encode("utf-8")
        if len(encoded) < 0x80:
            data += bytes([len(encoded)])
        else:
            data += bytes([0x80 | (len(encoded) >> 8), len(encoded) & 0xFF])
        data += encoded + b"\x00"
    while len(data) % 4:
        data += b"\x00"
    header_size = 28
    strings_start = header_size + 4 * len(strings)
    body = struct.pack("<IIIII", len(strings), 0, 0x100, strings_start, 0)
    offsets_bytes = b"".join(struct.pack("<I", offset) for offset in offsets)
    size = header_size + len(offsets_bytes) + len(data)
    return struct.pack("<HHI", 0x0001, header_size, size) + body + offsets_bytes + data


def _start_element(tag_index: int, attributes: list[tuple[int, int, int]]) -> bytes:
    attr_bytes = b""
    for name_index, data_type, data in attributes:
        attr_bytes += struct.pack(
            "<IIIHBBi",
            0xFFFFFFFF,
            name_index,
            0xFFFFFFFF,
            8,
            0,
            data_type,
            data,
        )
    size = 36 + len(attr_bytes)
    header = struct.pack("<HHI", 0x0102, 16, size)
    node = struct.pack("<II", 0, 0)
    attr_ext = struct.pack(
        "<IIHHHHHH",
        0xFFFFFFFF,
        tag_index,
        20,
        20,
        len(attributes),
        0,
        0,
        0,
    )
    return header + node + attr_ext + attr_bytes
