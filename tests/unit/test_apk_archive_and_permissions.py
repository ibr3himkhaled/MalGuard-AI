"""Focused APK archive-entropy and permission-evidence tests."""

from __future__ import annotations

import struct
import zipfile
from pathlib import Path

from config.settings import settings
from malguard.analyzers.apk.archive import (
    inspect_apk_archive,
    shannon_entropy,
)
from malguard.analyzers.apk.permissions import (
    DANGEROUS_PERMISSIONS,
    PERMISSION_CATEGORIES,
    PERMISSION_REGISTRY,
    PROTECTION_LEVELS,
    classify_permission,
    classify_permissions,
    parse_manifest_permissions,
)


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


def test_apk_entry_bound_is_larger_than_the_generic_archive_bound(
    tmp_path: Path, monkeypatch
) -> None:
    """An APK is not a generic archive: its own bound applies end to end."""
    monkeypatch.setattr(settings, "max_archive_entries", 3)
    monkeypatch.setattr(settings, "max_apk_archive_entries", 10)
    apk = _zip(
        tmp_path / "many.apk",
        [("AndroidManifest.xml", b"\x03\x00\x08\x00")]
        + [(f"assets/{index}.bin", b"x") for index in range(9)],
    )

    result = inspect_apk_archive(apk)

    assert result.readable is True
    assert result.truncated is False
    assert result.entry_count == 10


def test_apk_detection_uses_the_apk_entry_bound(tmp_path: Path, monkeypatch) -> None:
    from malguard.core.file_type_detector import FileTypeDetector

    monkeypatch.setattr(settings, "max_archive_entries", 3)
    monkeypatch.setattr(settings, "max_apk_archive_entries", 10)
    apk = _zip(
        tmp_path / "many.apk",
        [("AndroidManifest.xml", b"\x03\x00\x08\x00")]
        + [(f"assets/{index}.bin", b"x") for index in range(9)],
    )

    verdict = FileTypeDetector().detect(apk)

    assert verdict.file_type == "apk"
    assert verdict.valid is True


def test_entry_budget_stops_inspection(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(settings, "max_apk_archive_entries", 3)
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
    assert features["declared_dangerous_count"] == 1
    assert features["risk_eligible_dangerous_count"] == 1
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


def test_unparsed_manifest_values_are_marked_as_policy_defaults(
    tmp_path: Path, monkeypatch
) -> None:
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


def test_manifest_parser_does_not_run_whole_program_dex_analysis(
    tmp_path: Path, monkeypatch
) -> None:
    """The manifest parser must not pay for a DEX xref build it discards."""
    from malguard.analyzers.apk import features as apk_features

    def forbidden(*_args, **_kwargs):
        raise AssertionError("AnalyzeAPK must not be used for manifest features")

    monkeypatch.setattr("androguard.misc.AnalyzeAPK", forbidden)
    apk = _zip(tmp_path / "axml.apk", [("AndroidManifest.xml", _build_axml())])

    parser = apk_features._analyze_with_androguard(apk)

    assert parser is not None


def test_platform_protection_levels_drive_classification_not_names() -> None:
    normal = classify_permission(
        "android.permission.INTERNET", min_sdk=21, target_sdk=33
    )
    dangerous = classify_permission(
        "android.permission.READ_PHONE_STATE", min_sdk=21, target_sdk=33
    )
    restricted = classify_permission(
        "android.permission.RECEIVE_MMS", min_sdk=21, target_sdk=33
    )
    special = classify_permission(
        "android.permission.WRITE_SETTINGS", min_sdk=21, target_sdk=33
    )
    storage = classify_permission(
        "android.permission.WRITE_EXTERNAL_STORAGE", min_sdk=21, target_sdk=33
    )

    assert normal.protection_level == "normal"
    assert normal.dangerous is False
    assert normal.effective_dangerous is False
    assert normal.risk_points == 0.0

    assert dangerous.protection_level == "dangerous"
    assert dangerous.effective_dangerous is True
    assert dangerous.risk_points == 5.0

    assert restricted.protection_level == "dangerous"
    assert restricted.restricted is True
    assert restricted.effective_dangerous is True

    assert special.protection_level == "special_access"
    assert special.special_access is True
    assert special.dangerous is False

    # Dangerous by platform classification, but ineffective for this SDK range.
    assert storage.dangerous is True
    assert storage.protection_level == "deprecated_or_ineffective"
    assert storage.effective_dangerous is False
    assert storage.risk_points == 0.0
    assert storage.sdk_note


def test_unknown_and_custom_permissions_are_preserved_and_unscored() -> None:
    custom = classify_permission("com.vendor.permission.SPECIAL")
    unknown = classify_permission("android.permission.NOT_A_REAL_PERMISSION")

    assert custom.custom is True
    assert custom.risk_category == "custom"
    assert custom.dangerous is False
    assert custom.risk_points == 0.0
    assert custom.rationale

    assert unknown.custom is False
    assert unknown.risk_category == "unknown"
    assert unknown.dangerous is False
    assert unknown.risk_points == 0.0
    assert unknown.rationale


def test_classification_is_deduped_by_full_name_and_keeps_requested_flag() -> None:
    records = classify_permissions(
        [
            "android.permission.CAMERA",
            "android.permission.CAMERA",
            "com.vendor.permission.SPECIAL",
        ],
        min_sdk=21,
        target_sdk=33,
    )

    assert [record.name for record in records] == [
        "android.permission.CAMERA",
        "com.vendor.permission.SPECIAL",
    ]
    assert all(record.requested is True for record in records)
    # A manifest declaration never claims a runtime grant.
    assert all(record.granted is None for record in records)


def test_registry_metadata_is_consistent_and_documented() -> None:
    for name, definition in PERMISSION_REGISTRY.items():
        assert name.startswith("android.permission.")
        assert definition.level in PROTECTION_LEVELS
        assert definition.group
        assert definition.summary
    assert set(PERMISSION_CATEGORIES) == set(PERMISSION_REGISTRY)
    assert PERMISSION_CATEGORIES["android.permission.CAMERA"] == "camera"
    assert DANGEROUS_PERMISSIONS == {
        name
        for name, definition in PERMISSION_REGISTRY.items()
        if definition.level == "dangerous"
    }


def test_extraction_does_not_count_a_deprecated_request_as_effective(
    tmp_path: Path,
) -> None:
    from malguard.analyzers.apk.analyzer import APKAnalyzer

    manifest = (
        b'<manifest xmlns:android="http://schemas.android.com/apk/res/android">'
        b'<uses-sdk android:minSdkVersion="21" android:targetSdkVersion="33"/>'
        b'<uses-permission android:name="android.permission.READ_EXTERNAL_STORAGE"/>'
        b'<uses-permission android:name="android.permission.CAMERA"/>'
        b"</manifest>"
    )
    apk = _zip(
        tmp_path / "deprecated.apk",
        [("AndroidManifest.xml", manifest), ("classes.dex", b"dex\n035\x00")],
    )

    features = APKAnalyzer().extract_features(apk)
    records = {record["name"]: record for record in features["permission_details"]}

    # The platform still classifies the request as dangerous ...
    assert records["android.permission.READ_EXTERNAL_STORAGE"]["dangerous"] is True
    # ... but it grants nothing for this target SDK, so it is not scored.
    assert (
        records["android.permission.READ_EXTERNAL_STORAGE"]["risk_category"]
        == "deprecated_or_ineffective"
    )
    assert features["dangerous_permissions"] == 1
    assert features["dangerous_permission_unbounded"] == 1
    # Two platform-dangerous declarations, one of which is ineffective for
    # this SDK range and therefore not a risk-scoring input.
    assert features["declared_dangerous_count"] == 2
    assert features["risk_eligible_dangerous_count"] == 1
