"""M10 WS-C: APK/ZIP structural-validator tests.

All archives are built locally with stdlib zipfile. The two "hostile"
fixtures (encrypted manifest flag, CRC-corrupted entry) are produced by
deterministic byte patches applied to a locally built, otherwise valid
archive -- no real samples, no external downloads.
"""

from __future__ import annotations

import io
import zipfile
from pathlib import Path

import pytest

from malguard.validation import apk as apk_module
from malguard.validation.apk import validate_apk, validate_zip_container
from malguard.validation.result import StructuralStatus

MANIFEST = b"AndroidManifest.xml"


def _axml(payload: bytes = b"stub-chunk-table") -> bytes:
    """A minimal AXML-shaped payload: container header plus chunk stub."""
    return b"\x03\x00\x08\x00" + payload


def build_apk_bytes(manifest: bytes | None = None) -> bytes:
    """Small, structurally complete APK-like archive."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("AndroidManifest.xml", _axml() if manifest is None else manifest)
        zf.writestr("classes.dex", b"dex-en-035-classes")
        zf.writestr("META-INF/CERT.SF", b"Signature-Version: 1.0\n")
        zi = zipfile.ZipInfo("res/version.txt")
        zi.compress_type = zipfile.ZIP_STORED
        zf.writestr(zi, b"version-1.2.3")
    return buf.getvalue()


@pytest.fixture()
def apk_file(tmp_path: Path):
    def _write(data: bytes, name: str = "sample.apk") -> Path:
        target = tmp_path / name
        target.write_bytes(data)
        return target

    return _write


def _patch_flag_bits(
    data: bytes, name: str, local_flag_offset: int, central_flag_offset: int
) -> bytes:
    """Force the 'encrypted' GP bit on one entry in local + central headers."""
    out = bytearray(data)
    marker = name.encode()
    search = 0
    while True:
        index = bytes(out).find(marker, search)
        if index == -1:
            break
        if bytes(out[index - 30 : index - 26]) == b"PK\x03\x04":
            out[index - 30 + local_flag_offset] |= 0x01
        if bytes(out[index - 46 : index - 42]) == b"PK\x01\x02":
            out[index - 46 + central_flag_offset] |= 0x01
        search = index + 1
    return bytes(out)


class _BoundedSettings:
    """Test stand-in: same policy constants, patchable (the real settings
    carries a computed property for the byte ceiling)."""

    def __init__(
        self,
        entries: int = 10_000,
        ratio: int = 100,
        total: int = 512 * 1024 * 1024,
        apk_entries: int | None = None,
    ):
        self.max_archive_entries = entries
        # Defaults to the generic bound so tests that do not care about the
        # APK exception see the old behaviour.
        self.max_apk_archive_entries = (
            entries if apk_entries is None else apk_entries
        )
        self.max_decompression_ratio = ratio
        self.max_total_extracted_bytes = total


class TestZipContainerLevel:
    def test_valid_zip_container_is_validated(self, apk_file) -> None:
        result = validate_zip_container(apk_file(build_apk_bytes()), file_type="archive")
        assert result.status is StructuralStatus.VALIDATED
        assert result.file_type == "archive"
        names = [c.name for c in result.checks]
        assert "central_directory" in names
        assert "entry_count_within_bounds" in names
        assert "declared_size_within_bounds" in names
        assert "compression_ratio_within_bounds" in names
        integrity = next(c for c in result.checks if c.name == "entry_integrity")
        assert "verified" in integrity.evidence

    def test_container_level_has_no_android_semantics(self, apk_file) -> None:
        """A ZIP with no manifest is a valid container; it is NOT an APK."""
        # Same-length rename: shorter names shift offsets and corrupt the file.
        plain = build_apk_bytes().replace(MANIFEST, b"InjectedManifest.zz")
        assert b"AndroidManifest.xml" not in plain
        result = validate_zip_container(apk_file(plain), file_type="archive")
        assert result.status is StructuralStatus.VALIDATED
        assert all(c.name != "manifest_present" for c in result.checks)

    def test_empty_file_is_invalid_with_honest_evidence(self, tmp_path: Path) -> None:
        target = tmp_path / "empty.zip"
        target.write_bytes(b"")
        result = validate_zip_container(target)
        assert result.status is StructuralStatus.INVALID
        central = next(c for c in result.checks if c.name == "central_directory")
        assert "empty" in central.evidence

    def test_signature_without_central_directory_is_invalid(self, tmp_path: Path) -> None:
        """PK signature + damaged central directory: evidence must name the
        distinction, never report a parser error as invalid input."""
        target = tmp_path / "broken.zip"
        data = bytearray(build_apk_bytes())
        first_cdir = bytes(data).find(b"PK\x01\x02")
        data[first_cdir : first_cdir + 4] = b"PK\xFF\x02"
        target.write_bytes(bytes(data))
        result = validate_zip_container(target)
        assert result.status is StructuralStatus.INVALID
        central = next(c for c in result.checks if c.name == "central_directory")
        assert "signature present" in central.evidence
        assert "central directory" in central.evidence

    def test_truncated_archive_is_invalid(self, tmp_path: Path) -> None:
        target = tmp_path / "cut.zip"
        target.write_bytes(build_apk_bytes()[:-40])
        result = validate_zip_container(target)
        assert result.status is StructuralStatus.INVALID

    def test_traversal_name_recorded_as_provenance_not_invalidity(
        self, apk_file
    ) -> None:
        """Structural validity is not benignness: an unsafe member name is
        evidence a downstream security consumer can act on, but the ZIP
        itself is structurally sound."""
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("AndroidManifest.xml", _axml())
            zf.writestr("../evil.py", b"print('hop')")
        result = validate_zip_container(apk_file(buf.getvalue()))
        safety = next(c for c in result.checks if c.name == "entry_name_safety")
        assert safety.passed
        assert "outside the extraction root" in safety.evidence

    def test_entry_count_bound_is_enforced(
        self, apk_file, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        target = apk_file(build_apk_bytes())
        monkeypatch.setattr(apk_module, "settings", _BoundedSettings(entries=3))
        result = validate_zip_container(target)
        assert result.status is StructuralStatus.INVALID
        bound = next(c for c in result.checks if c.name == "entry_count_within_bounds")
        assert not bound.passed

    def test_apk_package_validation_uses_the_apk_entry_bound(
        self, apk_file, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The generic ZIP bound stays 1,000; a real APK has its own budget."""
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("AndroidManifest.xml", _axml())
            for index in range(9):
                zf.writestr(f"assets/{index}.bin", b"x")
        target = apk_file(buf.getvalue())
        monkeypatch.setattr(
            apk_module, "settings", _BoundedSettings(entries=3, apk_entries=10)
        )

        container = validate_zip_container(target)
        assert container.status is StructuralStatus.INVALID

        result = validate_apk(target)
        assert result.status is StructuralStatus.VALIDATED

    def test_decompression_ratio_bound_reuses_existing_policy(
        self, apk_file, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("AndroidManifest.xml", _axml(b"z" * 2000))
        target = apk_file(buf.getvalue())
        monkeypatch.setattr(apk_module, "settings", _BoundedSettings(ratio=1))
        result = validate_zip_container(target)
        assert result.status is StructuralStatus.INVALID
        ratio = next(
            c for c in result.checks if c.name == "compression_ratio_within_bounds"
        )
        assert not ratio.passed

    def test_declared_size_bound_reuses_existing_policy(
        self, apk_file, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        target = apk_file(build_apk_bytes())
        monkeypatch.setattr(apk_module, "settings", _BoundedSettings(total=64))
        result = validate_zip_container(target)
        assert result.status is StructuralStatus.INVALID
        size = next(
            c for c in result.checks if c.name == "declared_size_within_bounds"
        )
        assert not size.passed

    def test_crc_corruption_is_detected_within_budget(self, tmp_path: Path) -> None:
        """Flip one byte of a stored member; the bounded CRC pass must fail
        with the entry named."""
        data = bytearray(build_apk_bytes())
        marker = b"version-1.2.3"
        index = bytes(data).find(marker)
        data[index] ^= 0xFF
        target = tmp_path / "corrupt-crc.apk"
        target.write_bytes(bytes(data))
        result = validate_zip_container(target)
        assert result.status is StructuralStatus.INVALID
        integrity = next(c for c in result.checks if c.name == "entry_integrity")
        assert not integrity.passed
        assert "res/version.txt" in integrity.evidence

    def test_parser_unavailable_is_unsupported_not_invalid(
        self, apk_file, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def _raise(*args: object, **kwargs: object) -> object:
            raise ImportError("zipfile machinery unavailable")

        target = apk_file(build_apk_bytes())
        monkeypatch.setattr(apk_module.zipfile, "ZipFile", _raise)
        result = validate_zip_container(target)
        assert result.status is StructuralStatus.UNSUPPORTED
        assert result.parser_available is False
        assert result.reason is not None


class TestAndroidPackageLevel:
    def test_valid_apk_is_validated(self, apk_file) -> None:
        result = validate_apk(apk_file(build_apk_bytes()))
        assert result.status is StructuralStatus.VALIDATED
        names = [c.name for c in result.checks]
        assert "manifest_present" in names
        assert "manifest_unique" in names
        assert "manifest_payload" in names
        payload = next(c for c in result.checks if c.name == "manifest_payload")
        assert "not parsed" in payload.evidence  # limitation stated, not hidden

    def test_package_level_distinct_from_container_level(self, apk_file) -> None:
        """The no-manifest archive is a valid ZIP and an invalid APK."""
        plain = build_apk_bytes().replace(MANIFEST, b"InjectedManifest.zz")
        container = validate_zip_container(apk_file(plain), file_type="archive")
        package = validate_apk(apk_file(plain))
        assert container.status is StructuralStatus.VALIDATED
        assert package.status is StructuralStatus.INVALID
        assert "manifest_present" in package.failed_checks

    def test_case_variant_manifest_name_is_rejected(self, apk_file) -> None:
        plain = build_apk_bytes().replace(MANIFEST, b"androidManifest.xml")
        result = validate_apk(apk_file(plain))
        assert result.status is StructuralStatus.INVALID
        present = next(c for c in result.checks if c.name == "manifest_present")
        assert "case-sensitive" in present.evidence

    def test_duplicate_manifest_entries_are_rejected(self, apk_file) -> None:
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("AndroidManifest.xml", _axml())
            zf.writestr("AndroidManifest.xml", _axml(b"different-chunk"))
        result = validate_apk(apk_file(buf.getvalue()))
        assert result.status is StructuralStatus.INVALID
        unique = next(c for c in result.checks if c.name == "manifest_unique")
        assert "2 entries" in unique.evidence

    def test_empty_manifest_is_rejected(self, apk_file) -> None:
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("AndroidManifest.xml", b"")
        result = validate_apk(apk_file(buf.getvalue()))
        assert result.status is StructuralStatus.INVALID
        payload = next(c for c in result.checks if c.name == "manifest_payload")
        assert "empty" in payload.evidence

    def test_non_axml_manifest_is_rejected(self, apk_file) -> None:
        result = validate_apk(apk_file(build_apk_bytes(manifest=b"<manifest/>")))
        assert result.status is StructuralStatus.INVALID
        payload = next(c for c in result.checks if c.name == "manifest_payload")
        assert "AXML chunk header" in payload.evidence

    def test_oversized_manifest_bound(
        self, apk_file, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        target = apk_file(build_apk_bytes())
        monkeypatch.setattr(apk_module, "MANIFEST_READ_BOUND", 16)
        result = validate_apk(target)
        assert result.status is StructuralStatus.INVALID
        payload = next(c for c in result.checks if c.name == "manifest_payload")
        assert not payload.passed
        assert "bound" in payload.evidence

    def test_encrypted_manifest_flag_is_survivable_and_reported(
        self, tmp_path: Path
    ) -> None:
        """GP encrypted flag on the manifest entry: container stays valid,
        but the manifest payload cannot be honestly verified."""
        data = _patch_flag_bits(build_apk_bytes(), "AndroidManifest.xml", 6, 8)
        target = tmp_path / "encrypted-manifest.apk"
        target.write_bytes(data)
        result = validate_apk(target)
        assert result.status is StructuralStatus.INVALID
        payload = next(c for c in result.checks if c.name == "manifest_payload")
        assert not payload.passed

    def test_parser_unavailable_is_unsupported_not_invalid(
        self, apk_file, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def _raise(*args: object, **kwargs: object) -> object:
            raise ImportError("zipfile machinery unavailable")

        target = apk_file(build_apk_bytes())
        monkeypatch.setattr(apk_module.zipfile, "ZipFile", _raise)
        result = validate_apk(target)
        assert result.status is StructuralStatus.UNSUPPORTED
        assert result.parser_available is False

    def test_repeated_validation_is_deterministic(self, apk_file) -> None:
        target = apk_file(build_apk_bytes())
        first, second = validate_apk(target), validate_apk(target)
        assert first.checks == second.checks
        assert first.status == second.status


class TestHonesty:
    def test_no_raw_payloads_in_evidence(self, apk_file) -> None:
        """Evidence never carries member contents -- names and counts only."""
        secret_payload = b"\x03\x00\x08\x00private-marker-content"
        result = validate_apk(apk_file(build_apk_bytes(manifest=secret_payload)))
        for check in result.checks:
            assert "private-marker-content" not in check.evidence

    def test_structural_status_is_not_a_verdict(self, apk_file) -> None:
        result = validate_apk(apk_file(build_apk_bytes()))
        assert result.status is StructuralStatus.VALIDATED
        assert not hasattr(result, "is_malicious")
