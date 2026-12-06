"""Tests for Authenticode signature verification in PE raw records.

Covers:

* Validly signed PE file (signature_integrity = "valid").
* PE file with invalid Authenticode digest (signature_integrity = "invalid").
* Unsigned PE file (signature_integrity = "not_applicable").
* Preservation of existing certificate metadata fields.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from signify.authenticode.signed_file import SignedPEFile

from malguard.analyzers.pe.raw_record import (
    _authenticode,
    _common_name,
    _signer_subject,
)


def test_signify_pe_parser_import_is_available() -> None:
    assert callable(SignedPEFile)



REPO_ROOT = Path(__file__).resolve().parents[3]

# Test fixtures recovered from the local environment.
APK_TAMPERED = REPO_ROOT / "experiments" / "apk_candidate" / "v030" / "apk_candidate_v0.3.0.joblib"
# TreeSize installers recovered from E: drive for regression testing.
TREE_SIZE_TAMPERED = Path("E:/TreeSizeFreeSetup.exe")
TREE_SIZE_OFFICIAL = Path("E:/TreeSizeFreeSetup_OFFICIAL.exe")


def _authenticode_result(path: Path) -> dict:
    return _authenticode(path, coff_timestamp=0)


def test_validly_signed_pe_has_valid_integrity():
    """A validly signed PE file reports signature_integrity = "valid"."""
    if not TREE_SIZE_OFFICIAL.is_file():
        pytest.skip(f"{TREE_SIZE_OFFICIAL} not available on this machine")
    result = _authenticode_result(TREE_SIZE_OFFICIAL)
    assert result["signature_integrity"] == "valid"
    assert result["signature_reason"] == "successful"
    assert result["num_certs"] == 4
    assert result["signer_name"] == "JAM Software GmbH"
    assert result["program_name"] == "TreeSize Free"


def test_tampered_pe_has_invalid_integrity():
    """A PE file with an invalid Authenticity digest reports invalid."""
    if not TREE_SIZE_TAMPERED.is_file():
        pytest.skip(f"{TREE_SIZE_TAMPERED} not available on this machine")
    result = _authenticode_result(TREE_SIZE_TAMPERED)
    assert result["signature_integrity"] == "invalid"
    assert result["signature_reason"] == "invalid_digest"
    assert result["num_certs"] == 4
    assert result["signer_name"] == "JAM Software GmbH"
    assert result["program_name"] == "TreeSize Free"


def test_unsigned_pe_has_not_applicable_integrity(tmp_path: Path):
    """An unsigned PE file reports signature_integrity = "not_applicable"."""
    # Create a minimal PE file without a signature.
    pe_path = tmp_path / "unsigned.exe"
    # Write a minimal PE file with DOS header only
    pe_path.write_bytes(b"MZ" + b"\x00" * 1024)
    result = _authenticode_result(pe_path)
    assert result["signature_integrity"] == "not_applicable"
    assert result["signature_reason"] == "not_applicable"
    assert result["num_certs"] == 0
    assert result["signer_name"] is None
    assert result["program_name"] is None


def test_certificate_metadata_preserved():
    """Certificate metadata is still extracted correctly."""
    if not TREE_SIZE_OFFICIAL.is_file():
        pytest.skip(f"{TREE_SIZE_OFFICIAL} not available on this machine")
    result = _authenticode_result(TREE_SIZE_OFFICIAL)
    assert result["num_certs"] == 4
    assert result["self_signed"] == 1  # Root CA is self-signed
    assert result["latest_signing_time"] > 0


def test_396_feature_dimensions_unchanged():
    """The PE feature extraction still produces exactly 396 features."""
    if not TREE_SIZE_OFFICIAL.is_file():
        pytest.skip(f"{TREE_SIZE_OFFICIAL} not available on this machine")
    from malguard.analyzers.pe.analyzer import PEAnalyzer

    analyzer = PEAnalyzer()
    features = analyzer.extract_features(TREE_SIZE_OFFICIAL)
    assert len(features) == 396


class _Cert:
    def __init__(self, subject: str, issuer: str, serial: int) -> None:
        self.subject = subject
        self.issuer = issuer
        self.serial_number = serial


class _Signer:
    def __init__(self, issuer: str | None, serial: int | None) -> None:
        self.issuer = issuer
        self.serial_number = serial


class _SignedData:
    def __init__(self, certificates: list[_Cert]) -> None:
        self.certificates = certificates


ROOT = "CN=GlobalSign Root CA"
INTERMEDIATE = "CN=GlobalSign GCC R45 EV CodeSigning CA 2020"
LEAF = "CN=JAM Software GmbH, O=JAM Software GmbH, C=DE"


def test_signer_is_matched_by_issuer_and_serial_not_chain_position():
    """The first certificate in the chain is the root, not the signer."""
    certificates = [
        _Cert(ROOT, ROOT, 1),
        _Cert(INTERMEDIATE, ROOT, 2),
        _Cert(LEAF, INTERMEDIATE, 3),
    ]
    signer = _Signer(issuer=INTERMEDIATE, serial=3)
    subject = _signer_subject(_SignedData(certificates), signer)
    assert subject == LEAF
    assert _common_name(subject) == "JAM Software GmbH"
    assert _common_name(subject) != _common_name(ROOT)


def test_unidentifiable_signer_yields_no_identity():
    certificates = [_Cert(ROOT, ROOT, 1), _Cert(LEAF, INTERMEDIATE, 3)]
    signer = _Signer(issuer=INTERMEDIATE, serial=999)  # not embedded
    assert _signer_subject(_SignedData(certificates), signer) is None
    assert _common_name(_signer_subject(_SignedData(certificates), signer) or "") is None


def test_signer_without_issuer_or_serial_is_not_guessed():
    certificates = [_Cert(LEAF, INTERMEDIATE, 3)]
    assert _signer_subject(_SignedData(certificates), _Signer("", None)) is None
