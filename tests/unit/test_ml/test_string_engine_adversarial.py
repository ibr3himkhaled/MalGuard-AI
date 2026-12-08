"""M29 adversarial trigger-filter safety: no false negatives.

Every trigger-filtered pattern's trigger must be a *necessary* condition:
any match of the original regex must contain at least one trigger character.
This module creates adversarial strings that nearly match or contain
unexpected character combinations, verifying the optimized path produces
identical results to the original thrember regex.

Each test asserts full keyword-feature dict equality between the optimized
M28 engine and the reference thrember StringExtractor.
"""
from __future__ import annotations

from malguard.ml.universal_features import _ensure_thrember_signify_compatibility

# The frozen thrember wheel uses legacy Signify names; without the bridge its
# import fails and this whole module silently collects zero tests.
_ensure_thrember_signify_compatibility()

try:
    from thrember.features import StringExtractor as ReferenceSE
except ImportError as exc:
    if "SignedPEFile" not in str(exc):
        raise
    import pytest

    pytest.skip(
        "The byte-preserved thrember reference wheel uses the legacy "
        "signify.authenticode.SignedPEFile import; provision a compatible "
        "reference wheel to run parity-only tests.",
        allow_module_level=True,
    )

from malguard.ml import universal_features as uf

Fast = uf._fast_string_extractor()


def _ref_and_fast(bytez):
    fast_counts = Fast.raw_features(bytez)["string_counts"]
    ref_counts = ReferenceSE().raw_features(bytez, pe=None)["string_counts"]
    return fast_counts, ref_counts


def _strs(s):
    """Build bytez joining printable strings on NUL separators."""
    return b"\x00".join(s)


def test_nearly_ipv4_without_period():
    bytez = _strs([b"19216801", b"a.1.2.3", b"x1.2.3.4y"])
    fc, rc = _ref_and_fast(bytez)
    assert fc == rc


def test_nearly_url_without_colon():
    bytez = _strs([b"http//evil.com", b"https://good", b"ftp://good"])
    fc, rc = _ref_and_fast(bytez)
    assert fc == rc
    assert fc.get("url", 0) == 2


def test_nearly_mac_without_colon():
    bytez = _strs([b"aa-bb-cc-dd-ee-ff", b"aa:bb:cc:dd:ee:ff"])
    fc, rc = _ref_and_fast(bytez)
    assert fc == rc


def test_nearly_registry_without_hk_prefix():
    bytez = _strs([b"HKCUx", b"KHEY_", b"NOT_A_KEY"])
    fc, rc = _ref_and_fast(bytez)
    assert fc == rc


def test_nearly_btc_wrong_first_char():
    bytez = _strs(
        [
            b"2A2b3C4d5E6f7G8h9I0jK1lL2mM3nN4oO5",
            b"4A2b3C4d5E6f7G8h9I0jK1lL2mM3nN4oO5",
            b"1A2b3C4d5E6f7G8h9I0jK1lL2mM3nN4oO5p",
        ]
    )
    fc, rc = _ref_and_fast(bytez)
    assert fc == rc


def test_nearly_click_case_insensitive():
    bytez = _strs([b"Click(", b".CLICK(", b".click(", b"click"])
    fc, rc = _ref_and_fast(bytez)
    assert fc == rc


def test_nearly_file_path_without_c():
    bytez = _strs([b"D:/test", b"C:/test", b"/test"])
    fc, rc = _ref_and_fast(bytez)
    assert fc == rc


def test_nearly_dos_msg_without_exclamation():
    bytez = _strs([b"This program ", b"!This program ", b"!!!"])
    fc, rc = _ref_and_fast(bytez)
    assert fc == rc


def test_all_trigger_patterns_agree_on_complex_corpus():
    bytez = _strs(
        [
            b"http://test",
            b"1.2.3.4",
            b"::1",
            b"aa:bb:cc:dd:ee:ff",
            b"1A2b3C4d5E6f7G8h9I0jK1lL2mM3nN4oO5p",
            b"C:/test",
            b"!This program ",
            b"KHEY_current",
            b".click(",
            b"no_triggers_here",
        ]
    )
    fc, rc = _ref_and_fast(bytez)
    assert fc == rc


def test_multiple_occurrences_count_once():
    bytez = b"system system system"
    fc = Fast.raw_features(bytez)["string_counts"]
    rc = ReferenceSE().raw_features(bytez, pe=None)["string_counts"]
    assert fc == rc
    assert fc.get("system", 0) == rc.get("system", 0) == 1


def test_all_boundary_printable_bytes():
    # Stress every printable byte near triggers
    all_printable = bytes(range(0x20, 0x80))
    bytez = _strs([all_printable, b"http://x.com", b"1.2.3.4", b"abc"])
    fc, rc = _ref_and_fast(bytez)
    assert fc == rc
