"""Compatibility tests for the frozen thrember wheel and current Signify."""

from __future__ import annotations


def test_frozen_thrember_legacy_signify_names_are_restored(monkeypatch) -> None:
    import signify.authenticode as authenticode
    from signify.authenticode.signed_file import SignedPEFile

    from malguard.ml.universal_features import _ensure_thrember_signify_compatibility

    # Model the current upstream API even when this test runs with an older
    # Signify release that still exposes one or both legacy aliases.
    monkeypatch.delattr(authenticode, "SignedPEFile", raising=False)
    monkeypatch.delattr(SignedPEFile, "iter_signed_datas", raising=False)

    _ensure_thrember_signify_compatibility()

    assert authenticode.SignedPEFile is SignedPEFile
    assert SignedPEFile.iter_signed_datas is SignedPEFile.iter_embedded_signatures


def test_legacy_signify_iterator_can_be_called_for_an_unsigned_pe() -> None:
    from io import BytesIO

    from signify.authenticode.signed_file import SignedPEFile

    from malguard.ml.universal_features import _ensure_thrember_signify_compatibility
    from tests.support.minimal_pe import build_minimal_pe

    _ensure_thrember_signify_compatibility()
    signed_file = SignedPEFile(BytesIO(build_minimal_pe()))

    assert list(signed_file.iter_signed_datas()) == []
