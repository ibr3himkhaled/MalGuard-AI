from __future__ import annotations

import pytest

from patches.patch_thrember_signify_api import PATCH_ID, transform


def test_signify_09_compatibility_patch_rewrites_all_legacy_calls():
    source = "\n".join(
        [
            "from signify.authenticode import SignedPEFile",
            "signed_pe = SignedPEFile(io.BytesIO(bytez))",
            "for signed_data in signed_pe.iter_signed_datas():",
            "    pass",
        ]
    )

    patched = transform(source)

    assert "from signify.authenticode import AuthenticodeFile" in patched
    assert "AuthenticodeFile.from_stream(io.BytesIO(bytez))" in patched
    assert "iter_embedded_signatures()" in patched
    assert PATCH_ID in patched
    assert transform(patched) == patched


def test_signify_compatibility_patch_fails_closed_on_unknown_source():
    with pytest.raises(RuntimeError, match="does not match the reviewed Signify API"):
        transform("a different upstream implementation")


def test_signify_compatibility_patch_requires_its_marker():
    already_updated = "\n".join(
        [
            "from signify.authenticode import AuthenticodeFile",
            "signed_pe = AuthenticodeFile.from_stream(io.BytesIO(bytez))",
            "for signed_data in signed_pe.iter_embedded_signatures():",
        ]
    )
    with pytest.raises(RuntimeError, match="missing the required patch marker"):
        transform(already_updated)
