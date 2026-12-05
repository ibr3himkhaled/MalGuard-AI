from __future__ import annotations

import pytest

from patches.patch_thrember_signify_api import (
    NEW_CONSTRUCTOR,
    NEW_IMPORT,
    NEW_ITERATOR,
    OLD_CONSTRUCTOR,
    OLD_IMPORT,
    OLD_ITERATOR,
    transform,
)


def test_vendored_thrember_signify_patch_is_narrow_and_idempotent():
    original = "\n".join(
        [
            OLD_IMPORT,
            "def extract_authenticode(bytez):",
            f"    signed = {OLD_CONSTRUCTOR}",
            f"    return signed.{OLD_ITERATOR}",
        ]
    )
    patched = transform(original)
    assert NEW_IMPORT in patched
    assert NEW_CONSTRUCTOR in patched
    assert NEW_ITERATOR in patched
    assert OLD_IMPORT not in patched
    assert OLD_CONSTRUCTOR not in patched
    assert OLD_ITERATOR not in patched
    assert transform(patched) == patched


def test_vendored_thrember_patch_fails_closed_on_unknown_source():
    with pytest.raises(RuntimeError, match="does not match"):
        transform("def unrelated_package_function(): return True")
