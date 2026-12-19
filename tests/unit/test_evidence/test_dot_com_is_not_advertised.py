"""``.com`` is not a PE image and must not be advertised as an analysable type.

A DOS COM executable is a flat binary with no MZ/PE header, so the PE analyzer
can never parse one: the extension promised an analysis the pipeline could only
answer with "invalid". It is absent from the PE family, from the capability
matrix and from the upload list.
"""

from __future__ import annotations

from malguard.common.constants import PE_EXTENSIONS
from malguard.dashboard.presentation import UPLOAD_TYPE_GROUPS
from malguard.evidence.capabilities import capability_for


def test_dot_com_is_not_a_pe_extension() -> None:
    assert ".com" not in PE_EXTENSIONS


def test_dot_com_has_no_capability_row() -> None:
    assert capability_for("sample.com") is None


def test_dot_com_is_not_offered_in_the_upload_list() -> None:
    offered = {extension for _label, extensions in UPLOAD_TYPE_GROUPS for extension in extensions}
    assert ".com" not in offered
    assert ".exe" in offered
