from __future__ import annotations

import pytest

from malguard.analyzers.archive.features import _Scan


@pytest.mark.parametrize(
    "members",
    [
        ("run.ps1", "sample.exe"),
        ("sample.exe", "run.ps1"),
        ("install.msi", "launch.js"),
        ("launch.js", "install.msi"),
    ],
)
def test_archive_executable_and_script_flags_are_order_independent(
    members: tuple[str, str],
) -> None:
    features = {
        "has_executable": False,
        "has_script": False,
        "suspicious_filename_score": 0,
        "has_suspicious_filename": False,
        "nested_archive_depth": 0,
    }
    scan = _Scan(features)  # type: ignore[arg-type]

    for member in members:
        scan.observe(member, 1)

    assert features["has_executable"] is True
    assert features["has_script"] is True
