"""The duplicated mobile inference trees must remain exact mirrors.

Packaging imports ``malguard.mobile`` while the test runner and some scripts
import ``mobile`` from ``src/``. Both trees ship the same inference modules, so
editing one without the other silently serves different behaviour depending on
the entry point.
"""

from __future__ import annotations

from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[3]

#: (runtime copy used by packaging, copy imported as ``mobile.*``)
MIRRORED_PAIRS = (
    ("malguard/mobile/apk_inference.py", "src/mobile/apk_inference.py"),
    ("malguard/mobile/script_inference.py", "src/mobile/script_inference.py"),
)


@pytest.mark.parametrize(
    ("runtime_path", "source_path"),
    MIRRORED_PAIRS,
    ids=("apk_inference", "script_inference"),
)
def test_the_mobile_inference_pair_is_an_exact_mirror(
    runtime_path: str, source_path: str
) -> None:
    runtime = REPO / runtime_path
    source = REPO / source_path

    for path in (runtime, source):
        assert path.is_file(), f"{path.relative_to(REPO)} is missing from the pair"

    runtime_lines = runtime.read_text(encoding="utf-8").splitlines()
    source_lines = source.read_text(encoding="utf-8").splitlines()
    if runtime_lines != source_lines:
        for number, (left, right) in enumerate(
            zip(runtime_lines, source_lines), start=1
        ):
            if left != right:
                detail = (
                    f"line {number}:\n"
                    f"  {runtime_path}: {left!r}\n"
                    f"  {source_path}: {right!r}"
                )
                break
        else:
            detail = (
                f"line counts differ: {runtime_path} has {len(runtime_lines)}, "
                f"{source_path} has {len(source_lines)}"
            )
        pytest.fail(
            f"{runtime_path} and {source_path} have drifted; update both copies "
            f"together.\n{detail}"
        )
