"""Apply the deployment-artifact guards to the modules that need them.

Run from the repo root. Kept as a script rather than done by hand so the edit
is reproducible and reviewable, and so the BOM/import-order mistakes a manual
pass produces cannot recur.
"""

from __future__ import annotations

import ast
import sys
from pathlib import Path

# (module, guard name, why)
TARGETS: list[tuple[str, str]] = [
    ("tests/unit/test_m8_provenance.py", "requires_models"),
    ("tests/unit/test_m9_1_cardinality.py", "requires_models"),
    ("tests/unit/test_dataset_manifest.py", "requires_dataset_manifest"),
    ("tests/unit/test_ml/test_universal_schema.py", "requires_models"),
    ("tests/unit/test_ml/test_m9_1_training_safety.py", "requires_models"),
    ("tests/unit/test_ml/test_compatibility_matrix.py", "requires_models"),
    ("tests/integration/test_pe_inference.py", "requires_models"),
    ("tests/unit/test_ml/test_universal_features.py", "requires_models"),
    ("tests/integration/test_analysis_workflow.py", "requires_models"),
    ("tests/integration/test_m6_explainability.py", "requires_models"),
]


def last_import_line(tree: ast.Module) -> int:
    """1-indexed line number of the last top-level import statement."""
    last = 0
    for node in tree.body:
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            last = max(last, node.end_lineno or node.lineno)
    return last


def apply(path: Path, guard: str) -> str:
    src = path.read_text(encoding="utf-8")
    if f"from tests.conftest import {guard}" in src:
        return "already applied"
    tree = ast.parse(src)
    lines = src.splitlines(keepends=True)
    anchor = last_import_line(tree)
    if anchor == 0:
        return "no top-level import found"

    insert = [
        f"\nfrom tests.conftest import {guard}  # noqa: E402\n",
        f"\n#: This module asserts properties of the shipped deployment, not of the\n"
        f"#: source. The guard skips it where those artefacts are absent -- a clean\n"
        f"#: checkout and every CI runner -- and asserts normally where they exist.\n"
        f"pytestmark = {guard}\n",
    ]
    new = lines[:anchor] + insert + lines[anchor:]
    out = "".join(new)
    ast.parse(out)  # fail loudly rather than writing a broken module
    path.write_text(out, encoding="utf-8", newline="\n")
    return f"{guard} applied after line {anchor}"


def main() -> int:
    failures = 0
    for rel, guard in TARGETS:
        path = Path(rel)
        if not path.exists():
            print(f"MISSING  {rel}")
            failures += 1
            continue
        print(f"{apply(path, guard):<44} {rel}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
