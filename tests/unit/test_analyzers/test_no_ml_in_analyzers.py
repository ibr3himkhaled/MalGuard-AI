"""The analyzer package must not reach inference code.

``malguard/ml/inference.py`` is the single authoritative path from features to
a verdict, and :mod:`malguard.ml.engine` may only be driven through it. If an
analyzer ever imports either, a second inference path has silently appeared:
an incompatible model could be invoked from a format-specific code path that
never consults the compatibility matrix, and nothing in the pipeline would
catch it.

This is a structural test, in the same spirit as the legacy-importer AST
guards: it parses the analyzer sources instead of trusting their runtime
behavior, so a dormant import cannot hide behind a code path the tests happen
not to exercise.
"""

from __future__ import annotations

import ast
import tokenize
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
ANALYZER_PACKAGE = REPO_ROOT / "malguard" / "analyzers"

#: Inference lives behind exactly these modules. The worker process and the
#: executor are the only sanctioned callers, and neither lives under the
#: analyzer package.
FORBIDDEN_MODULES = {"malguard.ml.inference", "malguard.ml.engine"}
SHORT_FORBIDDEN = {"inference", "engine"}


def _imported_ml_inference(module_path: Path) -> list[str]:
    """Names imported from the inference modules, or absolute module prefixes."""
    # Analyzer source may carry a UTF-8 BOM; honour source encoding markers.
    with tokenize.open(module_path) as source_file:
        source = source_file.read()
    tree = ast.parse(source, filename=str(module_path))
    violations: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and isinstance(node.module, str):
            module = node.module
            if any(
                module == forbidden or module.startswith(f"{forbidden}.")
                for forbidden in FORBIDDEN_MODULES
            ):
                names = ", ".join(alias.name for alias in node.names)
                violations.append(f"{module}: {names}")
        elif isinstance(node, ast.Import):
            for alias in node.names:
                module = alias.name
                if any(
                    module == forbidden or module.startswith(f"{forbidden}.")
                    for forbidden in FORBIDDEN_MODULES
                ):
                    violations.append(f"{module}")
    return violations


def test_no_analyzer_module_imports_inference() -> None:
    """Every file under ``malguard/analyzers`` must be inference-free."""
    assert ANALYZER_PACKAGE.is_dir()
    offending: list[str] = []
    for path in sorted(ANALYZER_PACKAGE.rglob("*.py")):
        bad = _imported_ml_inference(path)
        for name in bad:
            offending.append(f"{path.relative_to(REPO_ROOT)} imports {name}")
    assert not offending, (
        "an analyzer reached ML inference outside the compatibility matrix:\n"
        + "\n".join(offending)
    )


def test_worker_is_the_odd_one_out_and_that_is_all() -> None:
    """Sanity for the guard itself: imports of the inference modules do exist,
    just outside the analyzer package -- otherwise this test could pass
    trivially because nothing imports ML anywhere at all.
    """
    hits = []
    for path in sorted((REPO_ROOT / "malguard").rglob("*.py")):
        if ANALYZER_PACKAGE in path.parents:
            continue
        if _imported_ml_inference(path):
            hits.append(path.relative_to(REPO_ROOT).as_posix())
    assert hits, "no inference imports found outside analyzers; check the guard"
