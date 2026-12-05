"""The M11 checkpoint must not be able to disagree with the isolation test.

``scripts/m11_checkpoint.py`` carries its own copy of the protected-artifact
digests so an operator can take a checkpoint without running pytest. A copy is a
liability: the isolation test in ``test_database_isolation.py`` is the authority
that actually runs in CI, and if the two drift then the checkpoint quietly stops
protecting the things it claims to.

These tests make the copy earn its place. The first asserts the two dictionaries
are identical; the second re-derives every digest from disk, so a checkpoint
cannot be taken on a machine where an artifact is already wrong.

Deliberately not a backup test. The corpora are 10 GB and are verified by digest
only -- duplicating them is how M9-LEAK-001 happened.
"""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

import pytest

from tests.conftest import requires_production_state

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT))
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import m11_checkpoint  # noqa: E402


def _load_isolation_module() -> object:
    """Load the isolation test by path rather than by name.

    ``from test_database_isolation import ...`` works only when the integration
    directory happens to be on ``sys.path``, which it is not under pytest's
    importmode. Loading the file directly makes the dependency explicit and
    independent of how pytest is invoked.
    """
    path = REPO_ROOT / "tests" / "integration" / "test_database_isolation.py"
    spec = importlib.util.spec_from_file_location("_mg_isolation_baseline", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


_ISOLATION = _load_isolation_module()
PROTECTED_BASELINE: dict[str, str] = _ISOLATION.PROTECTED_BASELINE  # type: ignore[attr-defined]
_sha256 = _ISOLATION._sha256  # type: ignore[attr-defined]


def test_checkpoint_list_is_identical_to_the_isolation_baseline() -> None:
    """The checkpoint's copy of the digests must equal the test's, exactly."""
    assert m11_checkpoint.PROTECTED == PROTECTED_BASELINE, (
        "scripts/m11_checkpoint.py and tests/integration/test_database_isolation.py "
        "disagree about the protected artifacts; the checkpoint is not evidence "
        "of anything until they match"
    )


@pytest.mark.parametrize("rel", sorted(PROTECTED_BASELINE))
@requires_production_state
def test_every_protected_artifact_still_matches(rel: str) -> None:
    path = REPO_ROOT / rel
    assert path.is_file(), f"{rel} is missing"
    assert _sha256(path) == PROTECTED_BASELINE[rel], f"{rel} drifted"


def _out(tmp_path: Path) -> Path:
    """A subdirectory of ``tmp_path``.

    The suite's fixture materialises its own disposable database and upload
    directory inside ``tmp_path``, so writing the checkpoint into ``tmp_path``
    itself would mix the conftest's files into whatever the checkpoint wrote --
    and the first draft of this test failed for exactly that reason, reporting
    ``malguard-test.db`` as a checkpoint artifact.
    """
    out = tmp_path / "checkpoints"
    out.mkdir()
    return out


def test_checkpoint_never_copies_an_artifact(tmp_path: Path) -> None:
    """A checkpoint is digests, not a copy.

    Guards the property the roadmap requires ("do not duplicate multi-gigabyte
    datasets or model binaries") at the level of the code rather than the
    reviewer's diligence: taking a checkpoint must put nothing in the output
    directory except the JSON, and nothing large at all.

    ``--fast`` because the corpora are 10 GB: this test is about what is
    *written*, and re-digesting the corpus in the unit suite to learn that costs
    minutes and adds no assurance. The aggregate corpus digest is produced by the
    operator-run checkpoint and compared by ``--verify``.
    """
    out = _out(tmp_path)
    # 0 = every protected artifact matches the pinned baseline; 1 = the
    # checkpoint was written but reports drift. Both are successful *writes*;
    # this test is about what a checkpoint puts on disk, so either is valid.
    # Any other code is a tool failure.
    assert m11_checkpoint.main(["--out", str(out), "--fast"]) in (0, 1)
    written = list(out.rglob("*"))
    assert written, "the checkpoint wrote nothing at all"
    assert all(p.is_file() for p in written), f"checkpoint wrote directories: {written}"
    assert all(p.suffix == ".json" for p in written), [p.name for p in written]
    biggest = max(p.stat().st_size for p in written)
    assert biggest < 64 * 1024, f"checkpoint wrote {biggest} bytes; that is a copy, not a record"


@requires_production_state
def test_fast_mode_skips_the_corpora_and_says_so(tmp_path: Path) -> None:
    """A checkpoint that quietly omits the corpus must not look like one that did not."""
    out = _out(tmp_path)
    # 0 = baseline match, 1 = drift reported; the record is written either way.
    assert m11_checkpoint.main(["--out", str(out), "--fast"]) in (0, 1)
    record = json.loads(next(out.glob("checkpoint-*.json")).read_text(encoding="utf-8"))
    assert record["corpus_datasets"] == {"present": False, "skipped": "--fast"}
    assert "10 GB" in record["note"]
    # The model binaries are 1.4 GB and are digested even in fast mode: three
    # files, and they are the ones a retrain would silently replace.
    assert record["model_binaries"]["file_count"] == 3


@requires_production_state
def test_verify_mode_detects_drift(tmp_path: Path) -> None:
    """A checkpoint nobody can compare is not a checkpoint."""
    out = _out(tmp_path)
    assert m11_checkpoint.main(["--out", str(out), "--fast"]) == 0
    prior = sorted(out.glob("checkpoint-*.json"))[0]
    prior.write_text(
        prior.read_text(encoding="utf-8").replace('"revision": "', '"revision": "x'),
        encoding="utf-8",
    )
    assert m11_checkpoint.main(["--out", str(out), "--fast", "--verify"]) == 1
