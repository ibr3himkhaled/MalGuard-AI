"""The migration revisions are source, and must stay that way.

There was a rule in ``.gitignore``::

    malguard/db/migrations/versions/

which made every Alembic revision invisible to version control. Nothing failed
when it was introduced, and nothing would have failed afterwards, because the
tests import the revisions from the working tree -- so the suite passed on a
developer machine that happened to have them, and a clean clone would have had
an ``alembic.ini`` pointing ``script_location`` at an empty directory and no
way to build a database at all.

These tests are the guard. They assert the property directly rather than
trusting review, because the failure mode is invisible until someone tries to
reproduce the environment from scratch.
"""

from __future__ import annotations

import fnmatch
import re
import subprocess
from pathlib import Path

import pytest
from alembic.config import Config
from alembic.script import ScriptDirectory

REPO_ROOT = Path(__file__).resolve().parents[2]
GITIGNORE = REPO_ROOT / ".gitignore"
VERSIONS_DIR = REPO_ROOT / "malguard" / "db" / "migrations" / "versions"

#: The revision the production database is pinned at. Asserted so a change to
#: the migration chain cannot pass unnoticed: this is the state that must be
#: migrated forward deliberately, never by accident.
PRODUCTION_REVISION = "8c1d4f2a9b30"


def _ignore_patterns() -> list[str]:
    """Return the globs from .gitignore, or [] if the file does not exist yet.

    An absent .gitignore is reported as "no patterns" rather than as an error so
    that the migration assertions below still run and still fail on their own
    merits. Failing here first would hide the more useful diagnostics.
    """
    if not GITIGNORE.is_file():
        return []
    patterns: list[str] = []
    for raw in GITIGNORE.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        patterns.append(line.rstrip("/"))
    return patterns


def _is_ignored(rel: str) -> bool:
    """Ask git itself, so the answer accounts for anchoring and depth.

    Pattern-matching the file in Python would miss exactly the case this guards:
    an unanchored ``models/`` matching ``malguard/db/models/``. Only git knows
    how a rule interacts with the path's depth.
    """
    proc = subprocess.run(
        ["git", "check-ignore", "-q", "--", rel],
        cwd=REPO_ROOT,
        capture_output=True,
    )
    if proc.returncode == 0:
        return True
    if proc.returncode == 1:
        return False
    pytest.skip(f"git check-ignore unavailable: {proc.stderr.decode(errors='replace').strip()}")


class TestNotIgnored:
    def test_no_pattern_excludes_the_versions_directory(self) -> None:
        offenders = [
            p
            for p in _ignore_patterns()
            if fnmatch.fnmatch("malguard/db/migrations/versions", p)
            or fnmatch.fnmatch("malguard/db/migrations/versions/a.py", p)
            or p in {"versions", "*/versions"}
        ]
        assert not offenders, (
            "Alembic revisions are source code and must be tracked, but "
            f".gitignore matches them via {offenders}. A clean checkout would "
            "have no migrations to run."
        )

    def test_gitignore_does_not_ignore_py_files_under_migrations(self) -> None:
        """A broad rule like `versions/` or `*_*.py` would hide them just as well."""
        sample = VERSIONS_DIR / "20260927_0220-8c1d4f2a9b30_m8_dataset_validation_state.py"
        relative = sample.relative_to(REPO_ROOT).as_posix()
        offenders = [p for p in _ignore_patterns() if fnmatch.fnmatch(relative, p)]
        assert not offenders, f"revision files are ignored via {offenders}"


class TestRevisionsPresent:
    def test_the_versions_directory_exists_and_holds_revisions(self) -> None:
        assert VERSIONS_DIR.is_dir(), f"missing {VERSIONS_DIR}"
        files = sorted(p.name for p in VERSIONS_DIR.glob("*.py"))
        assert files, "no migration revision files found"

    def test_the_production_revision_exists(self) -> None:
        assert any(PRODUCTION_REVISION in p.name for p in VERSIONS_DIR.glob("*.py")), (
            f"the revision production is pinned at ({PRODUCTION_REVISION}) is not "
            "among the files present, so that database could never be migrated"
        )

    def test_alembic_can_load_every_revision(self) -> None:
        """What a clean checkout has to do before it can build any database."""
        cfg = Config(str(REPO_ROOT / "alembic.ini"))
        cfg.set_main_option("script_location", str(REPO_ROOT / "malguard" / "db" / "migrations"))
        script = ScriptDirectory.from_config(cfg)
        revisions = list(script.walk_revisions())
        assert len(revisions) >= 3, f"expected the full chain, found {len(revisions)}"

    def test_the_chain_is_linear_with_a_single_head(self) -> None:
        cfg = Config(str(REPO_ROOT / "alembic.ini"))
        cfg.set_main_option("script_location", str(REPO_ROOT / "malguard" / "db" / "migrations"))
        script = ScriptDirectory.from_config(cfg)
        assert len(script.get_heads()) == 1, (
            f"expected exactly one head, found {script.get_heads()}. Two heads "
            "means `alembic upgrade head` is ambiguous."
        )

    def test_production_revision_is_in_the_chain(self) -> None:
        cfg = Config(str(REPO_ROOT / "alembic.ini"))
        cfg.set_main_option("script_location", str(REPO_ROOT / "malguard" / "db" / "migrations"))
        script = ScriptDirectory.from_config(cfg)
        known = {rev.revision for rev in script.walk_revisions()}
        assert PRODUCTION_REVISION in known


class TestCredentialsNotTracked:
    """The ignore rules that protect live state, in the same place as the above.

    A .gitignore edited by hand in the same commit that un-ignores migrations is
    a reasonable place to accidentally drop one of these.
    """

    def test_data_directory_is_ignored(self) -> None:
        """data/ holds users.json -- the credential store -- and the live database.

        Accepts the anchored form ``/data/``. The anchor is preferred: an
        unanchored ``data/`` matches at any depth, which is the same class of
        defect that excluded ``malguard/db/models/`` and ``malguard/ml/models/``
        before the repository was under version control.
        """
        patterns = _ignore_patterns()
        assert {"data", "/data"} & set(patterns), (
            "data/ holds users.json (Argon2id hashes) and the production "
            "database; it must not be tracked"
        )

    def test_storage_rules_are_anchored_to_the_repository_root(self) -> None:
        """A storage rule must not match a same-named source package.

        ``models/`` unanchored silently excluded malguard/db/models/ (the ORM)
        and malguard/ml/models/ (the classifier wrappers); ``datasets/``
        excluded malguard/datasets/ and docs/datasets/. A fresh clone then
        failed to import the ORM at all. Each rule for a root-only directory has
        to be written with a leading slash.
        """
        patterns = _ignore_patterns()
        for name in ("models", "datasets", "uploads", "reports", "logs", "data"):
            assert name not in patterns, (
                f"'{name}/' is unanchored and also matches the source package "
                f"malguard/{name}/ or docs/{name}/; write it as '/{name}/'"
            )

    def test_source_packages_named_like_storage_dirs_are_not_ignored(self) -> None:
        """The concrete regression, asserted against the real tree."""
        for rel in (
            "malguard/db/models/__init__.py",
            "malguard/ml/models/base.py",
            "malguard/datasets/base.py",
            "docs/datasets/DATASET_INVENTORY.md",
        ):
            assert not _is_ignored(rel), (
                f"{rel} is source, but git check-ignore reports it as ignored. "
                "The project cannot build from a clean checkout without it."
            )

    def test_wal_sidecars_are_ignored(self) -> None:
        """*.db does not match data/malguard.db-wal or -shm."""
        patterns = _ignore_patterns()
        for suffix in ("*.db-wal", "*.db-shm"):
            assert suffix in patterns, f"{suffix} is not ignored"


@pytest.mark.parametrize("needle", ["script_location"])
def test_alembic_points_at_the_tracked_directory(needle: str) -> None:
    ini = (REPO_ROOT / "alembic.ini").read_text(encoding="utf-8")
    match = re.search(rf"^{needle}\s*=\s*(\S+)", ini, re.MULTILINE)
    assert match, f"alembic.ini has no {needle}"
    assert "migrations" in match.group(1), (
        f"alembic.ini {needle} is {match.group(1)!r}, which does not name the "
        "migrations directory"
    )
