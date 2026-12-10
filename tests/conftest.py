from __future__ import annotations

import ast
import errno
import hashlib
import json
import os
import sqlite3
import struct
import sys
import time
from pathlib import Path
from typing import Any, Generator

# Add src directory to Python path for module imports
REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_ROOT = REPO_ROOT / "src"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))

# Force legacy Jinja templates for tests that check rendered HTML
os.environ.setdefault("MALGUARD_FRONTEND_LEGACY", "1")

import pytest
from fastapi.testclient import TestClient

# The recovered thrember reference imports a name the pinned signify release no
# longer re-exports. Install the alias before any test imports the reference.
from malguard.ml._thrember_compat import ensure_thrember_compat

ensure_thrember_compat()

from malguard.api.server import app
from tests.support.minimal_pe import build_minimal_pe

# Measure subprocess coverage. ``malguard/execution/worker.py`` does its work in
# a real OS process, so the parent pytest process cannot see its lines at all --
# it reported 0% while the protocol was in fact being exercised. The .pth hook in
# site-packages starts coverage in any Python process that finds this variable,
# and ``parallel = true`` in pyproject.toml lets each child write its own data
# file for pytest-cov to combine.
REPO_ROOT = Path(__file__).resolve().parents[1]
os.environ.setdefault("COVERAGE_PROCESS_START", str(REPO_ROOT / "pyproject.toml"))

# ---------------------------------------------------------------------------
# Deployment-artifact guards
# ---------------------------------------------------------------------------
#
# The repository tracks source. It deliberately does not track the deployed
# state: models/ and datasets/ hold the trained binaries and the manifest, and
# data/ holds the production database, analyses.json and the users.json
# credential store. .gitignore excludes all of them.
#
# That means a clean checkout -- and therefore every CI runner -- has no
# production state, and a test that asserts *something about that state* cannot
# run there. M11.1 measured this: 65 tests failed on a fresh clone, all of them
# of this shape.
#
# The distinction that matters:
#
#   * a test asserting a property of the CODE runs everywhere, and must not be
#     skipped;
#   * a test asserting a property of a DEPLOYMENT -- that the shipped model
#     sidecar says X, that the production database is at revision Y, that the
#     dataset manifest covers every source -- can only run where that deployment
#     exists.
#
# These guards implement the second kind by skipping, and only when the artifact
# is genuinely absent. When it is present -- on a developer's machine or a
# deployed environment -- the tests run and assert exactly as before. The point
# is that absence is a skip, not a pass and not a failure: "there is no
# production database here" is not evidence that the production database was
# modified.

#: Trained model binaries and their JSON sidecars.
DEPLOYED_MODEL_FILES = (
    "models/xgboost_v1.0.joblib",
    "models/lightgbm_v1.0.joblib",
    "models/random_forest_v1.0.joblib",
    "models/xgboost_v1.0.json",
    "models/lightgbm_v1.0.json",
    "models/random_forest_v1.0.json",
)

#: The dataset manifest and its census.
DEPLOYED_DATASET_FILES = ("datasets/MANIFEST.json",)

#: Live production state.
DEPLOYED_PRODUCTION_FILES = ("data/malguard.db", "data/analyses.json")

# ---------------------------------------------------------------------------
# M15.1 -- fail-closed test isolation and the within-run witness
# ---------------------------------------------------------------------------
#
# Two record-keeping globals, written by the session fixture and by the
# autouse ``protected_database_witness`` below:
#
# ``database_run_initial_digest`` is the digest of the protected database when
# the session began. The within-run witness compares against it, so a test can
# prove "this run did not change the protected database" independently of the
# (deliberately failing) *historical* byte witness, which compares against the
# protected baseline recorded in ``test_database_isolation.py``. The two are
# different invariants and must never be conflated: a database whose bytes
# already differ from a historical baseline can be perfectly stable during a
# run, and a database that matches its baseline can still be mutated by a test.
#
# ``database_run_mutation`` records evidence if any test mutated the protected
# database during the session.

database_run_initial_digest: str | None = None
database_run_mutation: dict[str, str] = {}


def pytest_configure(config: pytest.Config) -> None:
    """Arm the engine-target guard for this process and its subprocesses.

    ``config.database.assert_test_database_target_disposable`` then refuses,
    before any engine exists, to point ``use_database``/``get_engine`` at the
    protected production file. Worker subprocesses do not inherit Python state,
    so two markers carry the arrangement to them: an engagement flag (guards
    refuse), and the frozen derived set of protected filesystem targets
    (so a subprocess re-resolving a database never canonicalises the *test*
    URL into the protected set).
    """
    from config import database as database_config

    database_config.engage_test_database_guard()
    os.environ[database_config.TEST_DATABASE_GUARD_ENV] = "1"
    os.environ[database_config.TEST_PROTECTED_DB_ENV] = ";".join(
        sorted(database_config.protected_database_targets())
    )


def pytest_unconfigure(config: pytest.Config) -> None:
    """Release the engine-target guard (never armed outside a test session)."""
    from config import database as database_config

    database_config.release_test_database_guard()
    os.environ.pop(database_config.TEST_DATABASE_GUARD_ENV, None)
    os.environ.pop(database_config.TEST_PROTECTED_DB_ENV, None)


def missing_deployment_artifacts(paths: tuple[str, ...] | None = None) -> list[str]:
    """Names of the required deployment files that are not present."""
    candidates = paths if paths is not None else (
        DEPLOYED_MODEL_FILES + DEPLOYED_DATASET_FILES + DEPLOYED_PRODUCTION_FILES
    )
    return [p for p in candidates if not (REPO_ROOT / p).exists()]


#: Importable, reusable guards for module-level ``pytestmark``.
requires_models = pytest.mark.skipif(
    bool(missing_deployment_artifacts(DEPLOYED_MODEL_FILES)),
    reason=(
        "trained model binaries are not present in this checkout. models/ is "
        "excluded by .gitignore because it holds a 1.4 GB artefact; provision it "
        "from the model store to run these assertions against a real deployment."
    ),
)

requires_dataset_manifest = pytest.mark.skipif(
    bool(missing_deployment_artifacts(DEPLOYED_DATASET_FILES)),
    reason=(
        "datasets/MANIFEST.json is not present in this checkout. datasets/ is "
        "excluded by .gitignore; provision it from the dataset store."
    ),
)

requires_production_state = pytest.mark.skipif(
    bool(missing_deployment_artifacts(DEPLOYED_PRODUCTION_FILES)),
    reason=(
        "live production state (data/malguard.db, data/analyses.json) is not "
        "present in this checkout. data/ is excluded by .gitignore because it "
        "holds the production database and the users.json credential store."
    ),
)

#: Profile 2: the test asserts a property of the provisioned model deployment.
#: The skip itself lives in ``pytest_collection_modifyitems`` so the marker is
#: also usable for ``-m`` selection. With no arguments it requires the recorded
#: selection and at least one model binary; explicit relative paths narrow it to
#: the artifacts that test actually loads.
requires_model_artifacts = pytest.mark.requires_model_artifacts

#: Profile 3: the test needs a corpus mounted outside the repository. Optional
#: positional arguments are paths (absolute, or relative to the repository root)
#: that must all exist; without arguments the caller must guard the corpus itself.
requires_external_corpus = pytest.mark.requires_external_corpus


def _models_present() -> bool:
    models = REPO_ROOT / "models"
    return (models / "route_selections.json").is_file() and any(
        models.glob("*.joblib")
    )


def _corpus_path(raw: str) -> Path:
    path = Path(raw)
    return path if path.is_absolute() else REPO_ROOT / path


#: Filesystem errors that mean an *optional* corpus is not reachable from this
#: checkout. Anything else is a real I/O defect and must not become a skip.
_UNAVAILABLE_ERRNOS = frozenset(
    {errno.ENOENT, errno.ENOTDIR, errno.EACCES, errno.EPERM, errno.ENODEV}
)
_UNAVAILABLE_WINERRORS = frozenset({2, 3, 5, 53, 433})


def _optional_path_exists(raw: str) -> bool:
    """Whether an optional corpus path is reachable here.

    ``Path.exists()`` returns ``False`` for a missing path but re-raises
    errors such as Windows' "device does not exist" (WinError 433) when the
    drive is not mounted. An unreachable optional corpus is unavailable;
    any *other* filesystem error is a defect and propagates.
    """
    try:
        return _corpus_path(raw).exists()
    except OSError as exc:
        if (
            exc.errno in _UNAVAILABLE_ERRNOS
            or getattr(exc, "winerror", None) in _UNAVAILABLE_WINERRORS
        ):
            return False
        raise


def pytest_collection_modifyitems(items: list[pytest.Item]) -> None:
    """Skip deployment-dependent tests only where the deployment is absent.

    Core CI runs on a clean checkout, where ``models/`` and the mounted corpora
    do not exist. Those tests are Profile 2/3 tests, not core tests: absence is
    a skip, never a failure and never a pass.
    """
    model_skip = pytest.mark.skip(
        reason=(
            "no provisioned model deployment under models/ (route_selections.json "
            "and at least one model binary are required); run the model-artifact "
            "profile where the deployment is mounted"
        )
    )
    for item in items:
        marker = item.get_closest_marker("requires_model_artifacts")
        if marker is not None:
            if marker.args:
                missing = [p for p in marker.args if not _optional_path_exists(p)]
                if missing:
                    item.add_marker(
                        pytest.mark.skip(
                            reason=f"model artifact(s) not present: {', '.join(marker.args)}"
                        )
                    )
                    continue
            elif not _models_present():
                item.add_marker(model_skip)
                continue
        corpus = item.get_closest_marker("requires_external_corpus")
        if corpus is not None and corpus.args:
            missing = [p for p in corpus.args if not _optional_path_exists(p)]
            if missing:
                item.add_marker(
                    pytest.mark.skip(
                        reason=f"external corpus not present: {', '.join(corpus.args)}"
                    )
                )


def selected_model(route: str) -> tuple[str, str]:
    """The (name, version) the provisioned deployment recorded for a route.

    Integration tests assert that the analysis used *that* model, instead of
    hard-coding a candidate name that a legitimate re-selection would invalidate.
    """
    payload = json.loads(
        (REPO_ROOT / "models" / "route_selections.json").read_text(encoding="utf-8")
    )
    entry = payload[route]
    return str(entry["selected_candidate"]), str(entry["version"])


PRODUCTION_HISTORY = Path("data/analyses.json")
#: The live SQLite database. M7 replaced the JSON store, so this is the file a
#: leak would show up in. It is allowed to be absent -- a deployment that has
#: never been migrated has no database -- so only its existence and digest are
#: asserted, never its presence.
PRODUCTION_DATABASE = Path("data/malguard.db")

#: The session-scoped database URL, published by ``isolated_test_storage`` so the
#: per-test fixture can restore it after swapping in a private database.
isolated_test_storage_database_url: str = ""
isolated_test_storage_database_path: Path | None = None

TERMINAL_STATUSES = ("completed", "failed")

#: Credentials for the accounts created in ``isolated_test_storage``. They live
#: only in a temporary directory that is deleted with the session, and the
#: store never receives the password itself -- only an Argon2id hash.
ADMIN_USERNAME = "test-admin"
ADMIN_PASSWORD = "test-only-passphrase-not-a-real-secret"
ANALYST_USERNAME = "test-analyst"
ANALYST_PASSWORD = "test-only-passphrase-not-a-real-secret"

#: Methods that never need a CSRF token (mirrors malguard.security.csrf).
_SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS", "TRACE"})


def set_user_disabled(user_id: str, disabled: bool) -> None:
    """Flip a user's ``disabled`` flag in the store, bypassing the API.

    There is no endpoint for this on purpose, so tests that need to simulate
    an administrator locking an account have to reach into the store.
    """

    def _apply(document: dict[str, Any]) -> bool:
        for user in document.get("users", []):
            if user.get("id") == user_id:
                user["disabled"] = disabled
                return True
        return False

    from malguard.security.store import SecureJsonStore
    from malguard.security.user_store import user_store

    assert SecureJsonStore(user_store.path).mutate(_apply), f"no such user: {user_id}"


def wait_for_analysis(
    client: TestClient,
    analysis_id: str,
    timeout: float = 60.0,
    interval: float = 0.02,
) -> dict:
    """Poll until the analysis reaches a terminal status.

    M4 moved parsing into worker processes, so ``POST /analyze`` returns while
    the job is still ``queued``. Assertions that need a verdict must wait for it
    the same way a browser does -- through the documented status endpoint.
    """
    deadline = time.monotonic() + timeout
    last: dict | None = None
    while time.monotonic() < deadline:
        response = client.get(f"/api/v1/analyze/{analysis_id}")
        if response.status_code == 200:
            last = response.json()
            if last.get("status") in TERMINAL_STATUSES:
                return last
        time.sleep(interval)
    raise AssertionError(
        f"analysis {analysis_id} never reached a terminal status within "
        f"{timeout}s; last payload={last!r}"
    )


def build_legacy_office_cfb(
    entries: tuple[tuple[str, int], ...],
    *,
    sector_shift: int = 9,
    directory_pad_sectors: int = 0,
) -> bytes:
    """Build a minimal, structurally valid OLE/CFB container for tests.

    Sectors of ``1 << sector_shift`` bytes (512 by default; 4096 reproduces
    the layout real installer packages shipped by modern authoring tools use):
    a 512-byte header, as many FAT sectors as the layout needs, and as many
    chained directory sectors as the ``Root Entry`` plus the given
    ``(name, type)`` entries (1 = storage, 2 = stream) need. Sectors are
    laid out at ``(id + 1) * sector_size`` from the file start per MS-CFB
    section 2.1. ``directory_pad_sectors`` pushes the directory chain
    ``sector id`` deeper into the file, reproducing real installers that
    embed their payload before the database directory (only free padding
    is written -- the fixture still carries no stream bodies at all).
    Deterministic, synthetic and deliberately *labelled* as a fixture: it is
    not claimed to be a real Office document or installer. Only its
    directory is ever parsed.
    """
    import struct

    _OLE_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
    sector_size = 1 << sector_shift
    entries_per_sector = sector_size // 128
    free_entry = 0xFFFFFFFF
    header = bytearray(512)
    header[0:8] = _OLE_MAGIC
    struct.pack_into("<H", header, 30, sector_shift)  # sector shift
    struct.pack_into("<H", header, 32, 6)      # mini sector shift
    struct.pack_into("<H", header, 26, 0x003E)  # minor version
    header[24] = 4 if sector_shift > 9 else 3   # CFB version: 4 for large sectors
    header[27] = 9                              # mini sector shift

    # Directory: as many chained sectors as the entries need.
    slots_needed = 1 + len(entries)
    dir_sectors = (slots_needed + entries_per_sector - 1) // entries_per_sector
    fat_entries_per_sector = sector_size // 4
    if directory_pad_sectors:
        # Deeper directory: enough FAT sectors to cover every directory id.
        dir_start = 2 + directory_pad_sectors
        fat_count = (dir_start + dir_sectors + fat_entries_per_sector - 1) // (
            fat_entries_per_sector
        )
    else:
        dir_start = 1
        fat_count = 1

    struct.pack_into("<I", header, 44, fat_count)
    struct.pack_into("<I", header, 48, dir_start)  # directory starts here
    struct.pack_into("<I", header, 56, 3)       # lowest directory sector? unused
    for index in range(min(fat_count, 109)):
        struct.pack_into("<I", header, 76 + 4 * index, index)  # DIFAT

    fats = [
        bytearray(sector_size)
        for _ in range(fat_count)
    ]
    for fat_index, fat in enumerate(fats):
        for index in range(fat_entries_per_sector):
            struct.pack_into("<I", fat, 4 * index, free_entry)
        struct.pack_into("<I", fat, 4 * fat_index, 0xFFFFFFFD)  # itself

    directory = bytearray(dir_sectors * sector_size)
    for dir_sector in range(dir_sectors):
        chain_id = dir_start + dir_sector
        fat = fats[chain_id // fat_entries_per_sector]
        offset = 4 * (chain_id % fat_entries_per_sector)
        fat[offset : offset + 4] = struct.pack(
            "<I",
            0xFFFFFFFE if dir_sector == dir_sectors - 1 else chain_id + 1,
        )

    def _entry(slot: int, name: str, object_type: int) -> None:
        encoded = name.encode("utf-16-le") + b"\x00\x00"
        base = slot * 128
        directory[base : base + len(encoded)] = encoded
        struct.pack_into("<H", directory, base + 64, len(encoded))
        directory[base + 66] = object_type
        struct.pack_into("<I", directory, base + 116, 0xFFFFFFFE)  # stream start

    _entry(0, "Root Entry", 5)
    slot = 1
    for name, object_type in entries:
        _entry(slot, name, object_type)
        slot += 1

    # Sectors live at (id + 1) * sector_size, each spanning [(id+1)*size,
    # (id+2)*size): the header occupies the first 512 bytes, the FAT sectors
    # follow from sector 0 and the directory chain starts at ``dir_start``
    # (padding sectors stay zero-filled). The file ends where the last
    # directory sector ends.
    out = bytearray((dir_start + dir_sectors + 1) * sector_size)
    out[0:512] = header
    for fat_index, fat in enumerate(fats):
        out[(fat_index + 1) * sector_size : (fat_index + 2) * sector_size] = fat
    out[(dir_start + 1) * sector_size : (dir_start + 1) * sector_size + len(directory)] = (
        directory
    )
    return bytes(out)


def build_legacy_office_cfb_fixture(  # noqa: ANN201 - small typed aliases below
    subtype: str, *, vba: bool = False, embedded: bool = False
) -> bytes:
    """Convenience: a labelled synthetic DOC/XLS/PPT fixture for one subtype.

    ``subtype`` is ``doc``, ``xls`` or ``ppt``; ``vba`` adds the VBA project
    storage names; ``embedded`` adds an ObjectPool storage with one embedded
    object entry. Every entry name exists in real legacy Office files.
    """
    marker: dict[str, tuple[tuple[str, int], ...]] = {
        "doc": (("WordDocument", 2), ("1Table", 2)),
        "xls": (("Workbook", 2),),
        "ppt": (("PowerPoint Document", 2), ("Current User", 2)),
    }
    entries = list(marker[subtype])
    if vba:
        entries.append(("_VBA_PROJECT_CUR", 1))
        entries.append(("VBA", 1))
    if embedded:
        entries.append(("ObjectPool", 1))
        entries.append(("Obj1", 1))
    return build_legacy_office_cfb(tuple(entries))


#: The name-mangled MSI layout: common authoring tools encode the database's
#: system and table stream names into high-code-point form; the encoded
#: ``_StringPool``/``_StringData`` pair is a fixed pattern.
MSI_MANGLED_STRING_POOL = "\u4840\u3F3F\u4577\u446C\u3E6A\u44B2\u482F"
MSI_MANGLED_STRING_DATA = "\u4840\u3F3F\u4577\u446C\u3B6A\u45E4\u4824"


def build_msi_bytes(  # noqa: ANN201 - small typed aliases below
    *,
    system_streams: tuple[str, ...] = ("_Tables", "_Columns", "_StringPool", "_StringData"),
    table_streams: tuple[str, ...] = (
        "Property",
        "File",
        "Component",
        "Directory",
        "Media",
        "CustomAction",
        "InstallExecuteSequence",
    ),
    summary_information: bool = True,
) -> bytes:
    """Build a synthetic, structurally valid, harmless MSI-like CFB fixture.

    Same writer the legacy Office fixtures use: 512-byte sectors, one FAT
    sector, a directory that carries the given ``(name, stream)`` entries with
    no stream bodies at all. Renaming tables/system streams off, or clearing
    ``summary_information``, produces the negative variants (insufficient
    database evidence, missing SummaryInformation). It is *labelled* as a
    fixture: it is never claimed to be a real installer.
    """
    entries = [(name, 2) for name in system_streams + table_streams]
    if summary_information:
        entries.append(("\x05SummaryInformation", 2))
    return build_legacy_office_cfb(tuple(entries))




@pytest.fixture
def yara_trust_registry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> Generator[str, Any, None]:
    """Install a one-entry server-controlled YARA trust registry.

    Returns the source digest the evidence must carry. The provenance tag is
    still present in these fixtures so the tests prove trust comes from the
    registry, not from the label.
    """
    import json

    from config.settings import settings
    from malguard.security_intelligence.yara.trust import (
        reset_trust_registry,
        rule_source_sha256,
    )

    source = (
        'rule VENDOR_EMOTET_LOADER { strings: $a = "emotet-loader" '
        "condition: $a }"
    )
    digest = rule_source_sha256(source)
    path = tmp_path / "yara_trusted_rules.json"
    path.write_text(
        json.dumps(
            {
                "version": 1,
                "rules": [
                    {
                        "rule_id": "VENDOR_EMOTET_LOADER",
                        "source_sha256": digest,
                        "provenance": "vendor_signature",
                        "approved_by": "test",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr(settings, "yara_trusted_rules_path", str(path))
    reset_trust_registry()
    try:
        yield digest
    finally:
        reset_trust_registry()


def _build_minimal_pe() -> bytes:
    """Backward-compatible alias for the shared stdlib-only PE fixture."""
    return build_minimal_pe()


def _sha256(path: Path) -> str | None:
    if not path.exists():
        return None
    return hashlib.sha256(path.read_bytes()).hexdigest()


@pytest.fixture(autouse=True)
def protected_database_witness(pytestconfig: pytest.Config) -> Generator[None, Any, None]:
    """Attributed, same-run immutability check on the protected database.

    The session fixture in ``isolated_test_storage`` proves the whole run was
    clean, but a byte-level change discovered at session end cannot say WHICH
    test caused it. This witness hashes the protected database around every
    test, so a mutation is attributed to a single test immediately and further
    database-capable execution stops (via ``shouldstop``).

    Pure byte hashing of the file: no SQLite connection is opened, so the
    witness itself cannot create or touch a WAL/SHM sidecar. When the
    production database is absent (a fresh checkout) this is a no-op, mirroring
    the session guard.
    """
    global database_run_initial_digest
    before = _sha256(PRODUCTION_DATABASE)
    if database_run_initial_digest is None:
        database_run_initial_digest = before
    if database_run_mutation:
        # Stop DB-capable execution as soon as a breach is on record. The first
        # failure carries the evidence; everything after this point would only
        # pile noise onto an incident under investigation.
        pytestconfig.shouldstop = True
        raise AssertionError(
            "stopping: the protected database was already mutated earlier in "
            f"this session ({database_run_mutation['expected']} -> "
            f"{database_run_mutation['observed']}); see the failing test above "
            "before making any further database-capable run"
        )
    yield
    after = _sha256(PRODUCTION_DATABASE)
    if before is None or after == before:
        return
    if not database_run_mutation:
        database_run_mutation["expected"] = before
        database_run_mutation["observed"] = after
    pytestconfig.shouldstop = True
    raise AssertionError(
        f"test execution modified the protected database {PRODUCTION_DATABASE} "
        f"during this test: {before} -> {after}\n"
        "This is an integrity incident, not a test failure: preserve the "
        "resulting state, do not restore or re-baseline, and record the digests."
    )


def drain_in_flight_analyses(timeout: float = 120.0) -> None:
    """Block until no analysis job is still running.

    ``AnalysisExecutor.launch`` hands work to a background thread that persists
    its result when it finishes. A test that uploads and does not wait for the
    terminal status therefore leaves a job running after the test function
    returns.

    That used to be survivable. It is no longer optional, because the *next*
    test's ``with TestClient(app)`` runs the application lifespan, whose startup
    step calls ``cleanup_orphaned_uploads()`` and deletes every file in the
    upload directory. A job still running at that point reads a file that no
    longer exists and dies with ``FileNotFoundError: upload no longer exists``.

    So this is called at the end of *every* test, not just at session
    teardown, and it raises rather than warns: a job that cannot be drained is
    a harness bug that must fail loudly instead of poisoning a later test.
    """
    from malguard.execution.executor import analysis_executor

    deadline = time.monotonic() + timeout
    while analysis_executor.in_flight > 0:
        if time.monotonic() > deadline:
            raise AssertionError(
                f"{analysis_executor.in_flight} analysis job(s) still running "
                f"after {timeout:.0f}s; refusing to continue"
            )
        time.sleep(0.02)


#: Kept as a private alias so existing call sites and any external harness keep
#: working while the helper gained the per-test contract described above.
_drain_in_flight_analyses = drain_in_flight_analyses


def _clone_sqlite_database(source: Path, destination: Path) -> None:
    """Clone a prepared SQLite database using SQLite's online backup API.

    A read/copy of the main file is not safe for a WAL database because recent
    committed pages may still live in the WAL. SQLite backup reads a consistent
    snapshot, including committed WAL content, and writes a self-contained
    destination database. The source remains untouched.
    """
    source = Path(source)
    destination = Path(destination)
    if not source.is_file():
        raise FileNotFoundError(f"SQLite schema template is missing: {source.name}")
    if destination.exists():
        raise FileExistsError(f"SQLite clone destination already exists: {destination.name}")

    destination.parent.mkdir(parents=True, exist_ok=True)
    source_connection = sqlite3.connect(str(source), timeout=30.0)
    destination_connection: sqlite3.Connection | None = None
    try:
        destination_connection = sqlite3.connect(str(destination), timeout=30.0)
        source_connection.backup(destination_connection)
        destination_connection.commit()
    except BaseException:
        if destination_connection is not None:
            destination_connection.close()
            destination_connection = None
        destination.unlink(missing_ok=True)
        raise
    finally:
        source_connection.close()
        if destination_connection is not None:
            destination_connection.close()


@pytest.fixture(autouse=True)
def per_test_job_isolation(
    isolated_test_storage: Path, tmp_path: Path
) -> Generator[Path, Any, None]:
    """Give every test its own database, its own uploads, and no running jobs.

    M7 fix for the cross-test interference recorded in M6 verification. Four
    guarantees, in order of importance:

    1. **Nothing outlives a test.** Jobs are drained on the way out *and* on the
       way in, so a test can never inherit a job started by its predecessor. The
       drain happens while this test's database is still the live one, so a job
       that finishes late writes into the database that is about to be discarded
       rather than into the next test's.
    2. **A private database.** Each test gets a fresh SQLite file under its own
       ``tmp_path``, created from the real schema. Sharing one database would
       make every history/count assertion order-dependent, and a file (rather
       than ``:memory:``) is required because the analysis runs on a background
       thread -- an in-memory database is private to the connection that opened
       it, so a worker thread would find no tables at all.
    3. **A private upload directory.** Even if a future change reintroduced a
       startup cleanup that wipes ``settings.upload_path``, it would only ever
       reach files belonging to the test currently running.
    4. **The worker subprocess agrees.** The M4 pool runs each analysis in a
       child process, so ``MALGUARD_UPLOAD_DIR`` is redirected in the
       environment as well as in-process. ``AnalysisJob.storage_path`` is an
       absolute path carried in the job payload, so an already-dispatched job
       keeps pointing at the right file.

    Autouse function-scoped fixtures are set up before, and torn down after,
    explicitly requested fixtures of the same scope. That ordering is what
    makes this correct: ``client`` is torn down (and its app lifespan exited)
    first, then the jobs are drained, then the database and directories are
    discarded.
    """
    from config.settings import settings
    from malguard.db.session import use_database

    # A job still running here belongs to a previous test and is a harness bug.
    drain_in_flight_analyses()

    original_upload_dir = settings.upload_dir
    original_env_upload = os.environ.get("MALGUARD_UPLOAD_DIR")

    uploads = tmp_path / "uploads"
    uploads.mkdir(parents=True, exist_ok=True)
    settings.upload_dir = str(uploads)
    os.environ["MALGUARD_UPLOAD_DIR"] = str(uploads)

    # The per-test database, built through the *production* creation path so the
    # schema and the Alembic stamp are exactly what a real first run produces.
    # Creating the tables with ``create_all`` alone would leave no
    # ``alembic_version`` row, and the application's own startup guard would then
    # refuse to start against it.
    # Keep the database in its own subdirectory: upload cleanup scans only
    # the configured uploads root and must never treat the test DB as an orphan.
    database = tmp_path / "database" / "malguard-test.db"
    if isolated_test_storage_database_path is None:
        raise RuntimeError("session SQLite schema template was not initialised")
    _clone_sqlite_database(isolated_test_storage_database_path, database)
    use_database(f"sqlite:///{database.as_posix()}")

    try:
        yield uploads
    finally:
        drain_in_flight_analyses()
        settings.upload_dir = original_upload_dir
        if original_env_upload is None:
            os.environ.pop("MALGUARD_UPLOAD_DIR", None)
        else:
            os.environ["MALGUARD_UPLOAD_DIR"] = original_env_upload
        # Back to the session database, and drop the per-test file.
        use_database(isolated_test_storage_database_url)
        import gc

        gc.collect()
        for suffix in ("", "-wal", "-shm"):
            target = Path(str(database) + suffix)
            for _ in range(10):
                try:
                    target.unlink(missing_ok=True)
                    break
                except PermissionError:
                    time.sleep(0.05)


@pytest.fixture(scope="session", autouse=True)
def worker_pool_session() -> Generator[None, Any, None]:
    """Keep one set of analysis worker processes for the whole session.

    Every ``with TestClient(app)`` runs the application lifespan, which arms and
    then disarms the pool. Booting a Python worker costs a process spawn plus
    the analyzer imports, so teardown is deferred to the end of the session
    rather than repeated for every test.
    """
    from malguard.execution.pool import analysis_pool

    real_shutdown = analysis_pool.shutdown
    analysis_pool.shutdown = lambda *args, **kwargs: None  # type: ignore[method-assign]
    try:
        yield
    finally:
        del analysis_pool.shutdown
        real_shutdown(timeout=15.0)


@pytest.fixture(scope="session", autouse=True)
def isolated_test_storage(tmp_path_factory: pytest.TempPathFactory) -> Generator[Path, Any, None]:
    """Point every test-writable location at a temporary directory.

    Without this the suite writes analysis rows into the real
    ``data/malguard.db``, appends to ``data/analyses.json`` and drops
    upload/report artefacts into the working tree. Production state is hashed
    before and after the session so a leak fails the run.

    Since M5 this also covers the security state (users, sessions, API tokens)
    and lifts the rate limits. Tests that assert throttling lower the specific
    setting themselves and reset the limiter, so the limit is exercised
    deliberately rather than accidentally by suite volume.

    Since M7 the analysis store is a database rather than a JSON file, so the
    session also points the SQLAlchemy engine at a temporary SQLite file and
    creates the schema. The per-test fixture then narrows that to one database
    per test; the session database exists so that fixtures which need a database
    outside a test's own lifetime (and the production-state assertions) have one.
    """
    from config.settings import settings
    from malguard.db.bootstrap import create_schema_if_absent
    from malguard.db.session import dispose_database, use_database
    from malguard.report.generator import report_generator
    from malguard.security.api_tokens import api_token_store
    from malguard.security.rate_limit import rate_limiter
    from malguard.security.session_store import session_store
    from malguard.security.user_store import user_store

    global isolated_test_storage_database_url
    global isolated_test_storage_database_path
    global database_run_initial_digest

    before = _sha256(PRODUCTION_HISTORY)
    before_db = _sha256(PRODUCTION_DATABASE)
    # Importable by the within-run witness tests (see ``conftest`` globals).
    database_run_initial_digest = before_db
    tmp = tmp_path_factory.mktemp("malguard_isolated")

    original_upload_dir = settings.upload_dir
    original_report_dir = settings.report_dir
    original_data_dir = settings.data_dir
    original_database_url = settings.database_url
    original_report_dir_singleton = report_generator.report_dir
    original_users = user_store.path
    original_sessions = session_store.path
    original_tokens = api_token_store.path
    original_env = {
        name: os.environ.get(name)
        for name in (
            "MALGUARD_DATA_DIR",
            "MALGUARD_UPLOAD_DIR",
            "MALGUARD_REPORT_DIR",
            "MALGUARD_DATABASE_URL",
        )
    }
    original_limits = {
        name: getattr(settings, name)
        for name in (
            "rate_limit_per_minute",
            "login_rate_limit_per_minute",
            "upload_rate_limit_per_minute",
            "analysis_rate_limit_per_minute",
            "report_rate_limit_per_minute",
            "admin_rate_limit_per_minute",
        )
    }

    settings.upload_dir = str(tmp / "uploads")
    settings.report_dir = str(tmp / "reports")
    settings.data_dir = str(tmp / "data")
    report_generator.report_dir = tmp / "reports"
    (tmp / "data").mkdir(parents=True, exist_ok=True)

    # The session database. Set through both the setting and the environment:
    # ``settings.database_url`` is read by anything that resolves a URL without
    # going through the engine, and the environment covers the worker
    # subprocesses, which import settings afresh.
    session_database = tmp / "data" / "malguard.db"
    session_url = f"sqlite:///{session_database.as_posix()}"
    isolated_test_storage_database_url = session_url
    isolated_test_storage_database_path = session_database
    settings.database_url = session_url

    # The M4 worker pool launches each analysis in a *subprocess* that imports
    # the settings from the environment. Redirecting the environment as well as
    # the in-process attributes keeps a spawned worker from writing history back
    # to the real ./data directory.
    os.environ["MALGUARD_DATA_DIR"] = str(tmp / "data")
    os.environ["MALGUARD_UPLOAD_DIR"] = str(tmp / "uploads")
    os.environ["MALGUARD_REPORT_DIR"] = str(tmp / "reports")
    os.environ["MALGUARD_DATABASE_URL"] = session_url
    use_database(session_url)
    create_schema_if_absent()

    user_store.path = tmp / "data" / "users.json"
    session_store.path = tmp / "data" / "sessions.json"
    api_token_store.path = tmp / "data" / "api_tokens.json"
    for name in original_limits:
        setattr(settings, name, 100_000)
    rate_limiter.reset()

    # The shared bootstrap administrator, created once so that every
    # function-scoped client can sign in without re-running first-run setup.
    user_store.create(ADMIN_USERNAME, ADMIN_PASSWORD, "admin")
    user_store.create(ANALYST_USERNAME, ANALYST_PASSWORD, "analyst")

    try:
        yield tmp
    finally:
        # Analysis runs on a background thread that writes history when it
        # finishes. Restoring the production paths while such a job is still in
        # flight is how test records used to land in data/analyses.json, so
        # drain first and only then put the real paths back.
        drain_in_flight_analyses()

        settings.upload_dir = original_upload_dir
        settings.report_dir = original_report_dir
        settings.data_dir = original_data_dir
        # M15.1: release the engine *before* the restored settings can be seen.
        # Since the M15.1 guard, ``reset_database`` after restoring
        # ``database_url`` would fail closed instead of quietly building (and
        # never connecting) an engine on the protected file, so the teardown no
        # longer does either. ``dispose_database`` drops the engine; the
        # ``use_database`` override it retains dies with the process.
        dispose_database()
        settings.database_url = original_database_url
        isolated_test_storage_database_path = None
        report_generator.report_dir = original_report_dir_singleton
        user_store.path = original_users
        session_store.path = original_sessions
        api_token_store.path = original_tokens
        for name, value in original_env.items():
            if value is None:
                os.environ.pop(name, None)
            else:
                os.environ[name] = value
        for name, value in original_limits.items():
            setattr(settings, name, value)
        rate_limiter.reset()

        after = _sha256(PRODUCTION_HISTORY)
        assert before == after, (
            f"test execution modified production analysis history at "
            f"{PRODUCTION_HISTORY}: {before} -> {after}"
        )
        # A live SQLite database cannot be removed while it is open, and the
        # production file is allowed to be *absent*, so this only fires when a
        # test suite created or changed one.
        if before_db is not None:
            assert before_db == _sha256(PRODUCTION_DATABASE), (
                f"test execution modified the production database at "
                f"{PRODUCTION_DATABASE}: {before_db} -> {_sha256(PRODUCTION_DATABASE)}"
            )


@pytest.fixture(autouse=True)
def clean_session_state() -> Generator[None, Any, None]:
    """Start every test with no sessions and no API tokens.

    The session store is process-wide, so without this a test that logs in
    leaves a live session behind and the next test's session counts and
    "revoke all" assertions become order-dependent.
    """
    from malguard.security.api_tokens import api_token_store
    from malguard.security.rate_limit import rate_limiter
    from malguard.security.session_store import session_store

    session_store.path = session_store.path
    session_store._store.mutate(lambda doc: doc.clear())
    session_store._last_touch.clear()
    api_token_store._store.mutate(lambda doc: doc.clear())
    rate_limiter.reset()
    yield


def _login(client: TestClient, username: str, password: str) -> None:
    """Sign in through the real login endpoint (cookie + CSRF, no shortcuts)."""
    from config.settings import settings

    token = client.get("/api/v1/auth/csrf").json()["csrf_token"]
    response = client.post(
        "/api/v1/auth/login",
        json={"username": username, "password": password},
        headers={"X-CSRF-Token": token},
    )
    assert response.status_code == 200, (
        f"fixture login failed: {response.status_code} {response.text}"
    )
    assert settings.session_cookie_name in client.cookies


class CsrfTestClient(TestClient):
    """A ``TestClient`` that behaves like the dashboard's JavaScript.

    Every unsafe request automatically echoes the current CSRF token in the
    ``X-CSRF-Token`` header. That keeps the existing suite exercising the real
    cookie-plus-CSRF path instead of a test-only bypass, and means a genuine
    CSRF regression fails these tests too.

    Uses https://testserver so Secure cookies (the production default) round-trip.
    """

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        kwargs.setdefault("base_url", "https://testserver")
        super().__init__(*args, **kwargs)

    def request(self, method: str, url: str, **kwargs: Any) -> Any:
        from config.settings import settings

        headers = dict(kwargs.pop("headers", None) or {})
        if method.upper() not in _SAFE_METHODS and "X-CSRF-Token" not in headers:
            token = self.cookies.get(settings.csrf_cookie_name)
            if token:
                headers["X-CSRF-Token"] = token
        kwargs["headers"] = headers
        return super().request(method, url, **kwargs)


@pytest.fixture
def client() -> Generator[TestClient, Any, None]:
    """An authenticated admin client (the default for the whole suite)."""
    with CsrfTestClient(app) as c:
        _login(c, ADMIN_USERNAME, ADMIN_PASSWORD)
        yield c


@pytest.fixture
def raw_client() -> Generator[TestClient, Any, None]:
    """An authenticated client that does **not** auto-send the CSRF header.

    Negative CSRF tests need to issue unsafe requests the way a cross-site
    attacker would: the session cookie rides along automatically, but the
    ``X-CSRF-Token`` header is absent. ``CsrfTestClient`` cannot express that
    because it always adds the header.
    """
    with TestClient(app, base_url="https://testserver") as c:
        _login(c, ADMIN_USERNAME, ADMIN_PASSWORD)
        yield c


@pytest.fixture
def analyst_client() -> Generator[TestClient, Any, None]:
    """A signed-in client holding the ``analyst`` role."""
    with CsrfTestClient(app) as c:
        _login(c, ANALYST_USERNAME, ANALYST_PASSWORD)
        yield c


@pytest.fixture
def anonymous_client() -> Generator[TestClient, Any, None]:
    """A client with no session at all, for rejection tests."""
    with TestClient(app, base_url="https://testserver") as c:
        yield c


@pytest.fixture
def training_pipeline() -> tuple:
    """``(safe_float, flatten_features)`` loaded from the real training script.

    The functions are extracted by AST so importing ``train_universal.py``
    never executes its module-level training code. They are the reference the
    shipped extractor is compared against.
    """
    script = Path(__file__).resolve().parents[1] / "train_universal.py"
    tree = ast.parse(script.read_text(encoding="utf-8"))
    namespace: dict[str, Any] = {"np": __import__("numpy")}
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name in (
            "safe_float",
            "flatten_features",
        ):
            exec(compile(ast.Module([node], []), str(script), "exec"), namespace)
    assert "flatten_features" in namespace, "training implementation not found"
    return namespace["safe_float"], namespace["flatten_features"]


@pytest.fixture
def test_samples_dir() -> Path:
    return Path(__file__).parent / "fixtures" / "samples"


@pytest.fixture
def sample_pe_bytes() -> bytes:
    return b"MZ" + b"\x00" * 100


@pytest.fixture
def realistic_pe_bytes() -> bytes:
    """A structurally valid PE32 image with a real header and one section."""
    return _build_minimal_pe()


@pytest.fixture
def sample_pdf_bytes() -> bytes:
    return b"%PDF-1.4" + b"\x00" * 100


@pytest.fixture
def sample_apk_bytes() -> bytes:
    """A minimal Android package: a ZIP carrying ``AndroidManifest.xml``.

    Recognition reads the ZIP central directory only; nothing is extracted or
    executed. A bare ``PK\x03\\x04`` prefix is deliberately *not* used here --
    that is not a valid Android package and is classified as a generic archive.
    """
    import io
    import zipfile

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("AndroidManifest.xml", "<manifest/>")
        zf.writestr("classes.dex", "dex")
    return buf.getvalue()


@pytest.fixture
def sample_script_bytes() -> bytes:
    return b'Write-Host "test"'


@pytest.fixture
def sample_archive_bytes() -> bytes:
    import io
    import zipfile

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("test.txt", "hello")
    return buf.getvalue()


# ---------------------------------------------------------------------------
# ELF fixtures
# ---------------------------------------------------------------------------
#
# Everything here is synthetic, deterministic, harmless bytes produced by a
# small specification-based builder. Nothing is executed, loaded or linked;
# the builder exists so detection, header validation and the bounded
# structural parser can be exercised across the class/endianness/e-type
# matrix, plus deliberately malformed inputs (built valid here, then patched
# by the test that needs the malformed variant).

ELFCLASS32 = 1
ELFCLASS64 = 2
ELFDATA2LSB = 1
ELFDATA2MSB = 2

ET_REL = 1
ET_EXEC = 2
ET_DYN = 3
ET_CORE = 4

PT_LOAD = 1
PT_DYNAMIC = 2
PT_INTERP = 3
PT_GNU_STACK = 0x6474E551
PF_X = 0x1
PF_W = 0x2
PF_R = 0x4

SHT_PROGBITS = 1
SHT_STRTAB = 3
SHT_DYNAMIC = 6
SHT_NOBITS = 8

DT_NULL = 0
DT_NEEDED = 1
DT_STRTAB = 5
DT_STRSZ = 10


def build_elf_bytes(
    *,
    elf_class: int = ELFCLASS64,
    endian: int = ELFDATA2LSB,
    e_type: int = ET_EXEC,
    e_machine: int = 62,
    interp: str | None = None,
    gnu_stack_flags: int | None = None,
    wx_load: bool = False,
    needed: "list[str] | None" = None,
    first_needed_tag: int = DT_NEEDED,
    section_names: "list[str] | None" = None,
) -> bytes:
    """Build a synthetic, structurally real, harmless ELF image.

    Default shape: ELF header + ordinary program headers (a read-execute
    ``PT_LOAD`` segment of retired no-op bytes, a read-write ``PT_LOAD``
    segment, optional ``PT_INTERP``, ``PT_GNU_STACK`` and ``PT_DYNAMIC``) +
    a section table whose members reference the real content (``.text``,
    ``.data``, ``.dynstr``/``.dynamic`` when dynamic metadata is
    synthesised, ``.shstrtab``). Malformed variants are produced by patching
    specific bytes of a valid image inside the test that needs them.
    """
    order = "<" if endian == ELFDATA2LSB else ">"
    is64 = elf_class == ELFCLASS64
    ehsize = 64 if is64 else 52
    phentsize = 56 if is64 else 32
    shentsize = 64 if is64 else 40
    dyn_fmt = order + ("qQ" if is64 else "iI")
    ident = (b"\x7fELF" + bytes([elf_class, endian, 1, 0, 0])).ljust(16, b"\x00")

    # ---- bodies (placed once, referenced by phdrs and shdrs alike) ---------
    code = b"\x90\x31\xc0\xc3\x48\x31\xff\x00\x00\x00"  # nop/xor/ret; never run
    rw_data = b"data\x00\x00\x00"
    interp_data = (interp.encode() + b"\x00") if interp else b""
    dynstr = b"".join(name.encode() + b"\x00" for name in (needed or []))
    phdrs: list[dict[str, Any]] = []
    phdrs.append({"type": PT_LOAD, "flags": PF_R | (PF_X | PF_W if wx_load else PF_X),
                  "body": ("code", len(code))})
    phdrs.append({"type": PT_LOAD, "flags": PF_R | PF_W, "body": ("rw", len(rw_data))})
    if interp:
        phdrs.append({"type": PT_INTERP, "flags": PF_R, "body": ("interp", len(interp_data))})
    if gnu_stack_flags is not None:
        phdrs.append({"type": PT_GNU_STACK, "flags": gnu_stack_flags, "body": ("", 0)})
    if needed:
        phdrs.append({"type": PT_DYNAMIC, "flags": PF_R, "body": ("dyn", None)})

    phoff = ehsize
    phdr_table_size = len(phdrs) * phentsize
    body_offsets: dict[str, int] = {}
    running = phoff + phdr_table_size

    def _place(key: str, data: bytes) -> None:
        nonlocal running
        if not data:
            body_offsets[key] = running
            return
        body_offsets[key] = running
        running += len(data)

    _place("code", code)
    _place("rw", rw_data)
    _place("interp", interp_data)
    if needed:
        _place("dynstr", dynstr)
        entries: list[tuple[int, int]] = [(DT_STRTAB, body_offsets["dynstr"]),
                                          (DT_STRSZ, len(dynstr))]
        for name in needed:
            entries.append((first_needed_tag, dynstr.find(name.encode() + b"\x00")))
        entries.append((DT_NULL, 0))
        dyn_table = b"".join(struct.pack(dyn_fmt, tag, val) for (tag, val) in entries)
        _place("dyn", dyn_table)

    # ---- section names + shstrtab body --------------------------------------
    sec_names = [".text", ".data"]
    if needed:
        sec_names += [".dynstr", ".dynamic"]
    sec_names += list(section_names or [])
    sec_names.append(".shstrtab")
    name_offsets: dict[str, int] = {"": 0}
    shstr = bytearray(b"\x00")
    for name in sec_names:
        name_offsets[name] = len(shstr)
        shstr += name.encode() + b"\x00"
    shstr_bytes = bytes(shstr)
    shstrndx = len(sec_names) - 1

    _place("shstr", shstr_bytes)
    shoff = running + (-running % 8)  # keep the section table 8-aligned
    shnum = len(sec_names)

    def _shdr(index: int) -> bytes:
        name = sec_names[index]
        if name == ".text":
            offset, size, sh_type, sh_flags = (
                body_offsets["code"], len(code), SHT_PROGBITS, 0x6,
            )
        elif name == ".data":
            offset, size, sh_type, sh_flags = (
                body_offsets["rw"], len(rw_data), SHT_PROGBITS, 0x3,
            )
        elif name == ".dynstr":
            offset, size, sh_type, sh_flags = (
                body_offsets["dynstr"], len(dynstr), SHT_STRTAB, 0x2,
            )
        elif name == ".dynamic":
            offset, size, sh_type, sh_flags = (
                body_offsets["dyn"], len(dyn_table), SHT_DYNAMIC, 0x3,
            )
        elif name == ".shstrtab":
            offset, size, sh_type, sh_flags = (
                body_offsets["shstr"], len(shstr_bytes), SHT_STRTAB, 0x0,
            )
        else:
            offset, size, sh_type, sh_flags = body_offsets["shstr"], 0, SHT_PROGBITS, 0x0
        if is64:
            return struct.pack(
                order + "IIQQQQIIQQ", name_offsets[name], sh_type, sh_flags, 0,
                offset, size, 0, 0, 8, 0,
            )
        return struct.pack(
            order + "IIIIIIIIII", name_offsets[name], sh_type, sh_flags, 0,
            offset, size, 0, 0, 8, 0,
        )

    def _phdr(spec: dict[str, Any]) -> bytes:
        key, size = spec["body"]
        offset = body_offsets.get(key, 0)
        if key == "interp":
            size = len(interp_data)
        if key == "dyn":
            size = len(dyn_table)
        p_type, p_flags = spec["type"], spec["flags"]
        if is64:
            return struct.pack(
                order + "IIQQQQQQ", p_type, p_flags, offset, offset,
                offset, size, size, 8,
            )
        return struct.pack(
            order + "IIIIIIII", p_type, offset, offset, offset, size, size,
            p_flags, 8,
        )

    out = bytearray(
        ident
        + (
            struct.pack(
                order + "HHIQQQI", e_type, e_machine, 1, 0x1000, phoff, shoff, 0
            )
            if is64
            else struct.pack(
                order + "HHIIIII", e_type, e_machine, 1, 0x1000, phoff, shoff, 0
            )
        )
        + struct.pack(
            order + "HHHHHH", ehsize, phentsize, len(phdrs), shentsize, shnum,
            shstrndx,
        )
    )
    assert len(out) == ehsize
    for spec in phdrs:
        out += _phdr(spec)
    _put_start = len(out)
    out += b"\x00" * (body_offsets["code"] - len(out))  # skip to first body
    out += code
    out += rw_data
    out += interp_data
    if needed:
        out += dynstr
        out += dyn_table
    out += shstr_bytes
    # pad to the section table offset
    out += b"\x00" * (shoff - len(out)) if shoff >= len(out) else b""
    for index in range(shnum):
        out += _shdr(index)
    assert len(out) == shoff + shnum * shentsize
    return bytes(out)

