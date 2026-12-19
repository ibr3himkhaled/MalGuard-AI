"""Record a verified M11 checkpoint: hashes of protected artifacts, no copies.

Run before and after any M11 work. The point is not a backup -- the protected
artifacts are large and are already covered by
``.incident/`` and by ``tests/integration/test_database_isolation.py`` -- but a
*verifiable* record that they did not change, taken by something outside the
test suite, so a reviewer can compare two runs without trusting pytest.

Deliberately does not copy anything. ``models/`` is 1.4 GB and ``datasets/`` is
10 GB; duplicating them to take a checkpoint would create exactly the kind of
divergence this project has already been bitten by (M9-LEAK-001, where a
physically duplicated corpus made sample counts wrong). The corpus bytes are the
evidence, so they stay in one place and are verified by digest.

Usage
-----
    python scripts/m11_checkpoint.py --out D:\\m11-checkpoints
    python scripts/m11_checkpoint.py --out D:\\m11-checkpoints --verify
"""

from __future__ import annotations

import argparse
import hashlib
import json
import platform
import sqlite3
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]

#: Streaming read size. The corpora are 10 GB and are never loaded whole.
CHUNK = 4 * 1024 * 1024
#: Extensions that make up the protected corpora. Derived from the tree rather
#: than guessed: ``datasets/`` is 128 ``.jsonl`` (2.9 GB), 8 ``.dat`` (6.3 GB) and
#: 4 ``.zip`` (1.1 GB). An earlier draft of this script listed only the formats
#: the loader parses and so digested 1 file out of 141 -- a checkpoint that looks
#: comprehensive and covers almost nothing. ``()`` is included so an empty
#: extension cannot hide a file.
DATASET_SUFFIXES = (
    ".jsonl",
    ".dat",
    ".zip",
    ".json",
    ".npz",
    ".csv",
    ".pkl",
    ".parquet",
    ".txt",
    "",
)

#: The eight artifacts ``test_protected_artifacts_are_unchanged`` pins. That
#: test is the authority; this list mirrors it so the checkpoint can be taken
#: without pytest, and tests/integration/test_m11_checkpoint.py fails if the two
#: ever disagree. The values are copied, not invented: they are the same
#: constants, and the drift test is what keeps the copy honest.
#:
#: data/malguard.db replaced on 2026-09-29 under the authorised recovery; since
#: 2026-10-07 it also contains the documented ``migrate_verified`` upgrade to
#: head (``b2d84c1af307``) and the operator's own app usage. On 2026-10-22 one
#: accidental stray row from M13 development tooling was removed (incident
#: preserved at ``.incident/20261022/``); the digest was re-stamped under
#: documented event 3 in tests/integration/test_database_isolation.py. M39
#: (commit 9471472) re-baselined the database digest again, and M40 (commit
#: 4524c67) re-baselined the xgboost sidecar after the universal-model work;
#: this mirror had been left at the pre-M39/M40 values. It now matches the
#: authority exactly. On-disk drift after those commits is operational state,
#: not authority: the checkpoint reports it and exits non-zero by design.
PROTECTED: dict[str, str] = {
    "data/malguard.db": ("cc0d34131f32cfe84cbabbfb5169fada53d9407cc40cbd34f3cf244e9f88930f"),
    "data/analyses.json": ("74dbd433eb08f341f8e1d951d978715f400143fcfcf633ded1db34d38d4401ea"),
    "models/xgboost_v1.0.joblib": (
        "a763c06f3bc03798d6916c335422baa17e650c7a3889a110cf706e7fc58c7ab8"
    ),
    "models/lightgbm_v1.0.joblib": (
        "71cea658cb6f875882965f107915a1be33e2d88c6aaeccdb636f75a091ded5fe"
    ),
    "models/random_forest_v1.0.joblib": (
        "9925e613ed71f1e01e8462af0d953597afaf3410d9034e0f0d1cee28e0d19ebd"
    ),
    "models/xgboost_v1.0.json": (
        "e640fc070cbd6c1ca2021fbf93a4070e18b38a0c825f632e8895f889ee846023"
    ),
    "models/lightgbm_v1.0.json": (
        "590d3e8c1f4450d95845e4775551e02a1c888b38104cb65ebb2f76d9ecbf91f7"
    ),
    "models/random_forest_v1.0.json": (
        "280580e519a7ca2b4ad268acec6807e9de56e4c94a7e749f8359c818ca127917"
    ),
}


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while chunk := fh.read(CHUNK):
            h.update(chunk)
    return h.hexdigest()


def tree_digest(root: Path, suffixes: tuple[str, ...]) -> dict:
    """Digest every file under ``root`` whose name ends with one of ``suffixes``.

    Used for the corpus and the model binaries: too large to enumerate in a
    report, so the checkpoint records one aggregate digest plus the file count
    and total bytes, which is enough to prove the set did not change.
    """
    if not root.is_dir():
        return {"present": False}
    per_file: dict[str, str] = {}
    total = 0
    for path in sorted(root.rglob("*")):
        if path.is_file() and path.name.endswith(suffixes):
            per_file[str(path.relative_to(root)).replace("\\", "/")] = sha256(path)
            total += path.stat().st_size
    combined = hashlib.sha256()
    for rel, digest in per_file.items():
        combined.update(f"{rel}:{digest}\n".encode())
    return {
        "present": True,
        "file_count": len(per_file),
        "total_bytes": total,
        "aggregate_sha256": combined.hexdigest(),
    }


def db_facts(path: Path) -> dict:
    if not path.is_file():
        return {"present": False}
    facts: dict = {"present": True, "bytes": path.stat().st_size}
    try:
        con = sqlite3.connect(f"file:{path.as_posix()}?mode=ro", uri=True)
        try:
            row = con.execute("SELECT version_num FROM alembic_version").fetchone()
            facts["revision"] = row[0] if row else None
            facts["analyses"] = con.execute("SELECT count(*) FROM analyses").fetchone()[0]
            facts["integrity_check"] = con.execute("PRAGMA integrity_check").fetchone()[0]
            facts["foreign_key_violations"] = len(
                con.execute("PRAGMA foreign_key_check").fetchall()
            )
        finally:
            con.close()
    except sqlite3.Error as exc:
        facts["error"] = f"{type(exc).__name__}: {exc}"
    return facts


def git_describe() -> str | None:
    try:
        out = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    return out.stdout.strip() or None


def take(out_dir: Path, *, full: bool = True) -> dict:
    protected: dict[str, dict] = {}
    for rel, expected in PROTECTED.items():
        path = REPO_ROOT / rel
        if not path.is_file():
            protected[rel] = {"present": False, "expected": expected}
            continue
        actual = sha256(path)
        protected[rel] = {
            "present": True,
            "bytes": path.stat().st_size,
            "sha256": actual,
            "expected": expected,
            "matches_test_baseline": actual == expected,
        }
    incident = REPO_ROOT / ".incident"
    if full:
        corpora: dict = tree_digest(REPO_ROOT / "datasets", DATASET_SUFFIXES)
    else:
        corpora = {"present": False, "skipped": "--fast"}
    return {
        "schema": "malguard.m11.checkpoint/1",
        "taken_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "full": full,
        "git_head": git_describe(),
        "python": sys.version.split()[0],
        "platform": f"{platform.system()} {platform.release()}",
        "repo_root": str(REPO_ROOT),
        "production_database": db_facts(REPO_ROOT / "data" / "malguard.db"),
        "protected_artifacts": protected,
        "credential_stores": {
            rel: sha256(REPO_ROOT / rel)
            for rel in ("data/users.json",)
            if (REPO_ROOT / rel).is_file()
        },
        "corpus_datasets": corpora,
        "model_binaries": tree_digest(REPO_ROOT / "models", (".joblib",)),
        "incident_evidence": tree_digest(incident, (".sqlite3", ".json", ".Z", "")),
        "note": (
            "Digests only. Nothing is copied: models/ is 1.4 GB and datasets/ "
            "is 10 GB, and duplicating them is how M9-LEAK-001 happened."
            + ("" if full else " Run without --fast for the 10 GB corpus digest.")
        ),
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--out", required=True, type=Path, help="checkpoint directory")
    ap.add_argument(
        "--verify",
        action="store_true",
        help="compare against the newest checkpoint in --out instead of writing one",
    )
    ap.add_argument(
        "--fast",
        action="store_true",
        help="skip the 10 GB corpus digest; the record says it was skipped",
    )
    args = ap.parse_args(argv)
    out_dir = args.out.expanduser().resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    full = not args.fast

    if args.verify:
        prior = sorted(out_dir.glob("checkpoint-*.json"))
        if not prior:
            print(f"no checkpoint to verify against in {out_dir}", file=sys.stderr)
            return 2
        baseline = json.loads(prior[-1].read_text(encoding="utf-8"))
        now = take(out_dir, full=full)
        drift = []
        for rel, rec in baseline["protected_artifacts"].items():
            fresh = now["protected_artifacts"].get(rel, {})
            if rec.get("sha256") != fresh.get("sha256"):
                drift.append(f"{rel}: {rec.get('sha256')} -> {fresh.get('sha256')}")
        for key in ("corpus_datasets", "model_binaries", "incident_evidence"):
            if baseline[key].get("aggregate_sha256") != now[key].get("aggregate_sha256"):
                if baseline[key].get("skipped") or now[key].get("skipped"):
                    print(
                        f"  note: {key} digest not compared "
                        f"(baseline skipped={bool(baseline[key].get('skipped'))}, "
                        f"now skipped={bool(now[key].get('skipped'))})"
                    )
                    continue
                drift.append(f"{key}: aggregate digest changed")
        if baseline["production_database"].get("revision") != now["production_database"].get(
            "revision"
        ):
            drift.append(
                "production_database revision: "
                f"{baseline['production_database'].get('revision')} -> "
                f"{now['production_database'].get('revision')}"
            )
        if drift:
            print("DRIFT against " + prior[-1].name + ":", file=sys.stderr)
            for line in drift:
                print("  " + line, file=sys.stderr)
            return 1
        print(f"no drift against {prior[-1].name}")
        return 0

    record = take(out_dir, full=full)
    stamp = record["taken_utc"].replace(":", "").replace("-", "")
    path = out_dir / f"checkpoint-{stamp}.json"
    path.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")

    bad = [
        rel
        for rel, rec in record["protected_artifacts"].items()
        if rec.get("matches_test_baseline") is False
    ]
    print(f"wrote {path}")
    print(f"  revision            : {record['production_database'].get('revision')}")
    print(f"  analyses            : {record['production_database'].get('analyses')}")
    print(f"  protected artifacts : {len(record['protected_artifacts'])} hashed")
    if bad:
        print("  NOT matching the test baseline:", file=sys.stderr)
        for rel in bad:
            print(f"    {rel}", file=sys.stderr)
        return 1
    print("  all protected artifacts match the pinned test baseline")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
