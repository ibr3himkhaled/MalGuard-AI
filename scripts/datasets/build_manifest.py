"""Generate ``datasets/MANIFEST.json`` — a local integrity record.

Usage:
    python -m scripts.datasets.build_manifest              # write the manifest
    python -m scripts.datasets.build_manifest --check     # verify, exit 1 on drift
    python -m scripts.datasets.build_manifest --max-bytes N # bound the hashing
    python -m scripts.datasets.build_manifest --with-labels  # + per-source census

What it does:

* Walks ``datasets/`` recursively and records, per file, the size and a
  content SHA-256.
* Aggregates a per-directory roll-up so a human can see the shape of the
  collection without opening 300+ entries.
* Derives one **canonical collection digest** that covers every file's
  ``relpath:sha256`` pair, so a single value detects any change.
* Reports duplicate content, which is how the EMBER2024 ``flat/`` copies of the
  raw JSONL get quantified.
* With ``--with-labels``, records a per-source digest, row count, and label
  histogram by parsing every record of every registered dataset.

It is strictly additive: it writes only ``MANIFEST.json`` and never modifies,
moves, or deletes a dataset file. ``--check`` is read-only.

Hashing the full local collection is multi-gigabyte I/O, so it is bounded by
``--max-bytes`` and reports ``truncated`` rather than pretending to be complete.

Archives (``.zip``/``.tar``/``.gz``/``.7z``) are hashed like any other file,
because they are the upstream source data. ``--skip-archives`` excludes them,
which forces ``complete=false``. ``complete`` is true only when every stat'd
file carries a digest, so the canonical digest always covers the whole
collection.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import sys
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

DATASETS_ROOT = REPO_ROOT / "datasets"
MANIFEST_PATH = DATASETS_ROOT / "MANIFEST.json"

#: Archive suffixes. These are hashed like any other file by default: the
#: archives *are* the upstream source data, so leaving them out of the content
#: digest would let a changed archive pass ``--check`` unnoticed. They are only
#: skipped when ``--skip-archives`` is passed, which forces ``complete=false``.
SKIP_SUFFIXES = {".zip", ".tar", ".gz", ".7z"}


def sha256_file(path: Path, chunk: int = 1 << 20) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(chunk), b""):
            h.update(block)
    return h.hexdigest()


def collect(root: Path, max_bytes: int | None, skip_archives: bool = False) -> dict:
    files: list[dict] = []
    by_dir: dict[str, dict] = defaultdict(
        lambda: {"file_count": 0, "total_bytes": 0}
    )
    content_index: dict[str, list[str]] = defaultdict(list)
    hashed_bytes = 0
    truncated = False
    skipped_unreadable: list[str] = []
    skipped_archives: list[str] = []

    def _on_error(e: OSError) -> None:
        skipped_unreadable.append(e.filename or "<unknown>")

    for dirpath, dirnames, filenames in os.walk(root, onerror=_on_error):
        dirnames.sort()
        for fn in sorted(filenames):
            if fn == "MANIFEST.json" and Path(dirpath) == root:
                continue
            p = Path(dirpath) / fn
            rel = p.relative_to(root).as_posix()
            try:
                size = p.stat().st_size
            except OSError:
                skipped_unreadable.append(rel)
                continue
            # The per-directory roll-up describes the collection, so it counts
            # every file that was stat'd -- including anything later left
            # unhashed. Rolling up only the hashed files would understate the
            # directory sizes exactly when coverage is worst.
            d = by_dir[str(Path(rel).parent)]
            d["file_count"] += 1
            d["total_bytes"] += size

            if skip_archives and p.suffix.lower() in SKIP_SUFFIXES:
                skipped_archives.append(rel)
                files.append(
                    {"path": rel, "bytes": size, "sha256": None, "skipped": "archive"}
                )
                continue
            if max_bytes is not None and hashed_bytes + size > max_bytes:
                truncated = True
                files.append(
                    {"path": rel, "bytes": size, "sha256": None, "skipped": "budget"}
                )
                continue
            try:
                digest = sha256_file(p)
            except OSError:
                skipped_unreadable.append(rel)
                continue
            hashed_bytes += size
            files.append(
                {"path": rel, "bytes": size, "sha256": digest, "skipped": None}
            )
            content_index[digest].append(rel)

    hashed = [f for f in files if f["sha256"]]
    canonical = hashlib.sha256(
        "\n".join(f"{f['path']}:{f['sha256']}" for f in hashed).encode("utf-8")
    ).hexdigest()

    dup_groups = {h: p for h, p in content_index.items() if len(p) > 1}
    dup_files = sum(len(v) for v in dup_groups.values())
    by_hash = {f["sha256"]: f["bytes"] for f in hashed}
    dup_bytes = sum(by_hash[h] * (len(paths) - 1) for h, paths in dup_groups.items())

    # Sort the (hash, paths) tuples directly rather than the rendered dicts, so
    # the ordering key stays a plain int.
    largest = [
        {"sha256": h, "copies": len(paths), "paths": sorted(paths)[:6]}
        for h, paths in sorted(dup_groups.items(), key=lambda kv: -len(kv[1]))[:10]
    ]

    budget_skipped = [f["path"] for f in files if f["skipped"] == "budget"]
    unhashed = [f["path"] for f in files if not f["sha256"]]
    # ``complete`` means every stat'd file carries a content digest. Anything
    # left unhashed -- budget, archives, unreadable -- makes the manifest
    # incomplete, because the canonical digest provably does not cover those
    # paths and a change to one of them would go unnoticed.
    complete = not unhashed and not skipped_unreadable

    return {
        "generated_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "generator": "scripts/datasets/build_manifest.py",
        "root": "datasets",
        "host_note": (
            "Digests describe the machine that generated this manifest. "
            "Compare against another manifest only when the dataset is expected "
            "to be byte-identical (same copy), not across re-downloads."
        ),
        "recipe": {
            "canonical_digest": (
                "SHA-256 over '\\n'.join(f'{relpath}:{sha256}') for the hashed "
                "files, where relpath is POSIX-style relative to this manifest's "
                "root ('datasets'), the lines are in os.walk order (directories "
                "and filenames sorted), and the result is NOT newline-terminated."
            ),
            "not_comparable_to": (
                "Checkpoint manifests use a different recipe: repo-root-relative "
                "paths ('datasets/...') sorted as STRINGS. The two digests are "
                "therefore expected to differ for identical content. Compare a "
                "file count, total bytes, and per-file sha256 instead of the "
                "digest alone."
            ),
        },
        "python": platform.python_version(),
        "complete": complete,
        "truncated": truncated,
        "coverage": {
            "hashed": len(hashed),
            "unhashed": len(unhashed),
            "skipped_archives": len(skipped_archives),
            "skipped_budget": len(budget_skipped),
            "skipped_unreadable": len(skipped_unreadable),
            "unhashed_paths": sorted(unhashed),
        },
        "skipped_unreadable": sorted(skipped_unreadable)[:20],
        "totals": {
            "file_count": len(files),
            "hashed_file_count": len(hashed),
            "hashed_bytes": hashed_bytes,
            "total_bytes": sum(f["bytes"] for f in files),
            "canonical_digest": canonical,
        },
        "duplicates": {
            "group_count": len(dup_groups),
            "file_count": dup_files,
            "redundant_bytes": dup_bytes,
            "largest_groups": largest,
        },
        "directories": {k: dict(v) for k, v in sorted(by_dir.items())},
        "files": files,
    }


def collect_sources(root: Path, files: list[dict]) -> dict:
    """Per-source integrity and label summary, keyed by registered adapter.

    The collection walk is generic, but the gate asks for a row count and a
    label histogram *per source*, and only the registry knows which directory
    belongs to which dataset. Each source therefore gets:

    * a SHA-256 over its own ``relpath:sha256`` lines, so per-source drift is
      detectable without re-walking the whole collection;
    * file count and bytes, measured;
    * a label census, counted by parsing every record -- never sampled.

    A source with no data on disk is reported ``missing`` rather than omitted,
    so the block always accounts for every registered adapter.
    """
    from malguard.datasets.manager import DatasetManager
    from malguard.datasets.registry import register_default_datasets
    from malguard.datasets.validation import ValidationState, ValidationTier

    manager = DatasetManager()
    register_default_datasets(manager)

    hashed = [f for f in files if f["sha256"]]
    out: dict[str, dict] = {}
    for adapter in manager.list_adapters():
        data_dir = Path(adapter.data_dir).resolve()
        try:
            prefix = data_dir.relative_to(root.resolve()).as_posix()
        except ValueError:  # adapter points outside the collection
            out[adapter.name] = {
                "state": "out_of_tree",
                "detail": "adapter data directory is outside the manifest root",
            }
            continue

        mine = [f for f in hashed if f["path"] == prefix or f["path"].startswith(prefix + "/")]
        entry: dict = {
            "root": prefix,
            "files": len(mine),
            "bytes": sum(f["bytes"] for f in mine),
            "sha256": hashlib.sha256(
                "\n".join(sorted(f"{f['path']}:{f['sha256']}" for f in mine)).encode(
                    "utf-8"
                )
            ).hexdigest(),
        }
        if not mine:
            entry.update(
                state=ValidationState.MISSING.value,
                detail="no files under this source",
                row_count=None,
                positives=None,
                negatives=None,
                class_balance=None,
            )
            out[adapter.name] = entry
            continue

        # max_rows=None: a partial label count published as a total is the exact
        # error this whole milestone exists to prevent.
        rep = manager.validate(adapter.name, ValidationTier.LABELS, max_rows=None)
        chk = rep.check("label_column")
        entry.update(
            state=rep.state.value,
            tier=rep.tier_reached.value,
            truncated=rep.truncated,
            schema_id=rep.schema_id,
            row_count=rep.row_count,
            positives=rep.positives,
            negatives=rep.negatives,
            class_balance=(chk.data or {}).get("class_balance") if chk else None,
            label_column=(chk.data or {}).get("label_column") if chk else None,
        )
        out[adapter.name] = entry
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--root", type=Path, default=DATASETS_ROOT)
    ap.add_argument("--out", type=Path, default=MANIFEST_PATH)
    ap.add_argument(
        "--max-bytes",
        type=int,
        default=None,
        help="bound total hashed bytes; report truncated instead of guessing",
    )
    ap.add_argument(
        "--with-labels",
        action="store_true",
        help=(
            "also record a per-source row count and label histogram by parsing "
            "every record (slow: minutes on a multi-GB collection)"
        ),
    )
    ap.add_argument(
        "--skip-archives",
        action="store_true",
        help=(
            "do not hash .zip/.tar/.gz/.7z files; forces complete=false, because "
            "the canonical digest would then not cover them"
        ),
    )
    ap.add_argument(
        "--check",
        action="store_true",
        help="compare against the existing manifest and exit 1 on drift",
    )
    args = ap.parse_args()

    data = collect(args.root, args.max_bytes, skip_archives=args.skip_archives)
    if args.with_labels:
        data["sources"] = collect_sources(args.root, data["files"])
    t = data["totals"]
    cov = data["coverage"]

    if args.check:
        if not args.out.exists():
            print(f"FAIL: manifest missing at {args.out}")
            return 1
        old = json.loads(args.out.read_text(encoding="utf-8"))
        o = old.get("totals", {})
        old_cov = old.get("coverage", {})
        problems: list[str] = []
        if o.get("canonical_digest") != t["canonical_digest"]:
            problems.append("content digest changed")
        if o.get("file_count") != t["file_count"]:
            problems.append(
                f"file count {o.get('file_count')} -> {t['file_count']}"
            )
        # Coverage must match too: two runs can share a digest while hashing a
        # different set of files, and an incomplete manifest cannot be used to
        # assert the collection is unchanged.
        old_unhashed = sorted(old_cov.get("unhashed_paths", []))
        new_unhashed = sorted(cov["unhashed_paths"])
        if old_unhashed != new_unhashed:
            problems.append(
                f"unhashed set changed ({len(old_unhashed)} -> {len(new_unhashed)} paths)"
            )
        if old.get("complete") != data["complete"]:
            problems.append(
                f"completeness changed ({old.get('complete')} -> {data['complete']})"
            )
        # When both sides carry a label census, compare it. A changed row count
        # or class balance is a content change the digest alone might not
        # localise.
        old_src = old.get("sources") or {}
        new_src = data.get("sources") or {}
        if old_src and new_src:
            for name in sorted(set(old_src) | set(new_src)):
                o_s, n_s = old_src.get(name, {}), new_src.get(name, {})
                for field in ("row_count", "positives", "negatives", "sha256"):
                    if o_s.get(field) != n_s.get(field):
                        problems.append(
                            f"source {name}: {field} {o_s.get(field)} -> {n_s.get(field)}"
                        )
        ok = not problems
        print(
            f"{'OK  ' if ok else 'DRIFT'}: {t['hashed_file_count']}/{t['file_count']} "
            f"files hashed, {t['hashed_bytes']:,} bytes, complete={data['complete']}"
        )
        print(f"  manifest digest: {o.get('canonical_digest')}")
        print(f"  current  digest: {t['canonical_digest']}")
        for p in problems:
            print(f"  - {p}")
        if not data["complete"]:
            print(
                f"  note: {cov['unhashed']} path(s) carry no digest, so this "
                "manifest cannot prove those files are unchanged"
            )
        return 0 if ok else 1

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(data, indent=2), encoding="utf-8")
    d = data["duplicates"]
    print(f"wrote {args.out}")
    print(
        f"  {t['hashed_file_count']}/{t['file_count']} files hashed, "
        f"{t['hashed_bytes']:,} of {t['total_bytes']:,} bytes, "
        f"complete={data['complete']}"
    )
    if cov["unhashed"]:
        print(
            f"  unhashed: {cov['unhashed']} path(s) "
            f"(archives={cov['skipped_archives']}, "
            f"budget={cov['skipped_budget']}, "
            f"unreadable={cov['skipped_unreadable']})"
        )
    print(f"  canonical digest: {t['canonical_digest']}")
    for name, s in sorted((data.get("sources") or {}).items()):
        if s.get("row_count") is None:
            print(f"  source {name:<22} {s.get('state')} ({s.get('files', 0)} files)")
        else:
            print(
                f"  source {name:<22} {s.get('state')} "
                f"rows={s['row_count']:,} pos={s['positives']:,} neg={s['negatives']:,}"
            )
    print(
        f"  duplicates: {d['file_count']} redundant file(s) "
        f"({d['redundant_bytes']:,} bytes) in {d['group_count']} group(s)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
