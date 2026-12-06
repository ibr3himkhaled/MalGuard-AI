from __future__ import annotations

import argparse
import ast
import sys
import tokenize
from pathlib import Path
from typing import Sequence

import pytest


REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))


def estimate_test_weight(path: Path) -> int:
    """Estimate a test module's work from its test functions and source size.

    This is deliberately dependency-free: the sharder runs before pytest
    collection and must not import test modules or trigger application setup.
    """
    # tokenize.open honours UTF-8 BOMs and PEP 263 source-encoding cookies.
    # Some existing test modules are saved with a UTF-8 BOM, which plain
    # utf-8 decoding leaves as U+FEFF and ast.parse rejects at column zero.
    with tokenize.open(path) as source_file:
        source = source_file.read()
    tree = ast.parse(source, filename=str(path))
    test_definitions = sum(
        isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        and node.name.startswith("test_")
        for node in ast.walk(tree)
    )
    source_size_weight = max(1, (len(source.splitlines()) + 199) // 200)
    return max(1, test_definitions) + source_size_weight


def partition_test_files(
    test_files: Sequence[Path], shard_count: int
) -> list[list[Path]]:
    """Balance test modules across shards using deterministic LPT scheduling."""
    if shard_count < 1:
        raise ValueError("shard_count must be at least 1")

    weighted_files = [
        (Path(path), estimate_test_weight(Path(path))) for path in test_files
    ]
    weighted_files.sort(key=lambda item: (-item[1], item[0].as_posix()))

    shards: list[list[Path]] = [[] for _ in range(shard_count)]
    loads = [0] * shard_count
    for path, weight in weighted_files:
        target = min(range(shard_count), key=lambda index: (loads[index], index))
        shards[target].append(path)
        loads[target] += weight

    return [sorted(shard, key=lambda path: path.as_posix()) for shard in shards]


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--shard-index", type=int, required=True)
    parser.add_argument("--shard-count", type=int, required=True)
    parser.add_argument(
        "pytest_args",
        nargs=argparse.REMAINDER,
        help="arguments forwarded to pytest after --",
    )
    args = parser.parse_args(argv)

    if not 0 <= args.shard_index < args.shard_count:
        parser.error("--shard-index must be between 0 and --shard-count - 1")

    pytest_args = list(args.pytest_args)
    if pytest_args[:1] == ["--"]:
        pytest_args.pop(0)

    test_root = REPO_ROOT / "tests"
    test_files = sorted(test_root.rglob("test_*.py"), key=lambda path: path.as_posix())
    if not test_files:
        raise RuntimeError(f"no test_*.py files found under {test_root}")

    shards = partition_test_files(test_files, args.shard_count)
    selected = shards[args.shard_index]
    if not selected:
        raise RuntimeError(
            f"shard {args.shard_index} is empty; "
            f"found only {len(test_files)} test modules for {args.shard_count} shards"
        )

    estimated_weight = sum(estimate_test_weight(path) for path in selected)
    print(
        f"Core test shard {args.shard_index + 1}/{args.shard_count}: "
        f"{len(selected)} modules, estimated weight {estimated_weight}",
        flush=True,
    )
    relative_files = [str(path.relative_to(REPO_ROOT)) for path in selected]
    return int(pytest.main([*relative_files, *pytest_args]))


if __name__ == "__main__":
    raise SystemExit(main())
