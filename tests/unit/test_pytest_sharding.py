from pathlib import Path

import pytest

from scripts.quality.run_pytest_shard import estimate_test_weight, partition_test_files


def _write_test_module(path: Path, test_count: int) -> Path:
    definitions = "\n\n".join(
        f"def test_case_{index}():\n    assert True"
        for index in range(test_count)
    )
    path.write_text(definitions + "\n", encoding="utf-8")
    return path


def test_partition_assigns_every_module_exactly_once_and_is_deterministic(
    tmp_path: Path,
) -> None:
    modules = [
        _write_test_module(tmp_path / f"test_group_{index}.py", count)
        for index, count in enumerate((2, 8, 3, 1, 4, 6, 5))
    ]

    first = partition_test_files(modules, shard_count=4)
    second = partition_test_files(modules, shard_count=4)

    flattened = [path for shard in first for path in shard]
    assert sorted(flattened) == sorted(modules)
    assert len(flattened) == len(set(flattened))
    assert first == second
    assert all(first)



def test_estimated_weight_accepts_utf8_bom_source(tmp_path: Path) -> None:
    module = tmp_path / "test_bom.py"
    module.write_text(
        '"""Module with a UTF-8 BOM."""\\n\\n'
        "def test_bom_module():\\n    assert True\\n",
        encoding="utf-8-sig",
    )

    assert estimate_test_weight(module) >= 2

def test_partition_rejects_a_non_positive_shard_count(tmp_path: Path) -> None:
    module = _write_test_module(tmp_path / "test_example.py", 1)

    with pytest.raises(ValueError, match="at least 1"):
        partition_test_files([module], shard_count=0)


def test_estimated_weight_includes_test_functions_and_source_size(
    tmp_path: Path,
) -> None:
    module = _write_test_module(tmp_path / "test_weight.py", 3)

    assert estimate_test_weight(module) >= 3
