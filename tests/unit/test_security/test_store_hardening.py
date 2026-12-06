from __future__ import annotations

import multiprocessing
from pathlib import Path

import pytest

from malguard.security.store import SecureJsonStore, StoreCorruptionError


def _increment_store(path: str, count: int) -> None:
    store = SecureJsonStore(Path(path), default={"count": 0})
    for _ in range(count):
        store.mutate(
            lambda document: document.__setitem__(
                "count", int(document.get("count", 0)) + 1
            )
        )


def test_corrupt_security_store_fails_closed_and_is_not_overwritten(
    tmp_path: Path,
) -> None:
    path = tmp_path / "users.json"
    original = b'{"users": ['
    path.write_bytes(original)
    store = SecureJsonStore(path, default={"users": []})

    with pytest.raises(StoreCorruptionError, match="restore it from a trusted backup"):
        store.read()
    with pytest.raises(StoreCorruptionError):
        store.mutate(lambda document: document.update({"users": []}))

    assert path.read_bytes() == original


def test_security_store_can_recover_after_operator_restores_valid_json(
    tmp_path: Path,
) -> None:
    path = tmp_path / "sessions.json"
    path.write_text("{broken", encoding="utf-8")
    store = SecureJsonStore(path, default={"sessions": {}})

    with pytest.raises(StoreCorruptionError):
        store.read()

    replacement = tmp_path / "restored.json"
    replacement.write_text('{"sessions": {"restored": {"user_id": "u1"}}}', encoding="utf-8")
    replacement.replace(path)

    assert store.read() == {"sessions": {"restored": {"user_id": "u1"}}}


def test_failed_mutation_does_not_change_the_live_document(tmp_path: Path) -> None:
    path = tmp_path / "tokens.json"
    store = SecureJsonStore(path, default={"tokens": {}})

    def broken_mutation(document: dict) -> None:
        document["tokens"]["partial"] = {"revoked": False}
        raise RuntimeError("simulated failure")

    with pytest.raises(RuntimeError, match="simulated failure"):
        store.mutate(broken_mutation)

    assert store.read() == {"tokens": {}}
    assert not path.exists()


def test_independent_process_writers_do_not_lose_updates(tmp_path: Path) -> None:
    path = tmp_path / "counter.json"
    context = multiprocessing.get_context("spawn")
    processes = [
        context.Process(target=_increment_store, args=(str(path), 20))
        for _ in range(2)
    ]

    for process in processes:
        process.start()
    for process in processes:
        process.join(timeout=45)

    try:
        assert all(not process.is_alive() for process in processes)
        assert [process.exitcode for process in processes] == [0, 0]
        assert SecureJsonStore(path, default={"count": 0}).read()["count"] == 40
    finally:
        for process in processes:
            if process.is_alive():
                process.terminate()
                process.join(timeout=5)
