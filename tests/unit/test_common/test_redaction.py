"""Public surfaces must not publish the host's absolute paths/user names."""

from __future__ import annotations

from malguard.common.redaction import redact_host_paths, redact_paths


def test_windows_absolute_path_is_redacted_but_basename_kept() -> None:
    text = r"sample C:\Users\Ibrahim\MalGuard\uploads\run_gui.bat"
    redacted = redact_host_paths(text)

    assert "Ibrahim" not in redacted
    assert "C:\\Users" not in redacted
    assert "run_gui.bat" in redacted


def test_posix_home_path_is_redacted() -> None:
    redacted = redact_host_paths("/home/alice/cases/sample.bin")

    assert "alice" not in redacted
    assert "sample.bin" in redacted


def test_nested_structures_are_redacted_without_touching_other_types() -> None:
    payload = {
        "source_reference": r"C:\Users\Ibrahim\MalGuard\uploads\a.bin",
        "evidence": [{"path": "/Users/ibrahim/tmp/b.bin"}, 3, None, True],
        "hash": "a" * 64,
        "url": "https://example.com/Users/page",
    }
    redacted = redact_paths(payload)

    assert redacted["source_reference"] != payload["source_reference"]
    assert "Ibrahim" not in str(redacted)
    assert redacted["evidence"][1:] == [3, None, True]
    assert redacted["hash"] == "a" * 64
    # Ordinary URLs are not filesystem paths.
    assert redacted["url"] == "https://example.com/Users/page"
