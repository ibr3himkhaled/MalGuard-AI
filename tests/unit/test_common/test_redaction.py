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


def test_common_linux_absolute_paths_are_redacted() -> None:
    for path in (
        "/tmp/malguard_yara_abcd/upload.exe",
        "/app/malguard/rules/private.yar",
        "/opt/malguard/models/candidate.joblib",
        "/var/lib/malguard/secret.json",
    ):
        redacted = redact_host_paths(f"failed to read {path}")
        assert path not in redacted
        assert path.rsplit("/", 1)[-1] in redacted


def test_linux_path_redaction_does_not_change_urls_or_api_paths() -> None:
    values = [
        "https://example.com/tmp/downloads/sample.bin",
        "https://example.com/app/malguard",
        "/api/v1/security-intelligence/yara/scan",
        "relative/tmp/sample.bin",
    ]
    assert [redact_host_paths(value) for value in values] == values


def test_nested_rule_errors_are_redacted() -> None:
    payload = {
        "result": {
            "errors": ["/app/malguard/rules/private.yar: invalid rule"],
            "error": "failed under /tmp/malguard_yara_abcd/upload.exe",
        }
    }
    redacted = redact_paths(payload)
    assert "/app/malguard" not in str(redacted)
    assert "/tmp/malguard" not in str(redacted)
    assert "private.yar" in str(redacted)
    assert "upload.exe" in str(redacted)
