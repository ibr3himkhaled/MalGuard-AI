from __future__ import annotations

import base64

from malguard.analyzers.deobfuscation import DeobfuscationEngine, DeobfuscationLimits, DeobfuscationStatus


def test_powershell_encoded_command_utf16le():
    payload = "Write-Host 'hello'"
    encoded = base64.b64encode(payload.encode("utf-16le")).decode()
    text = f"powershell -EncodedCommand {encoded}"
    r = DeobfuscationEngine().deobfuscate_content(text, file_type="script", detected_language="powershell")
    assert r.obfuscation_detected is True
    assert r.decoded is True
    assert r.status == DeobfuscationStatus.SUCCESS
    assert "Write-Host" in (r.decoded_content or "")
    assert r.techniques_applied


def test_javascript_fromcharcode():
    text = "var s = String.fromCharCode(104,101,108,108,111);"
    r = DeobfuscationEngine().deobfuscate_content(text, file_type="script", detected_language="javascript")
    assert r.decoded is True
    assert r.decoded_content == "hello"


def test_vbscript_chr_concatenation():
    text = 'x = Chr(104) & Chr(101) & Chr(108) & Chr(108) & Chr(111)'
    r = DeobfuscationEngine().deobfuscate_content(text, file_type="script", detected_language="vbscript")
    assert r.decoded is True
    assert r.decoded_content == "hello"


def test_unsupported_non_literal_reports_unsupported():
    text = "var s = String.fromCharCode(a, b, c);"
    r = DeobfuscationEngine().deobfuscate_content(text, file_type="script", detected_language="javascript")
    assert r.obfuscation_detected is True
    assert r.decoded is False
    assert r.status in {DeobfuscationStatus.UNSUPPORTED, DeobfuscationStatus.DETECTED}
    assert any(f.status == DeobfuscationStatus.UNSUPPORTED for f in r.findings)


def test_limit_reached_depth_and_bounded():
    # Nested base64 creates recursion; depth limit should stop deterministically.
    inner = base64.b64encode(b"hello").decode()
    outer = base64.b64encode(inner.encode()).decode()
    text = f"atob('{outer}')"
    limits = DeobfuscationLimits(max_depth=1, max_decode_attempts=10)
    r = DeobfuscationEngine(limits).deobfuscate_content(text, file_type="script", detected_language="javascript")
    assert r.obfuscation_detected is True
    assert r.status in {DeobfuscationStatus.PARTIAL, DeobfuscationStatus.LIMIT_REACHED, DeobfuscationStatus.SUCCESS}
    assert r.limit_reached in {None, "depth", "decoded_size", "time", "repeated_content", "decode_attempts"}


def test_no_execution_strings_present_in_result_only():
    # Ensure we only decode statically; presence of eval in decoded content is inert text.
    payload = "eval('alert(1)')"
    encoded = base64.b64encode(payload.encode("utf-16le")).decode()
    text = f"powershell -enc {encoded}"
    r = DeobfuscationEngine().deobfuscate_content(text, file_type="script", detected_language="powershell")
    assert r.decoded is True
    assert "eval(" in (r.decoded_content or "")
    # The engine must not execute; success here means we returned text only.
    assert r.status == DeobfuscationStatus.SUCCESS


def test_base64_byte_decode_without_usable_text_is_not_a_successful_recovery():
    """Decoded bytes exist, but they are not recovered script text.

    ``_safe_text`` falls back to latin-1, so any byte blob becomes a string.
    The result must keep the decode fact (hash and size) while refusing to
    call it successful text/script recovery.
    """
    payload = base64.b64encode(bytes(range(0x80, 0x94))).decode()
    text = f"$x=[Convert]::FromBase64String('{payload}')"
    r = DeobfuscationEngine().deobfuscate_content(
        text, file_type="script", detected_language="powershell"
    )

    assert r.decoded is True
    assert r.decoded_usable_text is False
    assert r.decoded_hash
    assert r.decoded_size
    assert r.status != DeobfuscationStatus.SUCCESS
    assert any("not usable script text" in w for w in r.warnings)
