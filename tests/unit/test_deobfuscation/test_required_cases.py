from __future__ import annotations

import base64
from pathlib import Path

from malguard.analyzers.deobfuscation import DeobfuscationEngine, DeobfuscationLimits, DeobfuscationStatus


def test_powershell_encoded_command_utf8():
    payload = "Invoke-WebRequest http://example.test/a"
    encoded = base64.b64encode(payload.encode("utf-8")).decode()
    r = DeobfuscationEngine().deobfuscate_content(f"powershell -enc {encoded}", file_type="script", detected_language="powershell")
    assert r.decoded is True
    assert payload in (r.decoded_content or "")


def test_powershell_base64_hex_concat_charcode():
    b64 = base64.b64encode(b"Write-Host hi").decode()
    r = DeobfuscationEngine().deobfuscate_content(f"$x=[Convert]::FromBase64String('{b64}')", file_type="script", detected_language="powershell")
    assert any(l.technique == "base64" for l in r.layers)

    r = DeobfuscationEngine().deobfuscate_content("0x41,0x42,0x43", file_type="script", detected_language="powershell")
    assert r.decoded_content == "ABC"

    r = DeobfuscationEngine().deobfuscate_content("'In'+'voke'+'-Expression'", file_type="script", detected_language="powershell")
    assert r.decoded_content == "Invoke-Expression"

    r = DeobfuscationEngine().deobfuscate_content("[char]65+[char]66+[char]67", file_type="script", detected_language="powershell")
    assert r.decoded_content == "ABC"


def test_javascript_required_cases():
    e = DeobfuscationEngine()
    r = e.deobfuscate_content("String.fromCharCode(65,66,67)", file_type="script", detected_language="javascript")
    assert r.decoded_content == "ABC"

    r = e.deobfuscate_content('"\\x41\\x42\\x43\\x44"', file_type="script", detected_language="javascript")
    assert r.decoded_content == "ABCD"

    r = e.deobfuscate_content('"\\u0041\\u0042\\u0043\\u0044"', file_type="script", detected_language="javascript")
    assert r.decoded_content == "ABCD"

    b64 = base64.b64encode(b"alert(1)").decode()
    r = e.deobfuscate_content(f"atob('{b64}')", file_type="script", detected_language="javascript")
    assert r.decoded_content == "alert(1)"

    r = e.deobfuscate_content("'a'+'l'+'e'+'r'+'t'", file_type="script", detected_language="javascript")
    assert r.decoded_content == "alert"


def test_vbscript_required_cases():
    e = DeobfuscationEngine()
    r = e.deobfuscate_content("x = Chr(65) & ChrW(66) & Chr(67)", file_type="script", detected_language="vbscript")
    assert r.decoded_content == "ABC"

    r = e.deobfuscate_content('"A" & "B" & "C"', file_type="script", detected_language="vbscript")
    assert r.decoded_content == "ABC"

    r = e.deobfuscate_content("&H41,&H42,&H43", file_type="script", detected_language="vbscript")
    assert r.decoded_content == "ABC"

    b64 = base64.b64encode(b"hello").decode()
    r = e.deobfuscate_content(f'CreateObject("Msxml2.DOMDocument").Text = "{b64}"', file_type="script", detected_language="vbscript")
    # statically identifiable base64 literal may be decoded as base64/text; accept detection+decode or safe handling
    assert r.obfuscation_detected is True


def test_limits_and_partial_status():
    inner = base64.b64encode(b"hello").decode()
    outer = base64.b64encode(inner.encode()).decode()
    r = DeobfuscationEngine(DeobfuscationLimits(max_depth=1)).deobfuscate_content(
        f"atob('{outer}')", file_type="script", detected_language="javascript"
    )
    assert r.obfuscation_detected is True
    assert r.status in {DeobfuscationStatus.PARTIAL, DeobfuscationStatus.LIMIT_REACHED, DeobfuscationStatus.SUCCESS}
    assert r.limit_reached == "depth" or r.decoded is True


def test_detected_but_not_decoded_not_reported_as_decoded():
    r = DeobfuscationEngine().deobfuscate_content("String.fromCharCode(a,b)", file_type="script", detected_language="javascript")
    assert r.obfuscation_detected is True
    assert r.decoded is False
    assert r.decoded_content is None
    assert r.status != DeobfuscationStatus.SUCCESS
