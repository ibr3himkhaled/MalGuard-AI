"""Script language detection must name the language the bytes are written in.

The detector feeds the script analyzer's reported language, so a JScript file
reported as vbscript is a wrong answer a user can see, not a cosmetic label.
Two cases produced exactly that before this test existed: JScript's Windows
Script Host idioms (``WScript.CreateObject``, ``ActiveXObject``) are also
vbscript markers, and an encoded script's body is ciphertext that no marker can
read.
"""

from __future__ import annotations

import pytest

from malguard.ml.script_features import detect_script_type

ENCODED_HEADER = "#@~^FQAAAA==@#@&@#@&xGD~,KDP@#@&\n"


@pytest.mark.parametrize(
    ("name", "body", "expected"),
    [
        (
            "evil.js",
            b'var shell = WScript.CreateObject("WScript.Shell");\n'
            b'shell.Run("cmd.exe /c calc");\n',
            "javascript",
        ),
        (
            "evil.js",
            b'var x = new ActiveXObject("Scripting.FileSystemObject");\n',
            "javascript",
        ),
        ("evil.jse", ENCODED_HEADER.encode(), "javascript"),
        ("evil.vbe", ENCODED_HEADER.encode(), "vbscript"),
        (
            "evil.wsf",
            b'<job id="x"><script language="JScript">'
            b'var s = new ActiveXObject("WScript.Shell");</script></job>',
            "javascript",
        ),
        (
            "evil.wsf",
            b'<job id="x"><script language="VBScript">'
            b'CreateObject("WScript.Shell")</script></job>',
            "vbscript",
        ),
        (
            "evil.vbs",
            b'Dim x\nSet x = CreateObject("WScript.Shell")\nx.Run "calc"\n',
            "vbscript",
        ),
        ("evil.ps1", b"param($x)\nInvoke-Expression $x\n", "powershell"),
        ("evil.bat", b"@echo off\r\ndel /f /q C:\\temp\\*.*\r\n", "batch"),
    ],
)
def test_detected_language_matches_the_language_written(
    name: str, body: bytes, expected: str
) -> None:
    detected, _score, _evidence = detect_script_type(body, name)
    assert detected == expected


def test_an_encoded_script_says_the_language_came_from_its_extension() -> None:
    detected, _score, evidence = detect_script_type(ENCODED_HEADER.encode(), "evil.jse")
    assert detected == "javascript"
    assert "Script Encoder header" in evidence
    assert ".jse extension" in evidence


def test_an_encoded_script_without_a_script_extension_is_unknown() -> None:
    detected, _score, evidence = detect_script_type(ENCODED_HEADER.encode(), "evil.bin")
    assert detected == "unknown"
    assert "Script Encoder header" in evidence


def test_a_wsf_reports_the_engine_it_declares() -> None:
    detected, _score, evidence = detect_script_type(
        b'<job><script language="JScript">var a = 1;</script></job>', "evil.wsf"
    )
    assert detected == "javascript"
    assert "declares" in evidence
