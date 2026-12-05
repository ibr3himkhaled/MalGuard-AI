import sys
sys.path.insert(0, r"D:\MalGuard")
sys.path.insert(0, r"D:\MalGuard\src")
from malguard.ml.script_features import detect_script_type, _scores_for, _decode

JS = (b"eval(atob('YWxlcnQoMSk='))\r\ndocument.write('<script>alert(1)</script>')\r\nvar x = require('child_process');\r\n")
BATCH = (b"@echo off\r\ndel /f /s /q C:\\*.*\r\nshutdown /s /t 0\r\n")
BATCH2 = (b"@echo off\r\nformat C: /q\r\ndel /f /s /q *.*\r\n")
PS = (b"#Requires -Version 5.1\r\nparam([string]$Name)\r\nfunction Get-Greeting($user) {\r\n    Write-Host \"Hello $user\"\r\n}\r\nGet-Greeting -Name 'world'\r\n")
MIXED = (b"# This looks like PowerShell\r\nWrite-Host \"hello\"\r\neval(atob('dGhpcyBpcyBub3QgcG93ZXJzaGVsbA=='))\r\n")

for name, raw, fn in [
    ("JS in .ps1", JS, "tmp.ps1"),
    ("BATCH in .ps1", BATCH, "tmp.ps1"),
    ("BATCH2 in .ps1", BATCH2, "tmp.ps1"),
    ("PS in .txt", PS, "anything.txt"),
    ("MIXED in .ps1", MIXED, "tmp.ps1"),
]:
    t = _decode(raw)
    s = _scores_for(t)
    top = sorted(s.items(), key=lambda kv: -kv[1])[:4]
    lang, score, ev = detect_script_type(raw, fn)
    print(f"{name}: -> {lang} {score} | scores {[(k, round(v, 3)) for k, v in top]}")
    print(f"   evidence: {ev}")
