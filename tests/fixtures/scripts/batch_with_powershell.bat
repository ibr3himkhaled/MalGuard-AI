@echo off
setlocal enabledelayedexpansion
powershell -NoProfile -Command "Write-Host 'invoked'"
start "" powershell -Command "Get-Date"
:: powershell -Command "comment only"
echo powershell -Command "printed text, not invoked"
set "NOTE=powershell -Command not-an-invocation"
exit /b 0
