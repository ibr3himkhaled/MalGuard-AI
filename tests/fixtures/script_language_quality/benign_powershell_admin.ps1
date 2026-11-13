# Benign PowerShell administration script
# Requires -Version 5.1
param(
    [string]$ComputerName = "localhost",
    [string]$LogPath = "C:\Logs\admin.log"
)

function Write-Log {
    param([string]$Message)
    $timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    "$timestamp - $Message" | Out-File -FilePath $LogPath -Append
}

Write-Log "Starting administrative tasks"
Get-Service | Where-Object { $_.Status -eq 'Running' } | Select-Object Name, DisplayName | Out-GridView
Write-Log "Administrative tasks completed"
