<#
.SYNOPSIS
  Install, launch, health-check, close, and optionally reinstall/uninstall the
  packaged desktop app. Verifies user data survives reinstall and uninstall.

  Defaults match Tauri NSIS currentUser packaging:
    install: %LOCALAPPDATA%\MalGuard Desktop
    data:    %LOCALAPPDATA%\MalGuard
#>
[CmdletBinding()]
param(
    [string]$Installer,
    [string]$InstallDir = (Join-Path $env:LOCALAPPDATA 'MalGuard Desktop'),
    [string]$DataDir = (Join-Path $env:LOCALAPPDATA 'MalGuard'),
    [switch]$Reinstall,
    [switch]$Uninstall,
    [int]$TimeoutSeconds = 240
)

$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent $PSScriptRoot
if (-not $Installer) { $Installer = Join-Path $Root 'dist\desktop\MalGuard-Setup.exe' }
$exe = Join-Path $InstallDir 'MalGuard.exe'

if (-not (Test-Path $exe)) {
    if (-not (Test-Path $Installer)) { throw "Neither $exe nor $Installer exists." }
    Write-Host "==> Installing $Installer"
    $p = Start-Process -FilePath $Installer -ArgumentList '/S' -Wait -PassThru
    if ($p.ExitCode -ne 0) { throw "installer exited $($p.ExitCode)" }
}

if (-not (Test-Path $exe)) {
    $found = Get-ChildItem $env:LOCALAPPDATA -Filter 'MalGuard.exe' -Recurse -ErrorAction SilentlyContinue |
        Select-Object -First 1
    if (-not $found) { throw "MalGuard.exe was not installed under $env:LOCALAPPDATA." }
    $InstallDir = $found.Directory.FullName
    $exe = $found.FullName
}

New-Item -ItemType Directory -Force -Path (Join-Path $DataDir 'database') | Out-Null
$marker = Join-Path $DataDir 'database\smoke-marker.txt'
"desktop smoke marker $(Get-Date -Format o)" | Set-Content -Path $marker -Encoding UTF8
$log = Join-Path $DataDir 'logs\desktop.log'
if (Test-Path $log) { Remove-Item $log -Force }

Write-Host "==> Launching $exe"
$app = Start-Process -FilePath $exe -PassThru
$deadline = (Get-Date).AddSeconds($TimeoutSeconds)
$port = $null
while ((Get-Date) -lt $deadline) {
    if ($app.HasExited) {
        $err = Join-Path $DataDir 'logs\backend.err.log'
        throw "desktop host exited early. stderr:`n$(Get-Content $err -Tail 30 -ErrorAction SilentlyContinue | Out-String)"
    }
    if (Test-Path $log) {
        $match = Select-String -Path $log -Pattern 'backend ready at http://127\.0\.0\.1:(\d+)' |
            Select-Object -Last 1
        if ($match) { $port = [int]$match.Matches[0].Groups[1].Value; break }
    }
    Start-Sleep -Milliseconds 500
}
if (-not $port) {
    if (-not $app.HasExited) { $app.CloseMainWindow() | Out-Null }
    throw 'desktop host never reported a ready backend.'
}

$base = "http://127.0.0.1:$port"
$health = Invoke-WebRequest -UseBasicParsing -TimeoutSec 10 -Uri "$base/api/v1/health/live"
# /login is public by policy; / redirects to the authenticated dashboard.
$index = Invoke-WebRequest -UseBasicParsing -TimeoutSec 10 -Uri "$base/login"
$db = Join-Path $DataDir 'database\malguard.db'
$model = Join-Path $InstallDir 'models\random_forest_v1.0.joblib'
$modelArchive = Join-Path $InstallDir 'models\random_forest_v1.0.joblib.gz'

$closing = $app.CloseMainWindow()
if (-not $closing) { Stop-Process -Id $app.Id -Force }
$exited = $app.WaitForExit(90000)
if (-not $exited) {
    & taskkill /PID $app.Id /T /F 2>&1 | Out-Null
    throw 'desktop host did not exit after closing the window.'
}

Start-Sleep -Seconds 5
$leftoverBackend = @(Get-CimInstance Win32_Process -Filter "Name = 'MalGuardBackend.exe'" -ErrorAction SilentlyContinue |
    Where-Object { $_.CommandLine -and $_.CommandLine -match "--port $port" })
$leftoverApp = @(Get-Process -Name 'MalGuard' -ErrorAction SilentlyContinue)

$result = [ordered]@{
    install_dir = $InstallDir
    data_dir = $DataDir
    port = $port
    health = ($health.StatusCode -eq 200)
    spa = ($index.Content -match '<div id="root"')
    database = (Test-Path $db)
    model_unpacked = (Test-Path $model) -and ((Get-Item $model).Length -gt 1GB) -and (-not (Test-Path $modelArchive))
    marker_created = (Test-Path $marker)
    marker_after_run = (Test-Path $marker)
    host_exited = $exited
    leftover_backend = $leftoverBackend.Count
    leftover_app = $leftoverApp.Count
    marker_after_reinstall = $null
    marker_after_uninstall = $null
}

if ($Reinstall) {
    Write-Host '==> Reinstalling over the existing install'
    $p = Start-Process -FilePath $Installer -ArgumentList '/S' -Wait -PassThru
    if ($p.ExitCode -ne 0) { throw "reinstall exited $($p.ExitCode)" }
    $result.marker_after_reinstall = (Test-Path $marker)
}

if ($Uninstall) {
    $uninstaller = Get-ChildItem $InstallDir -Filter '*uninstall*.exe' -ErrorAction SilentlyContinue |
        Select-Object -First 1
    if ($uninstaller) {
        Write-Host "==> Uninstalling via $($uninstaller.FullName)"
        $p = Start-Process -FilePath $uninstaller.FullName -ArgumentList '/S' -Wait -PassThru
        Start-Sleep -Seconds 3
        $result.marker_after_uninstall = (Test-Path $marker)
    } else {
        throw 'no uninstaller found in the install directory'
    }
}

$result.passed = (
    $result.health -and $result.spa -and $result.database -and $result.model_unpacked -and
    $result.marker_after_run -and $result.host_exited -and
    $result.leftover_backend -eq 0 -and $result.leftover_app -eq 0 -and
    ($result.marker_after_reinstall -ne $false) -and
    ($result.marker_after_uninstall -ne $false)
)
$result | ConvertTo-Json -Depth 4 | Tee-Object -FilePath (Join-Path $Root 'dist\desktop\smoke-installed.json')
if (-not $result.passed) { exit 1 }
