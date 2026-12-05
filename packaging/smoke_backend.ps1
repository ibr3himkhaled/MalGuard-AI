<#
.SYNOPSIS
  Start the packaged backend on a disposable data directory and verify it really
  serves the API and SPA, then shut it down through the desktop token route.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$BackendExe,
    [string]$DataRoot = (Join-Path $env:TEMP 'malguard-backend-smoke'),
    [string]$ModelDir,
    [int]$TimeoutSeconds = 240
)

$ErrorActionPreference = 'Stop'
$RepoRoot = Split-Path -Parent $PSScriptRoot
if (-not $ModelDir) { $ModelDir = Join-Path $RepoRoot 'models' }
$BackendExe = (Resolve-Path $BackendExe).Path

if (Test-Path $DataRoot) { Remove-Item -Recurse -Force $DataRoot }
foreach ($dir in @('database', 'storage\uploads', 'storage\quarantine', 'storage\retained-samples', 'logs', 'reports', 'temp', 'dataset')) {
    New-Item -ItemType Directory -Force -Path (Join-Path $DataRoot $dir) | Out-Null
}

$listener = New-Object System.Net.Sockets.TcpListener([Net.IPAddress]::Loopback, 0)
$listener.Start()
$port = $listener.LocalEndpoint.Port
$listener.Stop()
$token = ([guid]::NewGuid().ToString('N')) + ([guid]::NewGuid().ToString('N'))
$base = "http://127.0.0.1:$port"

$env:MALGUARD_ENV = 'development'
$env:MALGUARD_DEBUG = 'false'
$env:MALGUARD_SECRET_KEY = ([guid]::NewGuid().ToString('N') + [guid]::NewGuid().ToString('N'))
$env:MALGUARD_DESKTOP_TOKEN = $token
$env:MALGUARD_DATABASE_URL = ''
$env:MALGUARD_DATA_DIR = (Join-Path $DataRoot 'database')
$env:MALGUARD_UPLOAD_DIR = (Join-Path $DataRoot 'storage\uploads')
$env:MALGUARD_QUARANTINE_DIR = (Join-Path $DataRoot 'storage\quarantine')
$env:MALGUARD_RETENTION_DIR = (Join-Path $DataRoot 'storage\retained-samples')
$env:MALGUARD_MODEL_DIR = (Resolve-Path $ModelDir).Path
$env:MALGUARD_DATASET_DIR = (Join-Path $DataRoot 'dataset')
$env:MALGUARD_REPORT_DIR = (Join-Path $DataRoot 'reports')
$env:MALGUARD_LOG_FILE = (Join-Path $DataRoot 'logs\backend.log')
$env:MALGUARD_WORKER_CWD = (Join-Path $DataRoot 'temp')
$env:MALGUARD_COOKIE_SECURE = 'false'
$env:MALGUARD_ENABLE_OPENAPI = 'false'
$env:MALGUARD_ENABLE_FIRST_RUN_SETUP = 'true'

$outLog = Join-Path $DataRoot 'logs\backend.out.log'
$errLog = Join-Path $DataRoot 'logs\backend.err.log'
$proc = Start-Process -FilePath $BackendExe `
    -ArgumentList @('--host', '127.0.0.1', '--port', "$port") `
    -WorkingDirectory (Split-Path -Parent $BackendExe) `
    -PassThru -NoNewWindow `
    -RedirectStandardOutput $outLog -RedirectStandardError $errLog

$result = [ordered]@{
    backend = $BackendExe
    port = $port
    health = $false
    spa = $false
    database = $false
    bad_token_status = $null
    shutdown_ok = $false
    orphans = @()
    passed = $false
}

function Wait-Health([int]$Seconds) {
    $deadline = (Get-Date).AddSeconds($Seconds)
    while ((Get-Date) -lt $deadline) {
        if ($proc.HasExited) { return $false }
        try {
            $response = Invoke-WebRequest -UseBasicParsing -TimeoutSec 3 -Uri "$base/api/v1/health/live"
            if ($response.StatusCode -eq 200) { return $true }
        } catch { Start-Sleep -Milliseconds 400 }
    }
    return $false
}

try {
    if (-not (Wait-Health $TimeoutSeconds)) {
        throw "backend did not become healthy. stderr tail:`n$(Get-Content $errLog -Tail 30 -ErrorAction SilentlyContinue | Out-String)"
    }
    $result.health = $true

    # /login is public by policy; / redirects to the authenticated dashboard.
    $index = Invoke-WebRequest -UseBasicParsing -TimeoutSec 10 -Uri "$base/login"
    $result.spa = ($index.Content -match '<div id="root"')
    if (-not $result.spa) { throw 'SPA index did not contain the React root.' }

    $db = Join-Path $DataRoot 'database\malguard.db'
    $result.database = Test-Path $db
    if (-not $result.database) { throw "Database was not created at $db" }

    try {
        Invoke-WebRequest -UseBasicParsing -TimeoutSec 5 -Method Post -Uri "$base/__desktop/shutdown" `
            -Headers @{ 'X-MalGuard-Desktop-Token' = 'wrong-token' } | Out-Null
        $result.bad_token_status = 200
    } catch {
        $result.bad_token_status = [int]$_.Exception.Response.StatusCode.value__
    }
    if ($result.bad_token_status -ne 403) { throw "wrong token returned $($result.bad_token_status), expected 403" }

    Invoke-WebRequest -UseBasicParsing -TimeoutSec 5 -Method Post -Uri "$base/__desktop/shutdown" `
        -Headers @{ 'X-MalGuard-Desktop-Token' = $token } | Out-Null
    $result.shutdown_ok = $proc.WaitForExit(60000)
    if (-not $result.shutdown_ok) {
        & taskkill /PID $proc.Id /T /F 2>&1 | Out-Null
        $proc.WaitForExit(15000) | Out-Null
        throw 'backend did not exit after the shutdown request'
    }

    Start-Sleep -Seconds 2
    $orphans = Get-CimInstance Win32_Process -Filter "Name = 'MalGuardBackend.exe'" -ErrorAction SilentlyContinue |
        Where-Object { $_.CommandLine -and $_.CommandLine -match "--port $port" }
    $result.orphans = @($orphans | ForEach-Object { $_.ProcessId })
    $result.passed = ($result.health -and $result.spa -and $result.database -and $result.shutdown_ok -and $result.orphans.Count -eq 0)
} finally {
    if (-not $proc.HasExited) {
        & taskkill /PID $proc.Id /T /F 2>&1 | Out-Null
    }
}

$result | ConvertTo-Json -Depth 4 | Tee-Object -FilePath (Join-Path $DataRoot 'smoke-result.json')
if (-not $result.passed) { exit 1 }
