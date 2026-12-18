<#
.SYNOPSIS
  Verify the packaged artifacts and (optionally) run the frozen backend smoke test.
#>
[CmdletBinding()]
param(
    [string]$Installer,
    [switch]$SkipBackendSmoke
)

$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent $PSScriptRoot
if (-not $Installer) { $Installer = Join-Path $Root 'dist\desktop\MalGuard-Setup.exe' }
$Dist = Join-Path $Root 'dist'
$Backend = Join-Path $Dist 'backend\MalGuardBackend.exe'
$Internal = Join-Path $Dist 'backend\_internal'

$checks = [ordered]@{}
function Check([string]$Name, [bool]$Ok, [string]$Detail = '') {
    $checks[$Name] = [ordered]@{ ok = $Ok; detail = $Detail }
    if (-not $Ok) { Write-Host "FAIL $Name $Detail" -ForegroundColor Red } else { Write-Host "ok   $Name" }
}

Check 'installer exists' (Test-Path $Installer) $Installer
Check 'backend exe exists' (Test-Path $Backend) $Backend
foreach ($relative in @(
    'frontend\dist\index.html',
    'alembic.ini',
    'malguard\db\migrations',
    'malguard\dashboard\templates',
    'malguard\report\fonts',
    'mscerts\authroot.stl',
    'magic\libmagic\libmagic.dll',
    'magic\libmagic\magic.mgc',
    'models\apk_candidate_v0.3.0.joblib',
    'models\apk_candidate_v0.3.0.json',
    'experiments\apk_lamda_parity\tools\apktool.jar',
    'models\powershell_candidate_v0.1.0.joblib',
    'models\powershell_candidate_v0.1.0.sidecar.json',
    'experiments\security_intelligence\operational_verification\enterprise-attack.json'
)) {
    Check "bundle $relative" (Test-Path (Join-Path $Internal $relative)) ''
}
# CAPA is optional: verify the bundled copy only when the build had one staged.
$capaSource = Join-Path $Root 'experiments\security_intelligence\operational_verification\capa-v10.0.0\capa.exe'
$capaRulesSource = Join-Path $Root 'experiments\security_intelligence\operational_verification\capa-rules-master\capa-rules-master'
if (Test-Path $capaSource) {
    Check 'bundle capa\capa.exe' (Test-Path (Join-Path $Internal 'capa\capa.exe')) ''
}
if (Test-Path $capaRulesSource) {
    Check 'bundle capa-rules\anti-analysis' (Test-Path (Join-Path $Internal 'capa-rules\anti-analysis')) ''
}

$staged = Join-Path $Dist 'desktop-models'
$archive = Join-Path $staged 'random_forest_v1.0.joblib.gz'
$source = Join-Path $Root 'models\random_forest_v1.0.joblib'
if ((Test-Path $archive) -and (Test-Path $source)) {
    $input = [IO.File]::OpenRead($archive)
    try {
        $gzip = New-Object IO.Compression.GZipStream($input, [IO.Compression.CompressionMode]::Decompress, $true)
        $buffer = New-Object byte[] (1MB)
        $total = 0L
        try {
            while (($read = $gzip.Read($buffer, 0, $buffer.Length)) -gt 0) { $total += $read }
        } finally { $gzip.Dispose() }
    } finally { $input.Dispose() }
    $expected = (Get-Item $source).Length
    Check 'staged model gzip expands to source size' ($total -eq $expected) "$total vs $expected"
    Check 'staged model is not raw' (-not (Test-Path (Join-Path $staged 'random_forest_v1.0.joblib'))) ''
} else {
    Check 'staged model gzip expands to source size' $false 'missing archive or source'
}

if (Test-Path $Backend) {
    $checkRoot = Join-Path $env:TEMP ('malguard-check-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Force -Path (Join-Path $checkRoot 'database') | Out-Null
    New-Item -ItemType Directory -Force -Path (Join-Path $checkRoot 'uploads') | Out-Null
    $saved = @{}
    foreach ($name in @('MALGUARD_ENV', 'MALGUARD_DATA_DIR', 'MALGUARD_DATABASE_URL', 'MALGUARD_MODEL_DIR', 'MALGUARD_UPLOAD_DIR')) {
        $saved[$name] = [Environment]::GetEnvironmentVariable($name)
    }
    try {
        $env:MALGUARD_ENV = 'development'
        $env:MALGUARD_DATA_DIR = Join-Path $checkRoot 'database'
        $env:MALGUARD_DATABASE_URL = ''
        $env:MALGUARD_MODEL_DIR = Join-Path $Root 'models'
        $env:MALGUARD_UPLOAD_DIR = Join-Path $checkRoot 'uploads'
        $checkOutput = (& $Backend --check-only 2>&1) -join "`n"
        Check 'frozen check-only (APK model)' (
            $LASTEXITCODE -eq 0 -and ($checkOutput -match 'apk_model=.*profile=(?:active|recovered)')
        ) $checkOutput
    } finally {
        foreach ($name in $saved.Keys) {
            [Environment]::SetEnvironmentVariable($name, $saved[$name])
        }
        Remove-Item -Recurse -Force $checkRoot -ErrorAction SilentlyContinue
    }
}

$manifestPath = Join-Path $Dist 'desktop\build-manifest.json'
if (Test-Path $manifestPath) {
    $manifest = Get-Content $manifestPath -Raw | ConvertFrom-Json
    foreach ($entry in $manifest.files) {
        $full = Join-Path $Dist ($entry.path -replace '/', '\')
        if (Test-Path $full) {
            $hash = (Get-FileHash $full -Algorithm SHA256).Hash.ToLowerInvariant()
            Check "hash $($entry.path)" ($hash -eq $entry.sha256) ''
        }
    }
}

if (-not $SkipBackendSmoke -and (Test-Path $Backend)) {
    & (Join-Path $PSScriptRoot 'smoke_backend.ps1') -BackendExe $Backend
    Check 'frozen backend smoke' ($LASTEXITCODE -eq 0) ''
}

$failed = @($checks.Keys | Where-Object { -not $checks[$_].ok })
$result = [ordered]@{ passed = ($failed.Count -eq 0); failed = $failed; checks = $checks }
$result | ConvertTo-Json -Depth 5 | Tee-Object -FilePath (Join-Path $Dist 'desktop\verify-result.json')
if ($failed.Count -gt 0) { exit 1 }
