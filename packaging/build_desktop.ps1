<#
.SYNOPSIS
  Build the frozen MalGuard backend, the Tauri shell, and the NSIS installer.

.DESCRIPTION
  Reproducible, one-command build. Assumes:
    * .venv exists and was installed from requirements.lock.txt (--no-deps is
      expected because pymisp 3.0.0 declares an impossible python-dateutil
      requirement; packaging/requirements-build.txt fills the real closure);
    * Node.js and Rust are on PATH;
    * the repo is C:\Users\<you>\MalGuard or any path without spaces issues.

  Output:
    dist\backend\MalGuardBackend.exe   frozen one-folder backend
    dist\desktop\MalGuard-Setup.exe    installer
    dist\desktop\build-manifest.json   hashes and versions
#>
[CmdletBinding()]
param(
    [switch]$SkipFrontend,
    [switch]$SkipBackend,
    [switch]$SkipDesktop
)

$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent $PSScriptRoot
$VenvPython = Join-Path $Root '.venv\Scripts\python.exe'
$Dist = Join-Path $Root 'dist'

function Assert-Tool([string]$Name, [string]$Hint) {
    if (-not (Get-Command $Name -ErrorAction SilentlyContinue)) {
        throw "$Name is required. $Hint"
    }
}

function Invoke-Checked([string]$Label, [scriptblock]$Block) {
    Write-Host "==> $Label"
    & $Block
    if ($LASTEXITCODE -ne 0) { throw "$Label failed with exit code $LASTEXITCODE" }
}

# NSIS with /SOLID keeps the whole payload in one datablock addressed by signed
# 31-bit offsets, so the raw payload cannot exceed ~2 GB. The forest alone is
# 1.4 GB. Ship it gzipped (~0.4 GB) and let the host expand it on first launch.
function Prepare-ModelResources([string]$Destination) {
    $source = Join-Path $Root 'models'
    $big = Join-Path $source 'random_forest_v1.0.joblib'
    if (-not (Test-Path $big)) { throw "Missing $big" }
    if (Test-Path $Destination) { Remove-Item -Recurse -Force $Destination }
    New-Item -ItemType Directory -Force -Path $Destination | Out-Null

    foreach ($file in Get-ChildItem $source -File -Recurse) {
        if ($file.FullName -eq $big) { continue }
        $relative = $file.FullName.Substring($source.Length).TrimStart('\')
        $target = Join-Path $Destination $relative
        New-Item -ItemType Directory -Force -Path (Split-Path -Parent $target) | Out-Null
        Copy-Item -LiteralPath $file.FullName -Destination $target
    }

    $archive = Join-Path $Destination 'random_forest_v1.0.joblib.gz'
    $input = [IO.File]::OpenRead($big)
    $output = [IO.File]::Create($archive)
    try {
        $gzip = New-Object IO.Compression.GZipStream($output, [IO.Compression.CompressionLevel]::Optimal, $true)
        try { $input.CopyTo($gzip, 1MB) } finally { $gzip.Dispose() }
    } finally {
        $input.Dispose()
        $output.Dispose()
    }
    Write-Host "==> Packed $big to $([int]((Get-Item $archive).Length / 1MB)) MiB for NSIS"
}

if (-not (Test-Path $VenvPython)) {
    throw "Missing $VenvPython. Create the venv and install the lock first (see docs/desktop/WINDOWS_DESKTOP_BUILD.md)."
}
Assert-Tool node 'Install Node.js >= 22.'
Assert-Tool npm 'Install Node.js >= 22.'
Assert-Tool cargo 'Install Rust from https://rustup.rs.'
New-Item -ItemType Directory -Force -Path $Dist | Out-Null

# Build-only dependencies, including the closure the --no-deps lock omits.
Write-Host '==> Ensuring build dependencies'
& $VenvPython -m pip install -r (Join-Path $PSScriptRoot 'requirements-build.txt') | Out-Host
if ($LASTEXITCODE -ne 0) { throw 'Could not install build dependencies.' }
& $VenvPython -m PyInstaller --version | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'PyInstaller is not importable from the venv.' }

if (-not $SkipFrontend) {
    Push-Location (Join-Path $Root 'frontend')
    try {
        if (-not (Test-Path 'node_modules')) { Invoke-Checked 'npm ci' { npm ci --no-audit --no-fund } }
        Invoke-Checked 'npm run build' { npm run build }
        if (-not (Test-Path 'dist\index.html')) { throw 'frontend/dist/index.html was not produced.' }
    } finally { Pop-Location }
}

Write-Host '==> Generating icons'
& $VenvPython (Join-Path $PSScriptRoot 'make_icons.py') | Out-Host
if ($LASTEXITCODE -ne 0) { throw 'Icon generation failed.' }

if (-not $SkipBackend) {
    Invoke-Checked 'PyInstaller backend' {
        & $VenvPython -m PyInstaller --noconfirm --clean (Join-Path $PSScriptRoot 'malguard_backend.spec')
    }
    $backendExe = Join-Path $Dist 'backend\MalGuardBackend.exe'
    if (-not (Test-Path $backendExe)) { throw "Missing $backendExe" }
}

if (-not $SkipDesktop) {
    Prepare-ModelResources -Destination (Join-Path $Dist 'desktop-models')
    Push-Location (Join-Path $Root 'desktop')
    try {
        Invoke-Checked 'Tauri build (NSIS)' { npx --yes '@tauri-apps/cli@2' build }
    } finally { Pop-Location }

    $nsis = Get-ChildItem (Join-Path $Root 'desktop\target\release\bundle\nsis') -Filter '*.exe' -ErrorAction SilentlyContinue |
        Sort-Object LastWriteTime -Descending | Select-Object -First 1
    if (-not $nsis) { throw 'Tauri did not produce an NSIS installer.' }
    $desktopOut = Join-Path $Dist 'desktop'
    New-Item -ItemType Directory -Force -Path $desktopOut | Out-Null
    Copy-Item $nsis.FullName (Join-Path $desktopOut 'MalGuard-Setup.exe') -Force
    Write-Host "==> Installer: $(Join-Path $desktopOut 'MalGuard-Setup.exe')"
}

$manifestPath = Join-Path $Dist 'desktop\build-manifest.json'
New-Item -ItemType Directory -Force -Path (Split-Path -Parent $manifestPath) | Out-Null
$files = @()
foreach ($relative in @('desktop\MalGuard-Setup.exe', 'backend\MalGuardBackend.exe', 'backend\_internal\frontend\dist\index.html')) {
    $full = Join-Path $Dist $relative
    if (Test-Path $full) {
        $hash = (Get-FileHash $full -Algorithm SHA256).Hash.ToLowerInvariant()
        $files += [ordered]@{
            path = $relative.Replace('\', '/')
            bytes = (Get-Item $full).Length
            sha256 = $hash
        }
    }
}
$manifest = [ordered]@{
    product = 'MalGuard Desktop'
    built_at_utc = (Get-Date).ToUniversalTime().ToString('o')
    python = (& $VenvPython --version 2>&1)
    node = (node --version)
    rust = (rustc --version)
    files = $files
}
$manifest | ConvertTo-Json -Depth 5 | Set-Content -Path $manifestPath -Encoding UTF8
Write-Host "==> Manifest: $manifestPath"
Write-Host 'Build complete.'
