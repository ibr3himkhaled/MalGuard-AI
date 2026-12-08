[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'

$RepositoryRoot = Split-Path -Parent $PSScriptRoot
$FrontendRoot = Join-Path $RepositoryRoot 'frontend'
$PackageLock = Join-Path $FrontendRoot 'package-lock.json'

if (-not (Get-Command node -ErrorAction SilentlyContinue)) {
    throw 'Node.js is required to build the React console. Install Node.js 22.12.0 or newer, then reopen this terminal.'
}
if (-not (Get-Command npm -ErrorAction SilentlyContinue)) {
    throw 'npm was not found. Install the Node.js distribution that includes npm, then reopen this terminal.'
}
if (-not (Test-Path -LiteralPath $PackageLock -PathType Leaf)) {
    throw "Frontend lockfile is missing: $PackageLock"
}

$nodeVersion = (& node --version).Trim()
if ($LASTEXITCODE -ne 0 -or $nodeVersion -notmatch '^v?(?<major>\d+)\.(?<minor>\d+)') {
    throw "Could not read the Node.js version. Reported value: $nodeVersion"
}
$nodeMajor = [int]$Matches['major']
$nodeMinor = [int]$Matches['minor']
if ($nodeMajor -lt 22 -or ($nodeMajor -eq 22 -and $nodeMinor -lt 12)) {
    throw "Node.js 22.12.0 or newer is required by the frontend. Found $nodeVersion"
}

Push-Location $FrontendRoot
try {
    # Install only when either package manifest changes or the local Vite
    # install is absent. This avoids a network install on every GUI launch
    # while keeping npm ci reproducible after dependency updates.
    $packageHash = (Get-FileHash -LiteralPath 'package.json' -Algorithm SHA256).Hash
    $lockHash = (Get-FileHash -LiteralPath 'package-lock.json' -Algorithm SHA256).Hash
    $dependencyFingerprint = $packageHash + ':' + $lockHash
    $dependencyStamp = Join-Path 'node_modules' '.malguard-package-fingerprint.sha256'
    $viteEntrypoint = Join-Path 'node_modules' 'vite\bin\vite.js'
    $installedLockHash = ''

    if (Test-Path -LiteralPath $dependencyStamp -PathType Leaf) {
        $installedLockHash = (Get-Content -LiteralPath $dependencyStamp -Raw).Trim()
    }

    if ($installedLockHash -ne $dependencyFingerprint -or -not (Test-Path -LiteralPath $viteEntrypoint -PathType Leaf)) {
        Write-Host 'Installing frontend dependencies from package-lock.json (npm ci)...'
        & npm ci --no-audit --no-fund
        if ($LASTEXITCODE -ne 0) {
            throw "npm ci failed with exit code $LASTEXITCODE"
        }
        Set-Content -LiteralPath $dependencyStamp -Value $dependencyFingerprint -NoNewline -Encoding Ascii
    }

    Write-Host 'Building the React console...'
    & npm run build
    if ($LASTEXITCODE -ne 0) {
        throw "npm run build failed with exit code $LASTEXITCODE"
    }

    if (-not (Test-Path -LiteralPath 'dist\index.html' -PathType Leaf)) {
        throw 'The React build completed without producing frontend\dist\index.html.'
    }

    Write-Host 'React console build is ready at frontend\dist.'
}
finally {
    Pop-Location
}
