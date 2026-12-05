$ErrorActionPreference = 'Stop'
$base = 'D:\MalGuard_Datasets\MSI_Research'
$out = 'D:\MalGuard\experiments\msi_candidate\real_world_dataset\malicious_authenticode.json'
$dirs = @(
    @{ Tier = 'high'; Path = Join-Path $base 'malicious_high_confidence' },
    @{ Tier = 'medium'; Path = Join-Path $base 'malicious_medium_confidence' },
    @{ Tier = 'uncertain'; Path = Join-Path $base 'uncertain' }
)

$records = foreach ($entry in $dirs) {
    if (-not (Test-Path -LiteralPath $entry.Path)) { continue }
    Get-ChildItem -LiteralPath $entry.Path -Filter *.msi -File | ForEach-Object {
        $file = $_
        try {
            $sig = Get-AuthenticodeSignature -LiteralPath $file.FullName
            $hash = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash.ToLower()
            [pscustomobject]@{
                tier           = $entry.Tier
                file_name      = $file.Name
                sha256         = $hash
                file_size      = $file.Length
                status         = [string]$sig.Status
                status_message = [string]$sig.StatusMessage
                signer_subject = if ($sig.SignerCertificate) { [string]$sig.SignerCertificate.Subject } else { $null }
                signer_issuer  = if ($sig.SignerCertificate) { [string]$sig.SignerCertificate.Issuer } else { $null }
                thumbprint     = if ($sig.SignerCertificate) { [string]$sig.SignerCertificate.Thumbprint } else { $null }
            }
        } catch {
            [pscustomobject]@{
                tier      = $entry.Tier
                file_name = $file.Name
                sha256    = $null
                error     = $_.Exception.Message
            }
        }
    }
}

$json = $records | ConvertTo-Json -Depth 4
[System.IO.File]::WriteAllText($out, $json, (New-Object System.Text.UTF8Encoding($false)))
Write-Output "Wrote $($records.Count) malicious Authenticode records to $out"
