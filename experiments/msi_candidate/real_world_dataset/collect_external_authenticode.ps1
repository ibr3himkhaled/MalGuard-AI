$ErrorActionPreference = 'Stop'
$base = 'D:\MalGuard_Datasets\MSI_Research'
$out = 'D:\MalGuard\experiments\msi_candidate\real_world_dataset\external_authenticode.json'
$dirs = @(
    @{ Tier = 'high'; Path = Join-Path $base 'external_matanbuchus' },
    @{ Tier = 'high'; Path = Join-Path $base 'external_fake7zip' }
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
            }
        }
        catch {
            [pscustomobject]@{
                tier           = $entry.Tier
                file_name      = $file.Name
                sha256         = $null
                file_size      = $file.Length
                status         = 'Error'
                status_message = [string]$_.Exception.Message
                signer_subject = $null
            }
        }
    }
}

$json = $records | ConvertTo-Json -Depth 4
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
[System.IO.File]::WriteAllText($out, $json, $utf8NoBom)
Write-Output ("Wrote {0} records to {1}" -f @($records).Count, $out)
