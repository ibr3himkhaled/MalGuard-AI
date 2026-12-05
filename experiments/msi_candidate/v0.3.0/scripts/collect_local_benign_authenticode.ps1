$ErrorActionPreference = 'Stop'
$inventory = 'D:\MalGuard\experiments\msi_candidate\v0.3.0\datasets\local_benign_inventory.jsonl'
$output = 'D:\MalGuard\experiments\msi_candidate\v0.3.0\datasets\local_benign_authenticode.jsonl'
if (Test-Path $output) { Remove-Item $output }
$count = 0
Get-Content -LiteralPath $inventory -Encoding UTF8 | ForEach-Object {
    if ([string]::IsNullOrWhiteSpace($_)) { return }
    $row = $_ | ConvertFrom-Json
    if (-not $row.path) { return }
    $count++
    try {
        $sig = Get-AuthenticodeSignature -LiteralPath $row.path -ErrorAction Stop
        $record = [ordered]@{
            path = $row.path
            sha256 = $row.sha256
            status = [string]$sig.Status
            status_message = [string]$sig.StatusMessage
            signer_subject = if ($sig.SignerCertificate) { [string]$sig.SignerCertificate.Subject } else { $null }
            signer_thumbprint = if ($sig.SignerCertificate) { [string]$sig.SignerCertificate.Thumbprint } else { $null }
            signer_not_before = if ($sig.SignerCertificate) { [string]$sig.SignerCertificate.NotBefore } else { $null }
            signer_not_after = if ($sig.SignerCertificate) { [string]$sig.SignerCertificate.NotAfter } else { $null }
            time_stamper_subject = if ($sig.TimeStamperCertificate) { [string]$sig.TimeStamperCertificate.Subject } else { $null }
        }
        $record | ConvertTo-Json -Compress | Add-Content -LiteralPath $output -Encoding UTF8
    } catch {
        $record = [ordered]@{
            path = $row.path
            sha256 = $row.sha256
            status = 'Error'
            status_message = [string]$_.Exception.Message
            signer_subject = $null
            signer_thumbprint = $null
            signer_not_before = $null
            signer_not_after = $null
            time_stamper_subject = $null
        }
        $record | ConvertTo-Json -Compress | Add-Content -LiteralPath $output -Encoding UTF8
    }
    if ($count % 50 -eq 0) { Write-Host "checked $count" }
}
Write-Host "wrote $count records to $output"
