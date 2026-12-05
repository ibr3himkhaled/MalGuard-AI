$ErrorActionPreference = 'Stop'
$dir = 'D:\MalGuard_Datasets\MSI_Research\benign'
$out = 'D:\MalGuard\experiments\msi_candidate\real_world_dataset\benign_authenticode.json'

$records = Get-ChildItem -LiteralPath $dir -Filter *.msi -File | ForEach-Object {
    $file = $_
    try {
        $sig = Get-AuthenticodeSignature -LiteralPath $file.FullName
        $hash = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash.ToLower()
        [pscustomobject]@{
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
            file_name = $file.Name
            sha256    = $null
            error     = $_.Exception.Message
        }
    }
}

$json = $records | ConvertTo-Json -Depth 4
[System.IO.File]::WriteAllText($out, $json, (New-Object System.Text.UTF8Encoding($false)))
Write-Output "Wrote $($records.Count) Authenticode records to $out"
