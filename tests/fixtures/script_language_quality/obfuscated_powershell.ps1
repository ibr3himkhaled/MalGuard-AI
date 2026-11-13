# Obfuscated PowerShell - backtick escaping and encoded command
$e = "DISGUISED"
$cmd = "res`t`a`r`t -s`e`r`v`i`c`e W`i`n`m`g`m`t"
IEX $cmd
$b = [Convert]::FromBase64String('d2hhdGV2ZXIgdGhpcyBpcyBhbiBvYmZ1c2NhdGVkIHBheWxvYWQ=')
