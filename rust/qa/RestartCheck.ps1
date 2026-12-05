$ErrorActionPreference='Stop'
$exe=Join-Path $env:ProgramFiles 'USB-Audit-Rust\usb-audit.exe'
$data=Join-Path $env:ProgramFiles 'USB-Audit-Rust\Data'
$marker=(Get-Content 'C:\UsbAuditQA\copy-both.json' -Raw -Encoding UTF8|ConvertFrom-Json).file
function Read-Ids {
    Stop-Service UsbAuditRust
    try {
        $file=Join-Path C:\UsbAuditQA ('restart-'+[guid]::NewGuid().ToString('N')+'.jsonl')
        & $exe export $data $file | Out-Null
        if ($LASTEXITCODE) {throw 'Export failed'}
        Get-Content $file -Encoding UTF8 | ForEach-Object {$_ | ConvertFrom-Json} |
            Where-Object { $_.type -eq 'file' -and $_.windowsEvent.recordId -and $_.path -like ('*\'+$marker)} |
            ForEach-Object { [long]$_.windowsEvent.recordId }
    } finally {Start-Service UsbAuditRust}
}
$before=@(Read-Ids | Sort-Object)
Start-Sleep -Seconds 10
$after=@(Read-Ids | Sort-Object)
$result=[ordered]@{marker=$marker;before=$before;after=$after;duplicates=@($after|Group-Object|Where-Object Count -gt 1).Count;
    equal=(($before -join ',') -ceq ($after -join ','));exeSHA256=(Get-FileHash $exe).Hash}
$result | ConvertTo-Json | Set-Content 'C:\UsbAuditQA\restart.json' -Encoding UTF8
if (!$before.Count -or !$result.equal -or $result.duplicates) {throw 'Restart check failed'}
