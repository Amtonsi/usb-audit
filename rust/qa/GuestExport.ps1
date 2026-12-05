$ErrorActionPreference='Stop'
$data=Join-Path $env:ProgramFiles 'USB-Audit-Rust\Data'
$exe=Join-Path $env:ProgramFiles 'USB-Audit-Rust\usb-audit.exe'
$marker=(Get-Content C:\UsbAuditQA\physical.json -Raw -Encoding UTF8 | ConvertFrom-Json).marker
$out=Join-Path 'C:\UsbAuditQA' ('snapshot-'+[guid]::NewGuid().ToString('N')+'.jsonl')
Stop-Service UsbAuditRust
try {
    & $exe export $data $out
    if($LASTEXITCODE){throw 'export failed'}
    $rows=@(Get-Content $out -Encoding UTF8 | Where-Object { $_.Trim() } | ForEach-Object { $_ | ConvertFrom-Json })
    $files=@($rows | Where-Object { $_.path -like ('*\'+$marker) })
    $windows=@($files | Where-Object windowsEvent | ForEach-Object { $_.windowsEvent.recordId })
    $refValid=$true
    foreach($n in $windows){if(!(Get-WinEvent -LogName Security -FilterXPath "*[System[EventRecordID=$n]]" -MaxEvents 1)){$refValid=$false}}
    $linked=@($rows | Where-Object {$_.type -eq 'connect' -and $_.session -in $files.session})
    $summary=[ordered]@{ file=$marker;totalRows=$rows.Count;attachedSessions=$linked.Count;
        pnpIdPresent=[bool]($linked.deviceId);physicalSerialPresent=[bool]($linked.serial);vid=$linked.vid;pid=$linked.pid
        actions=@($files | Select-Object action,change,accessMask,source,recordId,account,process)
        duplicates=@($windows | Group-Object | Where-Object Count -gt 1).Count
        referencedEvents=$windows.Count;referencesVerified=$refValid;gaps=@($rows | Where-Object kind -like '*Gap' | Select-Object kind,message)
        inventoryErrors=@($rows | Where-Object kind -eq inventoryGap).Count }
    $summary | ConvertTo-Json -Depth 5 | Set-Content C:\UsbAuditQA\evidence.json -Encoding UTF8
} finally {Start-Service UsbAuditRust}
