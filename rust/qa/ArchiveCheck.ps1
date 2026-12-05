$ErrorActionPreference='Stop'
$root=Join-Path $env:ProgramFiles 'USB-Audit-Rust\Data'
$exe=Join-Path $env:ProgramFiles 'USB-Audit-Rust\usb-audit.exe'
Stop-Service UsbAuditRust
try { & $exe archive $root; if($LASTEXITCODE){throw 'archive failed'} } finally {Start-Service UsbAuditRust}
$file=Get-ChildItem (Join-Path $root 'Archive') -Filter 'usb-*.jsonl' | Sort-Object LastWriteTimeUtc -Descending | Select-Object -First 1
if(!$file){throw 'Missing archive'}
$initial=(Get-FileHash $file.FullName).Hash
$job='UsbAuditRust-QA-'+[guid]::NewGuid().ToString('N')
$cmd='/d /c (echo QA>>"'+$file.FullName+'") & del /q "'+$file.FullName+'"'
$svc=[Security.Principal.SecurityIdentifier]::new('S-1-5-19').Translate([Security.Principal.NTAccount]).Value
try {
    $action=New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\cmd.exe" -Argument $cmd
    $principal=New-ScheduledTaskPrincipal -UserId $svc -LogonType ServiceAccount
    Register-ScheduledTask -TaskName $job -Action $action -Principal $principal | Out-Null
    Start-ScheduledTask $job
    Start-Sleep -Seconds 12
} finally {Unregister-ScheduledTask $job -Confirm:$false -ErrorAction SilentlyContinue}
$unchanged=((Test-Path $file.FullName) -and ((Get-FileHash $file.FullName).Hash -eq $initial))
Stop-Service UsbAuditRust
try {
    $out=Join-Path C:\UsbAuditQA ('archive-check-'+[guid]::NewGuid().ToString('N')+'.jsonl')
    & $exe export $root $out
    if($LASTEXITCODE){throw 'export failed'}
    $rows=@(Get-Content $out -Encoding UTF8 | ForEach-Object {$_ | ConvertFrom-Json} |
        Where-Object { $_.type -eq 'archiveAudit' -and $_.archive -eq $file.Name -and $_.actorSid -eq 'S-1-5-19' })
    [ordered]@{archiveUnchanged=$unchanged;records=@($rows | Select-Object eventId,recordId,accessMask,result);attemptsObserved=$rows.Count} |
        ConvertTo-Json -Depth 5 | Set-Content C:\UsbAuditQA\archive-check.json -Encoding UTF8
} finally {Start-Service UsbAuditRust}
