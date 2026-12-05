$ErrorActionPreference='Stop'
$stage='C:\UsbAuditQA'
$env:ProgramData=Join-Path $stage 'baseline-data'
$base=Join-Path $env:ProgramData 'LocalUsbAudit'
foreach ($part in 'Data\Active','Data\Archive','State') { [void][IO.Directory]::CreateDirectory((Join-Path $base $part)) }
foreach ($part in 'Data\Active\events.jsonl','State\journal.lock','Data\collector.health') {
    $p=Join-Path $base $part
    if (!(Test-Path -LiteralPath $p)) { [IO.File]::WriteAllText($p,'') }
}
$source=Join-Path $stage 'baseline-source'
if (!(Test-Path $source)) { Expand-Archive (Join-Path $stage 'baseline.zip') $source }
$PID | Set-Content (Join-Path $stage 'baseline.pid')
& (Join-Path $source 'Collector.ps1')
