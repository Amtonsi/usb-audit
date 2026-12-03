#requires -version 5.1
#requires -RunAsAdministrator
$ErrorActionPreference='Stop'
$src=(Resolve-Path (Join-Path $PSScriptRoot '..\src')).Path
$code=[IO.File]::ReadAllText((Join-Path $src 'Collector.ps1'))
$code=$code.Substring(0,$code.IndexOf('$instanceFile=Join-Path')).Replace('$PSScriptRoot',("'"+$src.Replace("'","''")+"'"))
. ([scriptblock]::Create($code))
# Отдельный классический журнал нужен для проверки EventLogReader, курсора и повторного запуска.
$log='UQ'+[guid]::NewGuid().ToString('N').Substring(0,6)
$source='UsbAuditTest-'+[guid]::NewGuid().ToString('N')
$rule=@{channel=$log;provider=$source;eventId=42;deviceField=0}
$script:denialRules=@($rule)
$script:pending=New-Object 'Collections.Generic.List[object]'
$script:lastNotice=@{}
$state=[pscustomobject]@{sessions=@();baselineSince=Get-UtcText ([datetime]::UtcNow.AddSeconds(-2));denialPositions=[pscustomobject]@{}}
$created=$false
try {
    New-EventLog -LogName $log -Source $source
    $created=$true
    $disk='USBSTOR\Disk&Ven_Test&Prod_Fixture\UQ1&0'
    $state.sessions=@([pscustomobject]@{deviceId=$disk;session='UQ1';serial='X';model='QA';start=$state.baselineSince;lastSeen=Get-UtcText ([datetime]::UtcNow.AddMinutes(2));end=$null})
    Write-EventLog -LogName $log -Source $source -EventId 41 -EntryType Information -Message $disk
    foreach ($i in 1..257) { Write-EventLog -LogName $log -Source $source -EventId 42 -EntryType Warning -Message $disk }
    Read-DenialSources
    if ($script:pending.Count -ne 256) { throw ('Первый пакет: '+$script:pending.Count+' '+($script:pending | Where-Object type -eq status).message) }
    $state=($state | ConvertTo-Json -Depth 6 | ConvertFrom-Json)
    Read-DenialSources
    Read-DenialSources
    if ($script:pending.Count -ne 257 -or @($script:pending.evidenceKey | Sort-Object -Unique).Count -ne 257) { throw 'Потеря или повтор записи после восстановления курсора' }
    Clear-EventLog -LogName $log
    Write-EventLog -LogName $log -Source $source -EventId 42 -EntryType Warning -Message $disk
    Read-DenialSources
    if (@($script:pending | Where-Object type -eq deviceDenied).Count -ne 258) { throw 'Пропущен отказ после очистки журнала' }
} finally {
    if ($created) { Remove-EventLog -LogName $log }
}
'Passed: real Event Log, provider and ID filtering, two batches, checkpoint restart and log reset.'
