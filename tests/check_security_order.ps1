# Проверяем очередь Security на двух событиях, записанных с разным порядком времени и номера.

$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
$src=(Resolve-Path (Join-Path $PSScriptRoot '..\src')).Path
$code=[IO.File]::ReadAllText((Join-Path $src 'Collector.ps1'))
$code=$code.Substring(0,$code.IndexOf('$instanceFile=Join-Path')).Replace('$PSScriptRoot',("'"+$src.Replace("'","''")+"'"))
. ([scriptblock]::Create($code))
$script:pending=[Collections.Generic.List[object]]::new()
$script:lastNotice=@{}
$at=[datetime]::UtcNow

function New-TestRecord([long]$Id,[datetime]$Date,[string]$Path,[string]$Mask='0x2',[int]$Task=12812) {
    $fields="<Event><EventData><Data Name='ObjectName'>$Path</Data><Data Name='AccessMask'>$Mask</Data><Data Name='ObjectType'>File</Data><Data Name='ProcessId'>0x987</Data><Data Name='ProcessName'>explorer.exe</Data><Data Name='SubjectUserSid'>S-1-5-21-1-2-3-1000</Data><Data Name='SubjectLogonId'>0x52</Data></EventData></Event>"
    $record=[pscustomobject]@{RecordId=$Id;TimeCreated=$Date;Id=4663;Task=$Task;Keywords=0L;xml=$fields}
    $record | Add-Member ScriptMethod ToXml { $this.xml }
    $record | Add-Member ScriptMethod Dispose {}
    $record
}
function Get-LogAnchor([string]$XPath,[bool]$Reverse) {
    $rows=$script:feed
    if ($XPath -match "SystemTime <= '([^']+)'") {
        $bound=Get-Instant $Matches[1]
        $rows=@($rows | Where-Object { $_.TimeCreated -le $bound })
    } elseif ($XPath -match "SystemTime >= '([^']+)'") {
        $bound=Get-Instant $Matches[1]
        $rows=@($rows | Where-Object { $_.TimeCreated -ge $bound })
    } elseif ($XPath -match 'EventRecordID < (\d+)') {
        $id=[long]$Matches[1]
        $rows=@($rows | Where-Object RecordId -lt $id)
    } elseif ($XPath -match 'EventRecordID=(\d+)') {
        $id=[long]$Matches[1]
        $rows=@($rows | Where-Object RecordId -eq $id)
    }
    if ($rows.Count) {
        $row=if ($Reverse) { $rows[-1] } else { $rows[0] }
        [pscustomobject]@{id=$row.RecordId;time=(Get-UtcText $row.TimeCreated)}
    }
}
function New-SecurityReader([string]$XPath,[bool]$Reverse) {
    if ($XPath -notmatch 'EventRecordID > (\d+).*EventRecordID <= (\d+)') {throw "Unexpected query: $XPath"}
    $first=[long]$Matches[1]; $last=[long]$Matches[2]
    $queue=[Collections.Generic.Queue[object]]::new()
    foreach ($r in $script:feed) { if ($r.RecordId -gt $first -and $r.RecordId -le $last) { $queue.Enqueue($r) }}
    $reader=[pscustomobject]@{queue=$queue}
    $reader | Add-Member ScriptMethod ReadEvent { if ($this.queue.Count) {$this.queue.Dequeue()} }
    $reader | Add-Member ScriptMethod Dispose {}
    $reader
}
function Check-Order([bool]$OutOfOrder,[long]$InitialCursor=0L) {
    $script:pending.Clear()
    $state=[pscustomobject]@{version=1;cursor=$InitialCursor;cursorTime=$null;baselineSince=Get-UtcText $at;logEpoch='test';sessions=@()}
    Initialize-TransferQueue
    $future=New-TestRecord 10 ($at.AddSeconds(5)) 'F:\future.txt'
    $earlier=New-TestRecord 11 ($at.AddSeconds(-1)) 'C:\earlier.txt'
    $script:feed=if ($OutOfOrder) {@($future,$earlier)} else {@($future)}
    Import-SecurityEvents $at
    if ($OutOfOrder) {
        if (@($state.deferredSecurity).Count -ne 1 -or $state.deferredSecurity[0].RecordId -ne 10) {
            throw 'Событие за границей времени не было отложено.'
        }
        $state=$state | ConvertTo-Json -Depth 14 | ConvertFrom-Json
        Initialize-TransferQueue
    }
    $cursorBeforeMount=$state.cursor
    $state.sessions=@([pscustomobject]@{session='fixture';start=Get-UtcText $at.AddSeconds(4);lastSeen=Get-UtcText $at.AddSeconds(9)
       end=$null;deviceId='USBSTOR\Disk&Ven_QA\42';serial='42';model='Fixture';volumes=@();bindings=@(
          [pscustomobject]@{path='F:';start=Get-UtcText $at.AddSeconds(4);end=$null})})
    Import-SecurityEvents ($at.AddSeconds(10))
    $files=@($script:pending | Where-Object type -eq file)
    if ($OutOfOrder -and ($files.Count -ne 1 -or $files[0].recordId -ne 10 -or $cursorBeforeMount -ne 11 -or $state.deferredSecurity.Count)) {
        throw 'Не восстановлена запись с более поздней отметкой времени'
    }
    if (!$OutOfOrder -and ($files.Count -ne 1 -or $files[0].recordId -ne 10)) {throw 'Normal-order control failed'}
    [pscustomobject]@{outOfOrder=$OutOfOrder;initialCursor=$InitialCursor;cursorBeforeMount=$cursorBeforeMount;record10Reported=($files.Count -eq 1)}
}
Check-Order $true
Check-Order $true -InitialCursor -1
Check-Order $false

# Пара ETW подтверждает перенос даже при отсутствии новых записей Security.
$state=[pscustomobject]@{version=1;cursor=-1L;cursorTime=$null;baselineSince=Get-UtcText $at;logEpoch='test'
    sessions=@([pscustomobject]@{session='quiet';start=Get-UtcText $at;end=$null
        deviceId='USBSTOR\Disk&Ven_QA\73';serial='73';model='Fixture';volumes=@();bindings=@(
            [pscustomobject]@{path='F:';start=Get-UtcText $at;end=$null})})}
Initialize-TransferQueue
$script:pending.Clear()
$script:feed=@(New-TestRecord 3 ($at.AddSeconds(-1)) 'C:\prior.txt')
$script:localAliases=@('C:')
$script:localRoots=@{'C:'='C:'}
Add-KernelTransfer ([pscustomobject]@{
    SourceNt='C:\source\target.txt';DestinationNt='F:\target.txt';ProcessId=42
    ReadTicks=$at.AddSeconds(1).Ticks;WriteTicks=$at.AddSeconds(2).Ticks
})
if ($script:transferEvents.Count -ne 1) { throw 'Фикстура не создала пару чтения и записи ETW.' }
Import-SecurityEvents ($at.AddSeconds(20))
$transfers=@($script:pending | Where-Object type -eq 'transfer')
if ($transfers.Count -ne 1 -or $transfers[0].session -ne 'quiet') {
    throw 'Подтверждённый перенос ETW потерян при пустом журнале Security.'
}

function Check-PageBoundary {
    $state=[pscustomobject]@{version=1;cursor=0L;cursorTime=$null;baselineSince=Get-UtcText $at;logEpoch='test-pages';sessions=$state.sessions}
    Initialize-TransferQueue
    $script:pending.Clear()
    $script:transferFolders=@([pscustomobject]@{dos='C:\Drop';nt='\Device\FixtureFixed\Drop'})
    $script:feed=@(
        New-TestRecord 1 ($at.AddSeconds(2)) 'C:\Drop\page.txt' '0x2' 12800
        for ($id=2;$id -le 256;$id++) { New-TestRecord $id ($at.AddSeconds(19)) 'F:\' '0x80' }
        New-TestRecord 257 ($at.AddSeconds(1)) 'F:\page.txt' '0x1'
    )
    Import-SecurityEvents ($at.AddSeconds(20))
    if ($state.cursor -ne 256) { throw 'Фикстура не остановилась на первой странице Security.' }
    $state=$state | ConvertTo-Json -Depth 14 | ConvertFrom-Json
    Initialize-TransferQueue
    Import-SecurityEvents ($at.AddSeconds(20))
    $rows=@($script:pending | Where-Object type -eq 'transfer')
    if ($rows.Count -ne 1 -or $rows[0].sourceRecordId -ne 257 -or $rows[0].destinationRecordId -ne 1) {
        throw 'Чтение с меньшей отметкой времени на следующей странице потеряно при сопоставлении.'
    }
}

function Check-SecurityReset {
    $state=[pscustomobject]@{version=1;cursor=98L;cursorTime=Get-UtcText $at;baselineSince=Get-UtcText $at;logEpoch='before-reset';sessions=$state.sessions}
    Initialize-TransferQueue
    $script:pending.Clear()
    $script:localAliases=@('C:')
    $script:localRoots=@{'C:'='C:'}
    Add-KernelTransfer ([pscustomobject]@{
        SourceNt='C:\source\keep.txt';DestinationNt='F:\keep.txt';ProcessId=42
        ReadTicks=$at.AddSeconds(12).Ticks;WriteTicks=$at.AddSeconds(13).Ticks;SecurityWriteId=0L;HasKernelWrite=$true
    })
    Add-KernelTransfer ([pscustomobject]@{
        SourceNt='C:\source\old-only.txt';DestinationNt='F:\old-only.txt';ProcessId=0x987
        ReadTicks=$at.AddSeconds(12).Ticks;WriteTicks=$at.AddSeconds(13).Ticks;SecurityWriteId=1L;HasKernelWrite=$false
    })
    if ($script:transferEvents.Count -ne 2) { throw 'Не созданы пары ETW для проверки смены журнала.' }
    $script:resetCalls=0
    $script:kernelObserver=[pscustomobject]@{}
    $script:kernelObserver | Add-Member ScriptMethod ResetAuditedWrites { $script:resetCalls++ }
    # Новый журнал содержит запись с тем же номером, который использовала старая гибридная пара.
    $script:feed=@(New-TestRecord 1 ($at.AddSeconds(14)) 'F:\old-only.txt')
    Import-SecurityEvents ($at.AddSeconds(16))
    if ($state.logEpoch -eq 'before-reset' -or $script:resetCalls -ne 1) {
        throw 'Смена журнала должна снять старые ссылки и в очереди ядра.'
    }
    if (@($script:transferEvents | Where-Object kind -eq 'kernel').Count -ne 1 -or
        @($script:transferEvents | Where-Object auditedOnly).Count) {
        throw 'При смене журнала потеряна независимая пара ETW или осталась ссылка на старый Security.'
    }
    $state=$state | ConvertTo-Json -Depth 14 | ConvertFrom-Json
    Initialize-TransferQueue
    Import-SecurityEvents ($at.AddSeconds(24))
    $rows=@($script:pending | Where-Object type -eq 'transfer')
    if ($rows.Count -ne 1 -or $rows[0].source -ne 'kernelFileIO' -or $rows[0].destination -ne 'F:\keep.txt') {
        throw 'Независимый перенос ETW не появился после смены журнала Security и перезапуска.'
    }
}

function Check-TransferPressure {
    $state=[pscustomobject]@{version=1;cursor=0L;cursorTime=$null;baselineSince=Get-UtcText $at;logEpoch='pressure';sessions=$state.sessions}
    Initialize-TransferQueue
    $script:pending.Clear()
    $script:localAliases=@('C:')
    $script:localRoots=@{'C:'='C:'}
    Add-KernelTransfer ([pscustomobject]@{
        SourceNt='C:\source\kept.txt';DestinationNt='F:\kept.txt';ProcessId=42
        ReadTicks=$at.AddSeconds(2).Ticks;WriteTicks=$at.AddSeconds(3).Ticks;HasKernelWrite=$true
    })
    $fields=@{ProcessId='0x987';ProcessName='explorer.exe';SubjectUserSid='S-1-5-21-1-2-3-1000';SubjectLogonId='0x52'}
    for ($i=1;$i -lt 1024;$i++) {
        Add-TransferObservation 'read' "C:\Noise\file-$i.txt" $fields $null ($at.AddSeconds(9)) $i -ToUsb
    }
    # Это событие доставлено позже, хотя произошло раньше вытесненных чтений.
    Add-TransferObservation 'read' 'C:\Noise\late.txt' $fields $null ($at.AddSeconds(4)) 1024 -ToUsb
    if ((Get-Instant $state.transferGapUntil) -lt $at.AddSeconds(17)) {
        throw 'Граница потерь занижена при поздней доставке события, переполнившего очередь.'
    }
    if ($script:transferEvents.Count -gt 1024) { throw 'Очередь превысила установленный предел.' }
    Add-TransferObservation 'read' 'C:\source\uncertain.txt' $fields $null ($at.AddSeconds(8)) 1025 -ToUsb
    Add-TransferObservation 'write' 'F:\uncertain.txt' $fields $state.sessions[0] ($at.AddSeconds(9)) 1026 -ToUsb
    Complete-TransferObservations ($at.AddSeconds(24))
    $rows=@($script:pending | Where-Object type -eq 'transfer')
    if ($rows.Count -ne 1 -or $rows[0].source -ne 'kernelFileIO' -or $rows[0].destination -ne 'F:\kept.txt') {
        throw 'После переполнения ожидается только один независимый перенос ETW.'
    }
}

$failures=@(foreach ($case in 'Check-PageBoundary','Check-SecurityReset','Check-TransferPressure') {
    try { & $case } catch { $_.Exception.Message }
})
if ($failures.Count) { throw ($failures -join [Environment]::NewLine) }
Write-Output 'Проверены границы страниц Security, смена журнала, восстановление и переполнение очереди.'
