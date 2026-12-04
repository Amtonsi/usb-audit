# Проверяем рабочие функции чтения Security и сопоставления на изолированных файлах.
[CmdletBinding()]
param([switch]$ToUsbOnly)
$ErrorActionPreference='Stop'
if (!$ToUsbOnly) {
    & (Join-Path $PSHOME 'powershell.exe') -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $PSCommandPath -ToUsbOnly
    if ($LASTEXITCODE -ne 0) { throw 'Проверка переноса с компьютера на USB завершилась с ошибкой.' }
}
$src=(Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..\src')).Path
$body=[IO.File]::ReadAllText((Join-Path $src 'Collector.ps1'))
$body=$body.Substring(0,$body.IndexOf('$instanceFile=Join-Path',[StringComparison]::Ordinal))
. ([scriptblock]::Create($body.Replace('$PSScriptRoot',("'"+$src.Replace("'","''")+"'"))))
$scratch=[IO.Directory]::CreateDirectory((Join-Path ([IO.Path]::GetTempPath()) ('usb-transfer-'+[guid]::NewGuid()))).FullName
$origin=[IO.Directory]::CreateDirectory((Join-Path $scratch 'source')).FullName
$target=[IO.Directory]::CreateDirectory((Join-Path $scratch 'target')).FullName
$instant=[datetime]::UtcNow.AddSeconds(-15)
$sourceFile=Join-Path $origin 'sample.txt'
$targetFile=Join-Path $target 'sample.txt'
$content=[Text.Encoding]::UTF8.GetBytes('Контрольная строка для сверки двух файлов.')
$script:transferFolders=@([pscustomobject]@{dos=$target;nt='\Device\UnitTarget\out'})
$driveLetter=$origin.Substring(0,2)
$volumeGuid=[UsbAuditNative]::VolumeName($driveLetter+'\')
if (!$volumeGuid) {throw 'Fixture requires a local volume GUID'}
$usb=[pscustomobject]@{session='session-42';deviceId='USBSTOR\UNIT';serial='TEST';model='USB unit'
    firstAbsent=$null;removalSignal=$null;start=Get-UtcText $instant.AddMinutes(-2);end=$null;
    bindings=@([pscustomobject]@{path=$origin;start=Get-UtcText $instant.AddMinutes(-2);end=$null});
    volumes=@([pscustomobject]@{letter=$driveLetter;paths=@(($driveLetter+'\'),$volumeGuid)})}
function Reset-Case {
    $script:state=[pscustomobject]@{sessions=@($usb);logEpoch='test-epoch';cursor=0L;cursorTime=$null}
    $script:pending=[Collections.Generic.List[object]]::new()
    $script:lastNotice=@{}
    $script:records=[Collections.Generic.Queue[object]]::new()
    $script:lastId=0L
    Initialize-TransferQueue
}
function Add-FixtureRecord([string]$Path,[int]$Task,[int]$Mask,[int]$Seconds,[string]$ProcessId='0x987',[string]$Login='0x1234',[int]$EventId=4663,[long]$Keywords=0) {
    $script:lastId++
    $fields=[ordered]@{ObjectName=$Path;AccessMask=('0x{0:x}' -f $Mask);ProcessName='C:\Windows\explorer.exe';ProcessId=$ProcessId;
        SubjectUserSid='S-1-5-21-123-456-789-1001';SubjectLogonId=$Login;SubjectUserName='operator';SubjectDomainName='TEST';ObjectType='File'}
    $part=foreach ($pair in $fields.GetEnumerator()) {
        '<Data Name="'+$pair.Key+'">'+[Security.SecurityElement]::Escape([string]$pair.Value)+'</Data>'
    }
    $item=[pscustomobject]@{RecordId=$script:lastId;Id=$EventId;Task=$Task;Keywords=$Keywords;TimeCreated=$instant.AddSeconds($Seconds);
        xml=('<Event><EventData>'+($part -join '')+'</EventData></Event>')}
    $item | Add-Member ScriptMethod ToXml { return $this.xml }
    $item | Add-Member ScriptMethod Dispose {}
    $script:records.Enqueue($item)
}
function New-SecurityReader($XPath,$Reverse) {
    if ($XPath -notmatch '12800' -or $XPath -notmatch '12812') { throw 'Missing audit task in Windows query' }
    $r=[pscustomobject]@{}
    $r | Add-Member ScriptMethod ReadEvent {if ($script:records.Count) {return $script:records.Dequeue()}}
    $r | Add-Member ScriptMethod Dispose {}
    return $r
}
function Get-LogAnchor($XPath,$Reverse) {
    if ($XPath -match '^\*\[System\[EventRecordID=') {return [pscustomobject]@{id=$state.cursor;time=$state.cursorTime}}
    [pscustomobject]@{id=$script:lastId;time=Get-UtcText $instant.AddSeconds(5)}
}
function Assert-Transfers([int]$Count,[string]$Evidence) {
    $rows=@($script:pending | Where-Object type -eq 'transfer')
    if ($rows.Count -ne $Count) {throw "Expected $Count transfer(s), observed $($rows.Count)"}
    if ($Count -and ($rows[0].evidence -ne $Evidence -or $rows[0].destination -ne $targetFile -or
            $rows[0].path -ne $sourceFile -or $rows[0].session -ne 'session-42')) {throw "Unexpected transfer: $($rows[0] | ConvertTo-Json -Compress)"}
}
try {
    [IO.File]::WriteAllBytes($sourceFile,$content)
    [IO.File]::Copy($sourceFile,$targetFile)
    if ($ToUsbOnly) {
        # Фикстура помечает origin как том USB, а target как выбранную папку компьютера.
        function Get-ToUsb($Expected) {
            $all=@($script:pending | Where-Object type -eq 'transfer')
            if (!$Expected) { if ($all.Count) { throw 'Ложный перенос на USB' }; return }
            if ($all.Count -ne 1 -or $all[0].direction -ne 'toUsb' -or $all[0].evidence -ne $Expected -or
                $all[0].localPath -ne $targetFile -or $all[0].destination -ne $sourceFile -or $all[0].session -ne $usb.session) {
                throw "Неверная запись ПК → USB: $($all | ConvertTo-Json -Compress)"
            }
            return $all[0]
        }
        Reset-Case
        Add-FixtureRecord $sourceFile 12812 2 1
        Add-FixtureRecord $sourceFile 12812 4 1
        Add-FixtureRecord '\Device\UnitTarget\out\sample.txt' 12800 1 0
        Import-SecurityEvents $instant.AddSeconds(5)
        Get-ToUsb $null
        $state=$state | ConvertTo-Json -Depth 12 | ConvertFrom-Json
        Initialize-TransferQueue
        Import-SecurityEvents $instant.AddSeconds(12)
        $row=Get-ToUsb 'pairedAccess'
        if ($row.sourceRecordId -ne 3 -or $row.destinationRecordId -ne 1 -or $row.account -ne 'TEST\operator' -or
            $row.sha256) {throw 'Неверное основание пары 4663'}

        foreach ($invalid in 'different-actor','different-source','network','expired','unbound','read-after-write') {
            Reset-Case
            Add-FixtureRecord $sourceFile 12812 2 1
            switch ($invalid) {
                'different-actor' { Add-FixtureRecord $targetFile 12800 1 0 '0x888' }
                'different-source' { Add-FixtureRecord $targetFile 12800 1 0; Add-FixtureRecord (Join-Path $target 'other\sample.txt') 12800 1 0 }
                'network' { Add-FixtureRecord '\\unmonitored\share\sample.txt' 12800 1 0 }
                'expired' { Add-FixtureRecord $targetFile 12800 1 -18 }
                'unbound' { $state.sessions=@(); Add-FixtureRecord $targetFile 12800 1 0 }
                'read-after-write' { Add-FixtureRecord $targetFile 12800 1 3 }
            }
            Import-SecurityEvents $instant.AddSeconds(15)
            Get-ToUsb $null
        }
        Reset-Case
        [IO.File]::Delete($targetFile)
        Add-FixtureRecord $targetFile 12800 1 0
        Add-FixtureRecord $sourceFile 12800 2 1
        Import-SecurityEvents $instant.AddSeconds(12)
        $row=Get-ToUsb 'pairedAccess'
        if ($row.sha256) { throw 'Пропавшему исходнику присвоена контрольная сумма' }

        [IO.File]::WriteAllBytes($targetFile,$content)
        $nativeRoots=Get-LocalTransferRoots
        $nt=[UsbAuditNative]::NtName($driveLetter)
        if (!$nativeRoots.ContainsKey($nt)) {throw 'Фикстуре требуется локальный физический диск с системным именем'}
        foreach ($case in 'kernel','kernel-security','hybrid','hybrid-bad-id','security-anywhere','wrong-session') {
            Reset-Case
            [IO.File]::WriteAllBytes($sourceFile,$content)
            $script:transferFolders=@()
            $script:localRoots=$nativeRoots
            $script:localAliases=@($nativeRoots.Keys | Sort-Object Length -Descending)
            $pair=[pscustomobject]@{SourceNt=$nt+$targetFile.Substring(2);DestinationNt=$sourceFile;
                ProcessId=0x987;ReadTicks=$instant.Ticks;WriteTicks=$instant.AddSeconds(1).Ticks;HasKernelWrite=$true;SecurityWriteId=0L}
            if ($case -like 'hybrid*') {
                $pair.HasKernelWrite=$false
                $pair.SecurityWriteId=if($case -eq 'hybrid'){1L}else{7L}
                $script:seenWrite=@()
                $script:kernelObserver=[pscustomobject]@{}
                $script:kernelObserver | Add-Member ScriptMethod RecordAuditedUsbWrite {
                    param($native,$processId,$ticks,$recordId)
                    $script:seenWrite=@($native,$processId,$ticks,$recordId)
                }
                $usb.volumes[0].paths=@(($driveLetter+'\'),$volumeGuid,$nt)
            }
            if ($case -eq 'wrong-session') {$pair.ReadTicks=$instant.AddMinutes(-5).Ticks}
            if ($case -ne 'security-anywhere') {Add-KernelTransfer $pair}
            if ($case -in 'kernel-security','security-anywhere') {Add-FixtureRecord $pair.SourceNt 12800 1 0}
            if ($case -in 'kernel-security','hybrid','hybrid-bad-id','security-anywhere') {Add-FixtureRecord $sourceFile 12812 2 1}
            # ETW также работает при отсутствии записей Security.
            if ($script:lastId -gt 0) { Import-SecurityEvents $instant.AddSeconds(18) }
            else { Complete-TransferObservations $instant.AddSeconds(18) }
            switch ($case) {
                'kernel' {
                    $row=Get-ToUsb 'pairedKernelAccess'
                    if ($row.processId -ne 0x987 -or $row.account -or $row.destinationRecordId -or $row.sourceRecordId) {throw 'ETW получил вымышленную идентификацию'}
                }
                'hybrid' {
                    $row=Get-ToUsb 'pairedKernelAccess'
                    if ($row.source -cne 'kernelReadSecurityWrite' -or $row.destinationRecordId -ne 1 -or
                        $row.sourceRecordId -or $row.logEpoch -ne 'test-epoch' -or $row.account -ne 'TEST\operator' -or
                        ($script:seenWrite -join '|') -ne ((@($nt+$sourceFile.Substring(2))+@(0x987,$instant.AddSeconds(1).Ticks,1)) -join '|')) {
                        throw 'Не подтверждена передача NT-пути или привязка к точной записи 4663'
                    }
                }
                'kernel-security' {$null=Get-ToUsb 'pairedAccess'}
                'security-anywhere' {$null=Get-ToUsb 'pairedAccess'}
                default {Get-ToUsb $null}
            }
        }
        # Подтверждение команды берём из события записи с тем же PID.
        foreach ($direction in 'toUsb','fromUsb') {
            foreach ($written in $true,$false) {
                Reset-Case
                $owner=[pscustomobject]@{session=$usb.session;deviceId=$usb.deviceId;serial=$usb.serial;model=$usb.model}
                $destination=if ($direction -eq 'toUsb') { $sourceFile } else { $targetFile }
                $script:transferEvents.Add([pscustomobject]@{kind='shell';key='shell';path=$destination;ticks=$instant.Ticks
                    usbPath=$sourceFile;localPath=$targetFile;identity=$owner;direction=$direction;operation='copy';pidValue=42;fileSize=0})
                if ($written) {
                    $script:transferEvents.Add([pscustomobject]@{kind='write';key='write';path=$destination;ticks=$instant.AddSeconds(1).Ticks
                        identity=$owner;direction=$direction;pidValue=42;rid=101})
                }
                Complete-TransferObservations $instant.AddSeconds(18)
                $rows=@($script:pending | Where-Object type -in 'transfer','shellCommand')
                $kind=if ($written) {'transfer'} else {'shellCommand'}
                if ($rows.Count -ne 1 -or $rows[0].type -ne $kind -or $rows[0].direction -ne $direction -or $rows[0].sha256) {
                    throw "Неверный результат команды $direction (запись: $written)"
                }
            }
        }
        Reset-Case
        # Одна команда, один путь назначения и PID, но ETW установил другой источник.
        $identity=[pscustomobject]@{session=$usb.session;deviceId=$usb.deviceId;serial=$usb.serial;model=$usb.model}
        $script:transferEvents.Add([pscustomobject]@{kind='shell';key='shell';path=$sourceFile;ticks=$instant.Ticks
            usbPath=$sourceFile;localPath=$targetFile;identity=$identity;direction='toUsb';operation='copy';pidValue=42;fileSize=0})
        # Запись Security пришла раньше пары ETW. До конца окна нельзя
        # присвоить ей путь, указанный командой Проводника.
        $script:transferEvents.Add([pscustomobject]@{kind='write';key='same-name';path=$sourceFile;ticks=$instant.AddSeconds(1).Ticks
            identity=$identity;direction='toUsb';pidValue=42;rid=101})
        $script:transferEvents.Add([pscustomobject]@{kind='read';key='same-name';path=$targetFile;ticks=$instant.Ticks
            direction='toUsb';pidValue=42;rid=100})
        Complete-TransferObservations $instant.AddMilliseconds(9500)
        if (@($script:pending | Where-Object type -eq 'transfer').Count) { throw 'Перенос подтверждён до проверки пары ETW.' }
        # Пара ядра уточняет источник после того, как уже пришли события Security.
        $actualSource=Join-Path $scratch 'other\sample.txt'
        $script:transferEvents.Add([pscustomobject]@{kind='kernel';key='kernel';path=$sourceFile;ticks=$instant.AddSeconds(1).Ticks
            readTicks=$instant.Ticks;localPath=$actualSource;identity=$identity;direction='toUsb';pidValue=42;auditedOnly=$false})
        Complete-TransferObservations $instant.AddSeconds(18)
        $rows=@($script:pending | Where-Object type -eq 'transfer')
        if ($rows.Count -ne 1 -or $rows[0].localPath -ne $actualSource -or $rows[0].source -ne 'kernelFileIO') {
            throw 'Команда Проводника подменила исходный путь, установленный ETW.'
        }
        $command=$script:pending | Where-Object type -eq 'shellCommand'
        if (!$command -or $command.localPath -ne $targetFile) {throw 'Неисполненная команда потерялась после подтверждения другого копирования.'}
        'Passed Security and ETW transfers to USB and Shell correlation in both directions.'
        return
    }
    Reset-Case
    Add-FixtureRecord $targetFile 12800 2 0
    Add-FixtureRecord $targetFile 12800 4 0
    Add-FixtureRecord $sourceFile 12812 1 -1
    Import-SecurityEvents $instant.AddSeconds(5)
    Assert-Transfers 0
    # После восстановления курсора более раннее чтение остаётся доступно для сопоставления.
    $state=$state | ConvertTo-Json -Depth 12 | ConvertFrom-Json
    Initialize-TransferQueue
    Import-SecurityEvents $instant.AddSeconds(10)
    Assert-Transfers 1 'pairedAccess'
    $transfer=@($script:pending | Where-Object type -eq 'transfer')[0]
    if ($transfer.sha256 -or $transfer.sourceRecordId -ne 3 -or $transfer.destinationRecordId -ne 1) {throw 'Missing or invalid event evidence'}
    if ((ConvertTo-TransferDestination '\Device\UnitTarget\out\sample.txt') -ne $targetFile -or
        (ConvertTo-TransferDestination '\Device\UnitTarget\outside\sample.txt')) {throw 'Incorrect destination folder boundary'}
    # Некоторые драйверы отдают по USB-файлу только категорию File System.
    $instant=$instant.AddSeconds(-60)
    Reset-Case
    Add-FixtureRecord $sourceFile 12800 1 0
    Add-FixtureRecord $sourceFile 12800 2 0
    Add-FixtureRecord $targetFile 12800 2 1
    Add-FixtureRecord (Join-Path $scratch 'unrelated.txt') 12800 2 1
    Add-FixtureRecord $sourceFile 12800 2 1 -EventId 4656 -Keywords 0x0010000000000000L
    Add-FixtureRecord $sourceFile 12800 1 1 -EventId 4656
    Add-FixtureRecord $sourceFile 12800 1 1 -Keywords 0x0010000000000000L
    Import-SecurityEvents $instant.AddSeconds(10)
    $rawFiles=@($script:pending | Where-Object type -eq 'file')
    if ($rawFiles.Count -ne 2 -or $rawFiles[0].accessMask -ne '0x1' -or
        $rawFiles[1].accessMask -ne '0x2' -or @($rawFiles | Where-Object path -ne $sourceFile).Count) {
        throw 'USB File System records did not preserve only the two actual source accesses'
    }
    if (@($script:pending | Where-Object type -eq 'status').Count) {throw 'Unrelated local paths must stay quiet'}
    Assert-Transfers 1 'pairedAccess'
    # Два разных события Windows — два исходных обращения и один перенос.
    Reset-Case
    Add-FixtureRecord $sourceFile 12800 1 0
    Add-FixtureRecord $sourceFile 12812 1 0
    Add-FixtureRecord $targetFile 12800 2 1
    Add-FixtureRecord $targetFile 12800 4 1
    Add-FixtureRecord $targetFile 12812 2 1
    Import-SecurityEvents $instant.AddSeconds(10)
    Assert-Transfers 1 'pairedAccess'
    $rawIds=@($script:pending | Where-Object type -eq 'file' | ForEach-Object { $_.recordId })
    if ($rawIds.Count -ne 2 -or $rawIds[0] -ne 1 -or $rawIds[1] -ne 2) {throw 'Source record IDs lost'}
    # Неопознанное обращение Removable Storage порождает предупреждение; оно не получает чужой сеанс.
    if (!$script:lastNotice.ContainsKey('unmapped')) {throw 'Missing notice for an unbound removable event'}

    # Windows может вернуть событие с отсутствующим или необычным полем.
    Reset-Case
    Add-FixtureRecord $sourceFile 12812 1 0
    $script:records.Peek().xml=$script:records.Peek().xml.Replace('>0x1</Data>','>invalid</Data>')
    Add-FixtureRecord $sourceFile 12812 2 1 '-'
    Add-FixtureRecord $sourceFile 12812 0x10000 2
    $script:records.ToArray()[2].xml='<Event><EventData>'
    Add-FixtureRecord $sourceFile 12812 0x10000 3
    Import-SecurityEvents $instant.AddSeconds(20)
    $fileRows=@($script:pending | Where-Object type -eq 'file')
    if ($state.cursor -ne 4 -or ($fileRows.recordId -join ',') -ne '2,4') {
        throw 'Некорректная запись остановила сбор или потерялась последующая операция.'
    }

    # Шум корня и чтения атрибутов исключается до записи на диск.
    Reset-Case
    Add-FixtureRecord $origin 12812 1 0
    Add-FixtureRecord $sourceFile 12812 0x80 1
    Add-FixtureRecord $sourceFile 12812 1 2
    Add-FixtureRecord $origin 12812 4 3
    Add-FixtureRecord $sourceFile 12812 0x10000 4
    Import-SecurityEvents $instant.AddSeconds(20)
    $fileRows=@($script:pending | Where-Object type -eq 'file')
    if (($fileRows.recordId -join ',') -ne '3,4,5') { throw 'Root and metadata filtering removed an operation or kept noise' }

    # Windows использует тип File и для файлов, и для каталогов.
    Reset-Case
    $subdirectory=[IO.Directory]::CreateDirectory((Join-Path $origin 'folder.txt')).FullName
    try {
        Add-FixtureRecord $origin 12800 1 0
        Add-FixtureRecord $subdirectory 12800 1 0
        Add-FixtureRecord (Join-Path $target 'folder.txt') 12800 2 1
        Import-SecurityEvents $instant.AddSeconds(10)
        $rows=@($script:pending | Where-Object type -eq 'transfer')
        if ($rows.Count -ne 1 -or $rows[0].evidence -ne 'pairedAccess' -or $rows[0].sha256 -or
            $rows[0].path -ne $subdirectory) { throw 'Directory and file accesses must remain event-based' }
        if (@($script:pending | Where-Object type -eq 'file').Count -ne 1) {throw 'Expected one non-root directory access'}
    } finally { [IO.Directory]::Delete($subdirectory) }

    # Архив контролируется резидентным аудитом даже при пересечении с привязкой тома.
    Reset-Case
    $archivePath=Join-Path $root 'Data\Archive\fixture.jsonl'
    $state.sessions=@([pscustomobject]@{session='overlap';start=$usb.start;end=$null
        bindings=@([pscustomobject]@{path=(Split-Path $archivePath);start=$usb.start;end=$null});volumes=@()})
    Add-FixtureRecord $archivePath 12800 0x10000 0 -EventId 4656 -Keywords 0x0010000000000000L
    Add-FixtureRecord $archivePath 12800 2 1
    Import-SecurityEvents $instant.AddSeconds(10)
    $audit=@($script:pending | Where-Object type -eq 'archiveAudit')
    if ($audit.Count -ne 2 -or $audit[0].result -ne 'Отказано в доступе' -or
        $audit[1].eventId -ne 4663 -or @($script:pending | Where-Object type -eq 'file').Count) {throw 'Archive routing lost'}
    $instant=$instant.AddSeconds(60)

    Reset-Case
    Add-FixtureRecord $sourceFile 12812 1 0
    Add-FixtureRecord $targetFile 12800 2 0 '0x999'
    Add-FixtureRecord $targetFile 12800 2 0 '0x987' '0x9999'
    Add-FixtureRecord (Join-Path $scratch 'sample.txt') 12800 2 0
    Add-FixtureRecord $targetFile 12800 2 14
    Import-SecurityEvents $instant.AddSeconds(25)
    Assert-Transfers 0

    Reset-Case
    Add-FixtureRecord $sourceFile 12812 1 0
    Add-FixtureRecord (Join-Path $origin 'nested\sample.txt') 12812 1 -1
    Add-FixtureRecord $targetFile 12800 2 0
    Import-SecurityEvents $instant.AddSeconds(10)
    Assert-Transfers 0

    Reset-Case
    # Более позднее чтение с USB не объясняет уже совершённую запись на компьютере.
    Add-FixtureRecord $targetFile 12800 2 0
    Add-FixtureRecord $sourceFile 12812 1 1
    Import-SecurityEvents $instant.AddSeconds(10)
    Assert-Transfers 0

    # Порядок прихода событий независим от их фактического времени.
    Reset-Case
    Add-FixtureRecord $targetFile 12800 2 1
    Add-FixtureRecord $sourceFile 12812 1 0
    Import-SecurityEvents $instant.AddSeconds(10)
    Assert-Transfers 1 'pairedAccess'

    Reset-Case
    [IO.File]::WriteAllText($targetFile,'Different contents')
    Add-FixtureRecord $sourceFile 12812 1 0
    Add-FixtureRecord $targetFile 12800 2 1
    Import-SecurityEvents $instant.AddSeconds(10)
    Assert-Transfers 1 'pairedAccess'

    Reset-Case
    [IO.File]::Delete($sourceFile)
    Add-FixtureRecord $sourceFile 12812 1 0
    Add-FixtureRecord $targetFile 12800 2 1
    Import-SecurityEvents $instant.AddSeconds(10)
    Assert-Transfers 1 'pairedAccess'

    # Реальные уведомления локальной NTFS-папки при отсутствии события 4663 назначения.
    function Watch-Copy([string]$Scenario,[int]$Length) {
        $script:instant=[datetime]::UtcNow
        Reset-Case
        $bytes=[byte[]]::new($Length)
        $bytes[0]=1
        [IO.File]::WriteAllBytes($sourceFile,$bytes)
        [IO.File]::Delete($targetFile)
        if ($Scenario -in 'overwrite','overwrite-audit') { [IO.File]::WriteAllBytes($targetFile,$bytes) }
        $script:localRoots=Get-LocalTransferRoots
        $nt=[UsbAuditNative]::NtName($driveLetter)
        $script:transferFolders[0] | Add-Member NoteProperty root $nt -Force
        $script:transferFolders[0].nt=$nt+$target.Substring(2)
        Update-TransferWatchers $true $instant
        if ($Scenario -eq 'different') { $bytes[0]=2 }
        [IO.File]::WriteAllBytes($targetFile,$bytes)
        Start-Sleep -Milliseconds 200
        Update-TransferWatchers $false ([datetime]::UtcNow)
        Add-FixtureRecord $sourceFile 12812 1 0
        if ($Scenario -in 'both','overwrite-audit') {Add-FixtureRecord $targetFile 12800 2 1}
        if ($Scenario -eq 'ambiguous') {Add-FixtureRecord (Join-Path $origin 'other\sample.txt') 12812 1 1}
        if ($Scenario -eq 'two-processes') {Add-FixtureRecord $sourceFile 12812 1 1 '0x444'}
        Import-SecurityEvents $instant.AddSeconds(18)
    }
    foreach ($scenario in 'created','large','different') {
        $length=if ($scenario -eq 'large') {(4MB+1)}else{190}
        Watch-Copy $scenario $length
        Assert-Transfers 1 'observedCreation'
        $notice=@($script:pending | Where-Object type -eq 'transfer')[0]
        if ($notice.direction -ne 'fromUsb' -or $notice.destinationChange -ne 'Created' -or $notice.destinationRecordId -or $notice.sha256) {
            throw 'Invalid watcher evidence'
        }
    }
    foreach ($scenario in 'overwrite','ambiguous','two-processes') {
        Watch-Copy $scenario 190
        Assert-Transfers 0
    }
    foreach ($scenario in 'both','overwrite-audit') {
        Watch-Copy $scenario 190
        Assert-Transfers 1 'pairedAccess'
    }
    'Passed outbound Security correlation and actual NTFS folder notifications.'
} finally {
    # Удаляем только созданные этим тестом два файла и три уже пустых каталога.
    [IO.File]::Delete($sourceFile)
    [IO.File]::Delete($targetFile)
    [IO.Directory]::Delete($origin)
    [IO.Directory]::Delete($target)
    [IO.Directory]::Delete($scratch)
}
