# Сопоставление наблюдаемого чтения СНИ и записи в выбранную локальную папку.
# События с одинаковым именем сами по себе не доказывают совпадение содержимого.
Add-Type -TypeDefinition @'
using System;
using System.IO;
using System.Collections.Generic;

// Обработчик .NET принимает уведомления Windows независимо от цикла чтения Security.
public sealed class UsbAuditDestinationWatcher : IDisposable {
    public sealed class Notice {
        public string Path, Change;
        public long Ticks;
    }
    readonly FileSystemWatcher watcher;
    readonly Queue<Notice> queue=new Queue<Notice>();
    readonly Queue<Notice> localChanges=new Queue<Notice>();
    string failure;
    public UsbAuditDestinationWatcher(string path) {
        watcher=new FileSystemWatcher(path);
        try {
            watcher.IncludeSubdirectories=true;
            watcher.NotifyFilter=NotifyFilters.FileName;
            watcher.InternalBufferSize=32*1024;
            watcher.NotifyFilter|=NotifyFilters.LastWrite|NotifyFilters.Size;
            watcher.Created+=(s,e)=>Add(e.FullPath,"Created");
            watcher.Renamed+=(s,e)=>Add(e.FullPath,"Renamed");
            watcher.Changed+=(s,e)=>RememberChange(e.FullPath);
            watcher.Error+=(s,e)=>{lock(queue) { failure=e.GetException().Message; queue.Clear(); localChanges.Clear(); }};
            watcher.EnableRaisingEvents=true;
        } catch { watcher.Dispose(); throw; }
    }
    void Add(string path,string change) {
        lock(queue) {
            if(failure!=null) return;
            if(queue.Count>=512) {failure="Переполнение очереди наблюдения"; queue.Clear(); return;}
            queue.Enqueue(new Notice {Path=path,Change=change,Ticks=DateTime.UtcNow.Ticks});
        }
    }
    // Изменения в выбранной локальной папке помогают подтвердить только точное
    // назначение команды Проводника. Не сохраняем их в журнал или в контрольную точку.
    void TrimChanges(long now) {
        while(localChanges.Count>0 && now-localChanges.Peek().Ticks>30*TimeSpan.TicksPerSecond) localChanges.Dequeue();
    }
    void RememberChange(string path) {
        lock(queue) {
            if(failure!=null) return;
            long now=DateTime.UtcNow.Ticks;
            TrimChanges(now);
            if(localChanges.Count>=256) localChanges.Dequeue();
            localChanges.Enqueue(new Notice {Path=path,Ticks=now});
        }
    }
    public bool ChangedNear(string path,long ticks,long distance) {
        lock(queue) {
            if(failure!=null) return false;
            foreach(var item in localChanges)
                if(Math.Abs(item.Ticks-ticks)<=distance && String.Equals(path,item.Path,StringComparison.OrdinalIgnoreCase)) return true;
            return false;
        }
    }
    public Notice[] Drain() {lock(queue) {TrimChanges(DateTime.UtcNow.Ticks);var events=queue.ToArray();queue.Clear();return events;}}
    public string Error {get {lock(queue) {return failure;}}}
    public void Dispose() {watcher.Dispose();}
}

'@

# Сопоставляем локальные пути по данным инвентаризации Windows, без открытия томов.
function Get-LocalTransferRoots {
    $roots=@{}
    foreach ($disk in (Get-CimInstance Win32_DiskDrive -Property Index,InterfaceType,PNPDeviceID)) {
        if (!$disk.PNPDeviceID -or $disk.InterfaceType -notin 'IDE','SCSI','SATA','SAS','NVMe' -or (Test-UsbDisk $disk)) { continue }
        foreach ($volume in (Get-DiskVolumes $disk)) {
            $paths=@($volume.paths | ForEach-Object { $_.TrimEnd('\') })
            $mounts=@($paths | Where-Object { $_ -match '^[A-Z]:(\\|$)' } | Sort-Object Length)
            if (!$mounts.Count) { continue }
            foreach ($mount in $mounts) { $roots[$mount]=$mount }
            foreach ($alias in $paths) {
                if ($alias -match '^(\\\\\?\\Volume\{|\\Device\\HarddiskVolume\d+$)') { $roots[$alias]=$mounts[0] }
            }
        }
    }
    return $roots
}

function Get-TransferFolders([string]$Config) {
    if (![IO.File]::Exists($Config)) { return }
    $settings=[IO.File]::ReadAllText($Config) | ConvertFrom-Json
    if ($settings.format -ne 'usb-destinations-v1') { throw 'Неизвестный формат настроек папок назначения.' }
    foreach ($item in $settings.folders) {
        $folder=[string]$item.path
        if ($folder -notmatch '^[A-Z]:\\' -or $folder.Substring(2).Contains(':')) { continue }
        $folder=[IO.Path]::GetFullPath($folder).TrimEnd('\')
        $device=[UsbAuditNative]::NtName($folder.Substring(0,2))
        [pscustomobject]@{dos=$folder;root=$device;nt=if ($device) { $device+$folder.Substring(2) }}
    }
}

function ConvertTo-TransferDestination([string]$Path) {
    if ($Path.StartsWith('\??\') -or $Path.StartsWith('\\?\')) { $Path=$Path.Substring(4) }
    foreach ($folder in $script:transferFolders) {
        foreach ($prefix in @($folder.dos,$folder.nt)) {
            if ($prefix -and $Path.StartsWith($prefix+'\',[StringComparison]::OrdinalIgnoreCase)) {
                $rest=$Path.Substring($prefix.Length)
                if ($rest.EndsWith('\') -or $rest.Contains(':') -or $rest -match '(^|\\)\.{1,2}(\\|$)') { return }
                return $folder.dos+$rest
            }
        }
    }
}

function ConvertTo-LocalReadPath([string]$Path,[datetime]$When) {
    if ($Path.StartsWith('\??\')) { $Path='\\?\'+$Path.Substring(4) }
    if ($Path -match '^\\\\\?\\[A-Z]:\\') { $Path=$Path.Substring(4) }
    foreach ($prefix in $script:localAliases) {
        if (!$Path.StartsWith($prefix+'\',[StringComparison]::OrdinalIgnoreCase)) { continue }
        $relative=$Path.Substring($prefix.Length+1)
        if (!$relative -or $relative.EndsWith('\') -or $relative.Contains(':') -or $relative -match '(^|\\)\.{1,2}(\\|$)') { return }
        $result=$script:localRoots[$prefix]+'\'+$relative
        if (!(Find-Session $result $When)) { return $result }
        return
    }
}

function ConvertTo-TransferSource([string]$Path,$Session,[datetime]$When) {
    if ($Path.StartsWith('\??\') -or $Path.StartsWith('\\?\')) {
        $trimmed=$Path.Substring(4)
        if ($trimmed -match '^[A-Z]:\\') { $Path=$trimmed }
    }
    foreach ($volume in $Session.volumes) {
        if (!$volume.letter) { continue }
        foreach ($alias in $volume.paths) {
            $prefix=$alias.TrimEnd('\')+'\'
            if ($Path.StartsWith($prefix,[StringComparison]::OrdinalIgnoreCase)) {
                $dos=$volume.letter+'\'+$Path.Substring($prefix.Length)
                $owner=Find-Session $dos $When
                if ($owner -and $owner.session -eq $Session.session) { return $dos }
            }
        }
    }
    return $Path
}

function Test-TransferSessionNear([datetime]$When) {
    foreach ($session in $state.sessions) {
        if ((Get-Instant $session.start) -le $When.AddSeconds($script:transferWindow) -and
            (!$session.end -or (Get-Instant $session.end) -ge $When.AddSeconds(-$script:transferWindow))) { return $true }
    }
    return $false
}

function Initialize-TransferQueue {
    if (!$state.PSObject.Properties['transferEvents']) { $state | Add-Member NoteProperty transferEvents @() }
    if (!$state.PSObject.Properties['transferGapUntil']) { $state | Add-Member NoteProperty transferGapUntil '' }
    $script:transferWindow=8
    $script:folderWatches=@{}
    $script:watchRetry=@{}
    $script:transferWatchDirty=$false
    $script:localRoots=@{}
    $script:localAliases=@()
    $script:kernelObserver=$null
    $script:traceRootKey=''
    $script:traceLastMounted=[datetime]::MinValue
    $script:lastLocalScan=[datetime]::MinValue
    $script:traceRetry=[datetime]::MinValue
    $script:transferEvents=[Collections.Generic.List[object]]::new()
    $script:transferQueueAllProtected=$false
    foreach ($row in $state.transferEvents) { if ($row) { $script:transferEvents.Add($row) } }
    $state.transferEvents=$script:transferEvents
}

function Update-TransferWatchers([bool]$Connected,[datetime]$Now) {
    foreach ($folder in $script:transferFolders) {
        $path=$folder.dos
        $watch=$script:folderWatches[$path]
        $drive=$path.Substring(0,2)
        $nt=[UsbAuditNative]::NtName($drive)
        if (!$nt -or $nt -ne $folder.root -or
            $script:localRoots[$nt] -ne $drive -or (Find-Session $path $Now)) {
            if ($watch) { $watch.Dispose(); $script:folderWatches.Remove($path) }
            continue
        }
        if (!$watch -and $Connected -and (!$script:watchRetry[$path] -or $script:watchRetry[$path] -le $Now)) {
            try {
                # Проверяем родителей сверху вниз, чтобы не пройти по ссылке к СНИ.
                $directory=$drive+'\'
                foreach ($part in ($path.Substring(3) -split '\\')) {
                    $directory=Join-Path $directory $part
                    if ((Get-Item -LiteralPath $directory -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) {
                        throw "Папка назначения перенаправлена: $directory"
                    }
                }
                $watch=[UsbAuditDestinationWatcher]::new($path)
                $script:folderWatches[$path]=$watch
            } catch {
                Add-Notice ('watch-open-'+$path) ("Наблюдение папки «"+$path+"» недоступно: "+$_.Exception.GetBaseException().Message)
                $script:watchRetry[$path]=$Now.AddSeconds(30)
            }
        }
        if (!$watch) { continue }
        if ($watch.Error) {
            Add-Notice ('watch-loss-'+$path) ("Перерыв наблюдения за папкой «"+$path+"»: "+$watch.Error)
            $script:watchRetry[$path]=$Now.AddSeconds(5)
        } else {
            foreach ($notice in $watch.Drain()) {
                $destination=ConvertTo-TransferDestination $notice.Path
                if (!$destination) { continue }
                $when=[datetime]::new($notice.Ticks,[DateTimeKind]::Utc)
                if (Test-TransferSessionNear $when) {
                    if (!(Reserve-TransferSlot $when)) { continue }
                    $script:transferEvents.Add([pscustomobject]@{kind='watch';path=$destination;folder=$path;change=$notice.Change;
                        key='watch|'+[IO.Path]::GetFileName($destination);ticks=$notice.Ticks;rid=('watch-'+[guid]::NewGuid())})
                    $script:transferWatchDirty=$true
                }
            }
        }
        if (!$Connected -or $watch.Error) {
            $watch.Dispose()
            $script:folderWatches.Remove($path)
        }
    }
}

function Reserve-TransferSlot([datetime]$When,[switch]$Independent) {
    if ($script:transferEvents.Count -lt 1024) {
        $script:transferQueueAllProtected=$false
        return $true
    }

    $latestTicks=$When.Ticks
    if (!$script:transferQueueAllProtected) {
        # Поздно доставленное событие может быть старше всех вытесняемых записей.
        foreach ($item in $script:transferEvents) { $latestTicks=[Math]::Max($latestTicks,[long]$item.ticks) }
        $removed=$script:transferEvents.RemoveAll([Predicate[object]]{
            param($edge)
            !$edge.published -and ($edge.kind -notin 'kernel','kernelDone' -or $edge.auditedOnly)
        })
        if ($removed) { $script:transferWatchDirty=$true }
        # При очередном чтении не пересматриваем все подтверждённые пары.
        $script:transferQueueAllProtected=$script:transferEvents.Count -eq 1024
    }
    $gap=[datetime]::new($latestTicks,[datetimekind]::Utc).AddSeconds($script:transferWindow)
    if (!$state.transferGapUntil -or (Get-Instant $state.transferGapUntil) -lt $gap) {
        $state.transferGapUntil=Get-UtcText $gap
        $script:transferWatchDirty=$true
    }

    Add-Notice 'transfer-capacity' 'Превышен буфер сопоставления файлов. Часть переносов между компьютером и СНИ могла остаться без привязки.'
    if ($script:transferEvents.Count -lt 1024) { return $true }
    if (!$Independent) { return $false }

    $discard=$script:transferEvents.FindIndex([Predicate[object]]{param($edge) [bool]$edge.published})
    $script:transferEvents.RemoveAt([Math]::Max(0,$discard))
    return $true
}

function Add-TransferObservation([string]$Kind,[string]$Path,$Fields,$Session,[datetime]$When,[long]$RecordId,[switch]$ToUsb) {
    $leaf=[IO.Path]::GetFileName($Path)
    $processId=ConvertFrom-AuditHex $Fields.ProcessId
    if (!$leaf -or $leaf.Contains(':') -or !$Fields.ProcessName -or !$Fields.SubjectUserSid -or
        !$Fields.SubjectLogonId -or !$processId) { return }
    $key=@($Fields.SubjectUserSid,$Fields.SubjectLogonId,$processId,$Fields.ProcessName,$leaf) -join '|'
    $ticks=$When.Ticks
    if (!(Reserve-TransferSlot $When)) { return }
    $row=[pscustomobject]@{kind=$Kind;path=$Path;key=$key;ticks=$ticks;rid=$RecordId}
    # Направление в ключе исключает сопоставление встречных операций.
    $row | Add-Member NoteProperty pidValue $processId
    if ($ToUsb) {
        $row.key='toUsb|'+$key
        $row | Add-Member NoteProperty direction 'toUsb'
    }
    if ($Kind -eq 'read' -or $Session) {
        $account=$Fields.SubjectUserName
        if ($Fields.SubjectDomainName) { $account=$Fields.SubjectDomainName+'\'+$account }
        $row | Add-Member NoteProperty identity ([pscustomobject]@{account=$account;process=$Fields.ProcessName;
            session=$Session.session;deviceId=$Session.deviceId;serial=$Session.serial;model=$Session.model})
    }
    $script:transferEvents.Add($row)
}

function Add-AuditedUsbWrite([string]$ObjectName,[string]$UsbPath,$Session,$Fields,[datetime]$When,[long]$RecordId) {
    if (!$script:kernelObserver -or !$Fields.ProcessId -or !$Session) {return}
    $processId=ConvertFrom-AuditHex $Fields.ProcessId
    if ($processId -le 4 -or $processId -gt [int]::MaxValue) {return}
    $native=$ObjectName
    if ($native -notmatch '^\\Device\\HarddiskVolume\d+\\.') {
        if ($UsbPath -notmatch '^[A-Z]:\\.') {return}
        $v=@($Session.volumes | Where-Object {$_.letter -eq $UsbPath.Substring(0,2)})
        if ($v.Count -ne 1) { return }
        $root=@($v[0].paths | Where-Object {$_ -match '^\\Device\\HarddiskVolume\d+\\?$'})
        if ($root.Count -ne 1) {return}
        $native=$root[0].TrimEnd('\')+$UsbPath.Substring(2)
    }
    try {$null=$script:kernelObserver.RecordAuditedUsbWrite($native,[int]$processId,$When.Ticks,$RecordId)}
    catch {Add-Notice 'kernel-audited-write' ('Не удалось передать событие записи СНИ для сопоставления: '+$_.Exception.GetBaseException().Message)}
}

function New-TransferFields($Read,$Edge,[string]$Evidence) {
    $usb=if ($Edge.direction -eq 'toUsb') {$Edge} else {$Read}
    $identity=$usb.identity
    $fields=@{session=$identity.session;deviceId=$identity.deviceId;serial=$identity.serial;model=$identity.model
        account=$Read.identity.account;process=$Read.identity.process;path=$usb.path;destination=$Edge.path;evidence=$Evidence
        sourceRecordId=$Read.rid;logEpoch=$state.logEpoch;direction=if ($Edge.direction -eq 'toUsb') {'toUsb'} else {'fromUsb'}}
    if ($Edge.direction -eq 'toUsb') {
        $fields.localPath=$Read.path
        $fields.sourcePath=$Read.path
    }
    return $fields
}

function Test-TransferReadInSession($Read,$Edge) {
    if ($Edge.direction -ne 'toUsb') { return $true }
    $when=[datetime]::new([long]$Read.ticks,[DateTimeKind]::Utc)
    $owner=Find-Session $Edge.path $when
    return ($null -ne $owner -and $owner.session -eq $Edge.identity.session)
}

# Ядро сообщает пары чтение/запись. Коллектор привязывает их к физическому СНИ по
# системному пути и обеим отметкам времени, включая уже завершённые сеансы.
function Add-KernelTransfer($Pair) {
    $when=[datetime]::new([long]$Pair.WriteTicks,[datetimekind]::Utc)
    $readAt=[datetime]::new([long]$Pair.ReadTicks,[datetimekind]::Utc)
    $owner=Find-Session $Pair.DestinationNt $when
    if (!$owner -or (Find-Session $Pair.DestinationNt $readAt).session -ne $owner.session) {return}
    $local=ConvertTo-LocalReadPath $Pair.SourceNt $readAt
    if (!$local -or (Find-Session $Pair.SourceNt $readAt)) {return}
    $usb=ConvertTo-TransferSource $Pair.DestinationNt $owner $when
    $auditedOnly=[long]$Pair.SecurityWriteId -gt 0 -and !$Pair.HasKernelWrite
    if (!(Reserve-TransferSlot $when -Independent:(!$auditedOnly))) { return }
    $identity=[pscustomobject]@{session=$owner.session;deviceId=$owner.deviceId;serial=$owner.serial;model=$owner.model}
    $script:transferEvents.Add([pscustomobject]@{kind='kernel';direction='toUsb';path=$usb;localPath=$local;usbNtPath=$Pair.DestinationNt;
        key='kernel|'+[IO.Path]::GetFileName($usb);ticks=$Pair.WriteTicks;readTicks=$Pair.ReadTicks;
        pidValue=$Pair.ProcessId;rid=[guid]::NewGuid().ToString();identity=$identity
        securityWriteId=[long]$Pair.SecurityWriteId;auditedOnly=$auditedOnly})
    $script:transferWatchDirty=$true
}

# 18905 содержит оба имени (включая новое имя назначения), вид команды и размер.
# Запись Проводника сама по себе не доказывает изменения файла.
function Add-ShellTransfer($Operation) {
    $when=[datetime]::new([long]$Operation.Ticks,[datetimekind]::Utc)
    $srcUsb=Find-Session $Operation.SourceNt $when
    $dstUsb=Find-Session $Operation.DestinationNt $when
    if ((!$srcUsb -and !$dstUsb) -or ($srcUsb -and $dstUsb) -or $Operation.Operation -notin 'copy','move' -or $Operation.FileSize -lt 0) {return}
    if ($dstUsb) {
        $owner=$dstUsb
        $direction='toUsb'
        $usb=ConvertTo-TransferSource $Operation.DestinationNt $owner $when
        $local=ConvertTo-LocalReadPath $Operation.SourceNt $when
        $destination=$usb
    } else {
        $owner=$srcUsb
        $direction='fromUsb'
        $usb=ConvertTo-TransferSource $Operation.SourceNt $owner $when
        $local=ConvertTo-LocalReadPath $Operation.DestinationNt $when
        $destination=$local
    }
    if (!$local -or !$usb -or $usb -notmatch '^[A-Z]:\\.' -or ![IO.Path]::GetFileName($usb)) {return}
    if (!(Reserve-TransferSlot $when)) { return }
    $identity=[pscustomobject]@{session=$owner.session;deviceId=$owner.deviceId;serial=$owner.serial;model=$owner.model}
    $script:transferEvents.Add([pscustomobject]@{kind='shell';key='shell|'+$destination;ticks=$Operation.Ticks;path=$destination;
        usbPath=$usb;localPath=$local;destinationNt=$Operation.DestinationNt;identity=$identity;direction=$direction;
        pidValue=$Operation.ProcessId;operation=$Operation.Operation;fileSize=$Operation.FileSize})
    $script:transferWatchDirty=$true
}

# Связываем точное назначение с изменением на диске. Существующий файл с таким
# именем, в том числе пустой, не считается самостоятельным подтверждением.
function Complete-ShellTransfers($ByDestination,[long]$WatermarkTicks,[long]$Gap) {
    $distance=2*[timespan]::TicksPerSecond
    $confirmationDelay=($script:transferWindow+2)*[timespan]::TicksPerSecond
    $lastChance=$WatermarkTicks-2*$script:transferWindow*[timespan]::TicksPerSecond
    foreach ($shell in $script:transferEvents) {
        if ($shell.kind -notin 'shell','shellWait' -or $shell.ticks -gt $WatermarkTicks-$confirmationDelay) {continue}
        $retry=$shell.kind -eq 'shellWait'
        $shell.kind='shellDone'
        if ($shell.ticks -le $Gap) {continue}
        $destinationEvents=$ByDestination[$shell.path]
        $peers=@($destinationEvents | Where-Object {$_ -ne $shell -and
            [math]::Abs([long]$_.ticks-[long]$shell.ticks) -le $distance})
        # Два запроса к одному назначению нельзя подтверждать одним уведомлением.
        if (@($peers | Where-Object {$_.kind -in 'shell','shellWait','shellDone' -or $_.published}).Count) {continue}
        # При повторном осмотре имя уже могло перейти другому файлу или другой
        # команде. Сведения о новом назначении не подтверждают старую операцию.
        if ($retry) {
            $replaced=$false
            foreach ($other in $destinationEvents) {
                if ($other.ticks -le $shell.ticks) {continue}
                if ($other.kind -eq 'removed') {$replaced=$true;break}
                if ($other.ticks -le $shell.ticks+$distance) {continue}
                $otherWriter=$other.kind -in 'write','done' -and $other.pidValue -ne $shell.pidValue
                if ($other.kind -like 'shell*' -or $other.change -in 'Created','Renamed' -or $otherWriter) {$replaced=$true;break}
            }
            if ($replaced) {continue}
        }
        $when=[datetime]::new([long]$shell.ticks,[datetimekind]::Utc)
        $current=Find-Session $shell.usbPath $when
        if (!$current -or $current.session -ne $shell.identity.session) {continue}
        $toUsb=$shell.direction -eq 'toUsb'
        $observations=@($peers | Where-Object {($_.direction -eq 'toUsb') -eq $toUsb -and
            (!$toUsb -or $_.identity.session -eq $current.session)})
        $writes=@($observations | Where-Object {$_.kind -in 'write','done','kernel','kernelDone'})
        # Пара ETW знает фактический источник. Совпадение PID и назначения
        # не позволяет приписать запись другой команде того же Проводника.
        if (@($writes | Where-Object {
            $_.pidValue -ne $shell.pidValue -or
            ($_.kind -in 'kernel','kernelDone' -and $_.localPath -ne $shell.localPath)
        }).Count) {continue}
        $watch=@($observations | Where-Object {$_.kind -in 'watch','watchDone' -and $_.change -in 'Created','Changed','Renamed'})
        $localChanged=$false
        if (!$toUsb -and !$watch.Count) {
            foreach ($folderWatch in $script:folderWatches.Values) {
                if ($folderWatch.ChangedNear($shell.path,$shell.ticks,$distance)) {$localChanged=$true;break}
            }
        }
        if (!$writes.Count -and !$watch.Count -and !$localChanged) {
            if ($shell.ticks -gt $lastChance) {$shell.kind='shellWait'}
            continue
        }
        $fields=@{direction=$shell.direction;source='shellFileOperation';evidence='shellDestinationObserved';shellEventId=18905;
            operation=$shell.operation;sourcePath=if ($toUsb) {$shell.localPath} else {$shell.usbPath};
            destination=$shell.path;localPath=$shell.localPath;path=$shell.usbPath;processId=$shell.pidValue;
            sourceBytes=$shell.fileSize;
            session=$current.session;deviceId=$current.deviceId;serial=$current.serial;model=$current.model}
        $writer=$writes | Where-Object { $_.kind -in 'write','done' } | Select-Object -First 1
        if ($writer) {
            $fields.destinationRecordId=$writer.rid
            $fields.logEpoch=$state.logEpoch
            if ($writer.identity.account) {$fields.account=$writer.identity.account;$fields.process=$writer.identity.process}
        }
        if ($watch.Count) {
            $fields.destinationChange=$watch[0].change
            if ($toUsb) {$fields.destinationEventUid=$watch[0].rid}
        } elseif ($localChanged) {$fields.destinationChange='Changed'}
        New-Entry 'transfer' $when $fields
        $shell | Add-Member NoteProperty published $true
    }
}

function Test-ShellDestination($ByDestination,$Edge,[switch]$Pending) {
    foreach ($item in $ByDestination[$Edge.path]) {
        $relevant = if ($Pending) { $item.kind -in 'shell','shellWait' } else { $item.kind -eq 'shellDone' -and $item.published }
        if ($relevant -and ($item.direction -eq 'toUsb') -eq ($Edge.direction -eq 'toUsb') -and
            (!$Edge.identity.session -or $Edge.identity.session -eq $item.identity.session) -and
            ($Pending -or $Edge.kind -notin 'kernel','kernelDone' -or $Edge.localPath -eq $item.localPath) -and
            [math]::Abs([long]$item.ticks-[long]$Edge.ticks) -le 2*[timespan]::TicksPerSecond) {return $true}
    }
    return $false
}

function Update-KernelTransferObserver([datetime]$Now) {
    $usbRoots=@(foreach ($s in $state.sessions) {
        if (!$s.end -and !$s.firstAbsent -and !$s.removalSignal) {
            Get-Paths $s.volumes | Where-Object {$_ -match '^\\Device\\HarddiskVolume\d+$'}
        }
    })
    # Drain до смены перечня: прежний том мог исчезнуть между опросами.
    try {
        if ($script:kernelObserver) {
            foreach ($pair in $script:kernelObserver.Drain()) {Add-KernelTransfer $pair}
            if ($script:kernelObserver.TakeShellLoss()) {
                Add-Notice 'shell-loss' 'Windows сообщила о пропуске команд Проводника. Часть переносов могла остаться без привязки.'
            }
            foreach ($operation in $script:kernelObserver.DrainShell()) {Add-ShellTransfer $operation}
            if ($script:kernelObserver.TakeLoss()) {Add-Notice 'kernel-loss' 'Windows сообщила о пропуске файловых событий ядра. Часть источников переноса на СНИ могла остаться неизвестной.'}
            if ($usbRoots.Count -and !$script:kernelObserver.IsRunning) {throw 'Сеанс наблюдения завершился.'}
            # После быстрого извлечения ещё могут прибыть уже произошедшие операции
            # и их имена из буферов ETW. Принимаются только времена действительного сеанса.
            if (!$usbRoots.Count -and ($Now-$script:traceLastMounted).TotalSeconds -ge 15) {
                $script:kernelObserver.Dispose();$script:kernelObserver=$null
            }
        }
        if (!$usbRoots.Count) { $script:traceRootKey='';return }
        $script:traceLastMounted=$Now
        if ($Now -lt $script:traceRetry) {return}
        $key=($usbRoots | Sort-Object -Unique) -join '|'
        if ($key -ne $script:traceRootKey -or ($Now-$script:lastLocalScan).TotalSeconds -ge 30) {
            $script:localRoots=Get-LocalTransferRoots
            $script:localAliases=@($script:localRoots.Keys | Sort-Object Length -Descending)
            $fixedRoots=@($script:localAliases | Where-Object {$_ -match '^\\Device\\HarddiskVolume\d+$' -and $_ -notin $usbRoots})
            if (!$fixedRoots.Count) {throw 'Не найдены доступные локальные тома с подтверждённой шиной.'}
            $script:traceFixedRoots=[string[]]$fixedRoots
            if ($script:kernelObserver) {$script:kernelObserver.UpdateRoots([string[]]$usbRoots,$script:traceFixedRoots)}
            $script:traceRootKey=$key
            $script:lastLocalScan=$Now
        }
        if (!$script:kernelObserver) {
            if (!('UsbAuditTransferObserver' -as [type])) {
                Add-Type -Path @((Join-Path $PSScriptRoot 'KernelFileTrace.cs'),(Join-Path $PSScriptRoot 'KernelTransferMatcher.cs'))
            }
            $script:kernelObserver=[UsbAuditTransferObserver]::new([string[]]$usbRoots,$script:traceFixedRoots,$PID)
            if ($script:kernelObserver.ShellStatus) {Add-Notice 'shell-start' ('Наблюдение команд Проводника недоступно: '+$script:kernelObserver.ShellStatus)}
        }
    } catch {
        if ($script:kernelObserver) {
            try {$script:kernelObserver.Dispose()} catch {}
            $script:kernelObserver=$null
        }
        Add-Notice 'kernel-start' ('Сопоставление путей через события ядра временно недоступно: '+$_.Exception.GetBaseException().Message)
        $script:traceRetry=$Now.AddSeconds(15)
    }
}

function Complete-TransferObservations([datetime]$Watermark,[switch]$KernelOnly) {
    if (!$script:transferEvents.Count) { return }
    $window=[timespan]::FromSeconds($script:transferWindow).Ticks
    $cutoff=$Watermark.Ticks-$window
    $gap=0L
    if ($state.transferGapUntil) { $gap=(Get-Instant $state.transferGapUntil).Ticks }
    # Обе стороны могут появиться в Security в любом порядке. Решение принимаем после всего окна.
    $groups=@{}
    $publishedKernel=@{}
    $byDestination=@{}
    foreach ($edge in $script:transferEvents) {
        if ($edge.kind -ne 'read') {
            if (!$byDestination.ContainsKey($edge.path)) {$byDestination[$edge.path]=[Collections.Generic.List[object]]::new()}
            $byDestination[$edge.path].Add($edge)
        }
        if (!$groups.ContainsKey($edge.key)) { $groups[$edge.key]=[Collections.Generic.List[object]]::new() }
        $groups[$edge.key].Add($edge)
        if ($edge.kind -eq 'kernelDone' -and $edge.published) {
            $k=$edge.identity.session+'|'+$edge.path+'|'+$edge.localPath+'|'+$edge.pidValue
            if (!$publishedKernel.ContainsKey($k)) {$publishedKernel[$k]=[Collections.Generic.List[long]]::new()}
            $publishedKernel[$k].Add([long]$edge.ticks)
        }
    }
    Complete-ShellTransfers $byDestination $Watermark.Ticks $gap
    foreach ($edge in $script:transferEvents) {
        if ($KernelOnly -or $edge.kind -ne 'write' -or $edge.ticks -gt $cutoff) { continue }
        if (Test-ShellDestination $byDestination $edge -Pending) { continue }
        $edge.kind='done'
        if ($edge.ticks -le $gap -or (Test-ShellDestination $byDestination $edge)) { continue }
        $candidates=@{}
        $repeat=$false
        foreach ($other in $groups[$edge.key]) {
            if ($other.rid -eq $edge.rid -or [math]::Abs([long]$other.ticks-[long]$edge.ticks) -gt $window) { continue }
            if ($other.kind -eq 'done' -and $other.path -eq $edge.path -and $other.identity.session -eq $edge.identity.session -and
                [math]::Abs([long]$other.ticks-[long]$edge.ticks) -le [timespan]::TicksPerSecond*2) { $repeat=$true }
            if ($other.kind -eq 'read' -and $other.ticks -le $edge.ticks -and
                (Test-TransferReadInSession $other $edge)) {
                $candidates[$other.identity.session+'|'+$other.path]=$other
            }
        }
        if ($repeat -or $candidates.Count -ne 1) { continue }
        $read=@($candidates.Values)[0]
        if ($edge.direction -eq 'toUsb') {
            # При несовпадении исходников оставляем пару фактического ввода-вывода.
            # Чтение одноимённого файла из Security само по себе слабее такой пары.
            $kernelConflict=$byDestination[$edge.path] | Where-Object {
                $_.kind -in 'kernel','kernelDone' -and $_.identity.session -eq $edge.identity.session -and
                $_.pidValue -eq $edge.pidValue -and $_.localPath -ne $read.path -and
                (!$_.auditedOnly -or $_.securityWriteId -eq $edge.rid) -and
                [Math]::Abs([long]$_.ticks-[long]$edge.ticks) -le 2*[timespan]::TicksPerSecond
            } | Select-Object -First 1
            if ($kernelConflict) { continue }
            $k=$edge.identity.session+'|'+$edge.path+'|'+$read.path+'|'+$edge.pidValue
            if ($publishedKernel.ContainsKey($k) -and @($publishedKernel[$k] | Where-Object {[Math]::Abs($_-[long]$edge.ticks) -le $window}).Count) {continue}
        }
        $when=[datetime]::new([long]$edge.ticks,[DateTimeKind]::Utc)
        $fields=New-TransferFields $read $edge 'pairedAccess'
        $fields.destinationRecordId=$edge.rid
        New-Entry 'transfer' $when $fields
        $edge | Add-Member NoteProperty published $true
        if ($edge.direction -eq 'toUsb') { $edge | Add-Member NoteProperty localPath $read.path }
    }
    # Для уведомления о новом имени Windows не сообщает процесс записи. Даём парам 4663 приоритет.
    $byName=@{}
    foreach ($item in $script:transferEvents) {
        $name=[string]$item.direction+'|'+[IO.Path]::GetFileName($item.path)
        if (!$byName.ContainsKey($name)) { $byName[$name]=[Collections.Generic.List[object]]::new() }
        $byName[$name].Add($item)
    }
    foreach ($edge in $script:transferEvents) {
        if ($edge.kind -ne 'kernel' -or $edge.ticks -gt $cutoff) { continue }
        if (Test-ShellDestination $byDestination $edge -Pending) { continue }
        $edge.kind='kernelDone'
        if (($edge.auditedOnly -and $edge.ticks -le $gap) -or (Test-ShellDestination $byDestination $edge)) { continue }
        $peers=$byName[('toUsb|'+[IO.Path]::GetFileName($edge.path))]
        $near=@($peers | Where-Object {$_ -ne $edge -and $_.path -eq $edge.path -and $_.identity.session -eq $edge.identity.session -and
            [Math]::Abs([long]$_.ticks-[long]$edge.ticks) -le $window})
        $writer=@($near | Where-Object {$_.kind -in 'write','done' -and $_.pidValue -eq $edge.pidValue} | Sort-Object ticks)
        $observed=@($near | Where-Object {$_.kind -in 'watch','watchDone'})
        if (@($near | Where-Object {$_.kind -eq 'removed'}).Count) {continue}
        # Пара 4663 сохраняет исходные номера Security. Второе основание не дублирует перенос.
        if (@($near | Where-Object {$_.published -and ($_.localPath -eq $edge.localPath -or $_.pidValue -eq $edge.pidValue)}).Count) {continue}
        $when=[datetime]::new([long]$edge.ticks,[datetimekind]::Utc)
        if ($edge.auditedOnly) {
            $writer=@($writer | Where-Object {$_.rid -eq $edge.securityWriteId})
            if (!$writer.Count) {continue}
        }
        $basis=if($edge.auditedOnly){'kernelReadSecurityWrite'}else{'kernelFileIO'}
        $fields=@{direction='toUsb';source=$basis;evidence='pairedKernelAccess';processId=$edge.pidValue;
            sourcePath=$edge.localPath;localPath=$edge.localPath;destination=$edge.path;path=$edge.path;usbNtPath=$edge.usbNtPath;
            kernelReadTime=Get-UtcText ([datetime]::new([long]$edge.readTicks,[datetimekind]::Utc));
            session=$edge.identity.session;deviceId=$edge.identity.deviceId;serial=$edge.identity.serial;model=$edge.identity.model}
        if ($writer.Count -and @($writer | ForEach-Object {$_.key} | Sort-Object -Unique).Count -eq 1) {
            $fields.destinationRecordId=$writer[0].rid
            $fields.logEpoch=$state.logEpoch
            $fields.account=$writer[0].identity.account
            $fields.process=$writer[0].identity.process
        }
        if ($observed.Count -eq 1) {$fields.destinationEventUid=$observed[0].rid;$fields.destinationChange=$observed[0].change}
        New-Entry 'transfer' $when $fields
        $edge | Add-Member NoteProperty published $true
    }
    foreach ($edge in $script:transferEvents) {
        if ($KernelOnly -or $edge.kind -ne 'watch' -or $edge.direction -eq 'toUsb' -or $edge.ticks -gt $cutoff-$window) { continue }
        $peers=$byName[([string]$edge.direction+'|'+[IO.Path]::GetFileName($edge.path))]
        $edge.kind='watchDone'
        if ($edge.ticks -le $gap -or (Test-ShellDestination $byDestination $edge)) { continue }
        $candidates=@{}
        $actors=@{}
        $otherWrite=$false
        foreach ($item in $peers) {
            if ([math]::Abs([long]$item.ticks-[long]$edge.ticks) -gt $window) {continue}
            if ($item.path -eq $edge.path -and $item.published -and $item.identity.session -eq $edge.identity.session) {$otherWrite=$true}
            if ($item.kind -eq 'read' -and (Test-TransferReadInSession $item $edge)) {
                $candidates[$item.identity.session+'|'+$item.path]=$item
                $actors[$item.key]=$true
            }
        }
        if ($otherWrite -or $candidates.Count -ne 1) {continue}
        $read=@($candidates.Values)[0]
        $when=[datetime]::new([long]$edge.ticks,[DateTimeKind]::Utc)
        if ($actors.Count -ne 1) { continue }
        $fields=New-TransferFields $read $edge 'observedCreation'
        $fields.destinationChange=$edge.change
        New-Entry 'transfer' $when $fields
        $edge | Add-Member NoteProperty published $true
    }
    # В личной папке Windows может запретить сборщику проверку результата. После
    # обычного окна сопоставления сохраняем ровно то, что сообщил Проводник.
    foreach ($edge in $script:transferEvents) {
        if ($edge.kind -ne 'shellDone' -or $edge.published -or
            $edge.ticks -le $gap -or $edge.ticks -gt $cutoff-$window) {continue}
        $edge.kind='shellReported'
        $same=@($byDestination[$edge.path] | Where-Object {$_.published -and
            ($_.direction -eq 'toUsb') -eq ($edge.direction -eq 'toUsb') -and
            ($_.kind -notin 'kernel','kernelDone' -or $_.localPath -eq $edge.localPath) -and
            [Math]::Abs([long]$_.ticks-[long]$edge.ticks) -le 2*[timespan]::TicksPerSecond})
        if ($same.Count) {continue}
        $when=[datetime]::new([long]$edge.ticks,[datetimekind]::Utc)
        New-Entry 'shellCommand' $when @{
            direction=$edge.direction;source='shellFileOperation';evidence='shellOutcomeUnknown';shellEventId=18905
            operation=$edge.operation;sourcePath=if ($edge.direction -eq 'toUsb') {$edge.localPath} else {$edge.usbPath};
            path=$edge.usbPath;localPath=$edge.localPath;destination=$edge.path
            processId=$edge.pidValue;session=$edge.identity.session;deviceId=$edge.identity.deviceId;serial=$edge.identity.serial;model=$edge.identity.model
        }
    }
    # Чтение должно пережить ещё одно окно для записей, ожидающих уточнения.
    $keepAfter=$cutoff-2*$window
    $script:transferEvents.RemoveAll([Predicate[object]]{param($edge)
        $edge.ticks -lt $keepAfter -and (!$KernelOnly -or $edge.kind -in 'kernelDone','shellDone','shellReported')}) | Out-Null
}
