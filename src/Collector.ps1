#requires -version 5.1
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$root = Join-Path $env:ProgramData 'LocalUsbAudit'
$journal = Join-Path $root 'Data\Active\events.jsonl'
$journalLock = Join-Path $root 'State\journal.lock'
$checkpoint = Join-Path $root 'State\collector.json'
$healthFile = Join-Path $root 'Data\collector.health'
$utf8 = New-Object Text.UTF8Encoding($false)
. (Join-Path $PSScriptRoot 'TransferAudit.ps1')
. (Join-Path $PSScriptRoot 'ArchiveAudit.ps1')
. (Join-Path $PSScriptRoot 'DeviceDenial.ps1')

# Сборщик открывает существующий файл журнала с правом добавления строк.
# Обычная запись через FileStream может потребовать также право менять прежнее содержимое.
Add-Type -TypeDefinition @'
using System;
using System.Text;
using System.ComponentModel;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

public static class UsbAuditNative {
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
    static extern SafeFileHandle CreateFile(string name, uint access, uint share,
        IntPtr security, uint mode, uint options, IntPtr template);
    [DllImport("kernel32.dll", SetLastError=true)]
    static extern bool WriteFile(SafeFileHandle file, byte[] bytes, int count,
        out int written, IntPtr overlapped);
    [DllImport("kernel32.dll", SetLastError=true)]
    static extern bool SetFileTime(SafeFileHandle file, IntPtr creation, IntPtr access, ref long writeTime);
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
    static extern bool MoveFileEx(string oldName, string newName, uint flags);
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
    static extern uint QueryDosDevice(string device, StringBuilder value, int size);
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
    static extern bool GetVolumeNameForVolumeMountPoint(string path, StringBuilder name, int size);
    [DllImport("cfgmgr32.dll", CharSet=CharSet.Unicode)]
    static extern int CM_Locate_DevNodeW(out uint node, string id, uint flags);
    [DllImport("cfgmgr32.dll")]
    static extern int CM_Get_Parent(out uint parent, uint node, uint flags);
    [DllImport("cfgmgr32.dll", CharSet=CharSet.Unicode)]
    static extern int CM_Get_Device_IDW(uint node, StringBuilder id, int size, uint flags);

    public static void Append(string path, byte[] data) {
        using(var h = CreateFile(path, 4, 7, IntPtr.Zero, 3, 0x80000000, IntPtr.Zero)) {
            if (h.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error());
            int written;
            if (!WriteFile(h, data, data.Length, out written, IntPtr.Zero))
                throw new Win32Exception(Marshal.GetLastWin32Error());
            if (written != data.Length) throw new System.IO.IOException("Incomplete journal write");
        }
    }
    public static void SetHeartbeat(string path, long writeTime) {
        using(var h = CreateFile(path, 0x100, 7, IntPtr.Zero, 3, 0, IntPtr.Zero)) {
            if (h.IsInvalid || !SetFileTime(h, IntPtr.Zero, IntPtr.Zero, ref writeTime))
                throw new Win32Exception(Marshal.GetLastWin32Error());
        }
    }
    public static void ReplaceState(string temporary, string destination) {
        if (!MoveFileEx(temporary,destination,1|8))
            throw new Win32Exception(Marshal.GetLastWin32Error());
    }
    public static string NtName(string alias) {
        var value = new StringBuilder(32768);
        return QueryDosDevice(alias, value, value.Capacity) == 0 ? null : value.ToString();
    }
    public static string VolumeName(string root) {
        var value = new StringBuilder(1024);
        return GetVolumeNameForVolumeMountPoint(root, value, value.Capacity) ? value.ToString() : null;
    }
    public static bool IsUsb(string id) {
        uint node, parent;
        if (String.IsNullOrEmpty(id) || CM_Locate_DevNodeW(out node, id, 0) != 0) return false;
        for (int depth=0; depth<32; depth++) {
            var name = new StringBuilder(1024);
            if (CM_Get_Device_IDW(node, name, name.Capacity, 0) != 0) break;
            if (name.ToString().StartsWith(@"USB\",StringComparison.OrdinalIgnoreCase)) return true;
            if (CM_Get_Parent(out parent,node,0)!=0) break;
            node=parent;
        }
        return false;
    }
}
'@

function Get-UtcText([datetime]$Date) { $Date.ToUniversalTime().ToString('o') }
function Get-Instant([string]$Value) {
    [datetime]::Parse($Value, [Globalization.CultureInfo]::InvariantCulture,
        [Globalization.DateTimeStyles]::RoundtripKind).ToUniversalTime()
}
function New-Entry([string]$Type, [datetime]$Date, [hashtable]$Fields) {
    $entry = [ordered]@{ type = $Type; time = Get-UtcText $Date; uid = [guid]::NewGuid().ToString() }
    foreach ($key in $Fields.Keys) { $entry[$key] = $Fields[$key] }
    $script:pending.Add([pscustomobject]$entry)
}
function Add-Notice([string]$Key, [string]$Message) {
    $now = [datetime]::UtcNow
    if ($script:lastNotice.ContainsKey($Key) -and ($now - $script:lastNotice[$Key]).TotalMinutes -lt 10) { return }
    $script:lastNotice[$Key] = $now
    New-Entry 'status' $now @{message=$Message}
}

function Save-Checkpoint {
    $temp = $checkpoint + '.tmp'
    $json = $state | ConvertTo-Json -Compress -Depth 14
    $bytes = $utf8.GetBytes($json)
    $stream = [IO.File]::Open($temp,'Create','Write','None')
    try { $stream.Write($bytes,0,$bytes.Length); $stream.Flush($true) } finally { $stream.Dispose() }
    [UsbAuditNative]::ReplaceState($temp,$checkpoint)
}
function Publish-Pending {
    if (@($state.pending).Count -eq 0) { return }
    $lines = foreach ($record in $state.pending) { $record | ConvertTo-Json -Compress -Depth 12 }
    # Перевод строки отделяет новую запись от возможного незавершённого хвоста журнала.
    $bytes = $utf8.GetBytes("`n" + ($lines -join "`n") + "`n")
    $published=$false
    for ($n = 0; $n -lt 60; $n++) {
        $lock=$null
        try {
            $lock=[IO.File]::Open($journalLock,'Open','ReadWrite','None')
            [UsbAuditNative]::Append($journal,$bytes)
            $published=$true
            break
        } catch {
            $cause=$_.Exception.GetBaseException()
            $sharing=($cause -is [ComponentModel.Win32Exception] -and $cause.NativeErrorCode -in 32,33) -or
                ($cause -is [IO.IOException] -and ($cause.HResult -band 0xFFFF) -in 32,33)
            if (!$sharing) { throw }
        } finally { if ($lock) { $lock.Dispose() } }
        Start-Sleep -Milliseconds 200
    }
    if (!$published) { throw 'Journal is busy. The batch is saved in the checkpoint for retry.' }
    $state.pending = @()
    Save-Checkpoint
}
function Commit-State {
    # После аварии порция записей может попасть в журнал повторно. Постоянные идентификаторы
    # позволяют отличить повторную доставку от нового действия того же пользователя.
    $state.pending = $script:pending.ToArray()
    Save-Checkpoint
    Publish-Pending
    $script:pending.Clear()
}

# У одного физического СНИ может быть несколько томов. Сохраняем их буквы, GUID и имена Windows для поиска пути из события.
function Get-DiskVolumes($Disk) {
    $number = [int]$Disk.Index
    try {
        $parts = @(Get-CimInstance -Namespace 'root/Microsoft/Windows/Storage' -ClassName MSFT_Partition -Filter "DiskNumber=$number")
        $partPaths = foreach ($part in $parts) {
            [pscustomobject]@{ paths = @($part.AccessPaths | Where-Object { $_ }) }
        }
    } catch {
        # Если службе недоступен класс Storage, узнаём буквы томов через связи Win32.
        $parts = @(Get-CimInstance Win32_DiskPartition -Filter "DiskIndex=$number")
        $partPaths = foreach ($part in $parts) {
            $logical = @(Get-CimAssociatedInstance -InputObject $part -Association Win32_LogicalDiskToPartition)
            [pscustomobject]@{ paths = @($logical | ForEach-Object { $_.DeviceID + '\' }) }
        }
    }
    foreach ($part in $partPaths) {
        $paths = @($part.paths)
        $letter = $null
        foreach ($path in $part.paths) {
            if ($path -match '^[A-Za-z]:\\?$') { $letter = $path.Substring(0,2) }
            if ($path -match '^\\\\\?\\Volume\{') {
                $paths += [UsbAuditNative]::NtName($path.Substring(4).TrimEnd('\'))
            } elseif ($path.EndsWith('\')) {
                $guid = [UsbAuditNative]::VolumeName($path)
                if ($guid) {
                    $paths += $guid
                    $paths += [UsbAuditNative]::NtName($guid.Substring(4).TrimEnd('\'))
                }
            }
        }
        if ($letter) { $paths += [UsbAuditNative]::NtName($letter) }
        $paths = @($paths | Where-Object { $_ } | Sort-Object -Unique)
        if ($paths.Count) { [pscustomobject]@{letter=$letter; paths=$paths} }
    }
}

# PnP-идентификатор и серийный номер берём из разных свойств диска. Поле серийного номера может быть пустым.
function Test-UsbDisk($Disk) {
    return ($Disk.InterfaceType -eq 'USB' -or $Disk.PNPDeviceID -like 'USBSTOR\*' -or
        [UsbAuditNative]::IsUsb([string]$Disk.PNPDeviceID))
}

function Get-UsbSnapshot {
    $result = @{}
    foreach ($disk in (Get-CimInstance Win32_DiskDrive -Property Index,InterfaceType,PNPDeviceID,SerialNumber,Model)) {
        $id = [string]$disk.PNPDeviceID
        if (!$id) { continue }
        # По родительским устройствам PnP распознаём и USB-корпуса, зарегистрированные как SCSI.
        if (!(Test-UsbDisk $disk)) { continue }
        $serial = ([string]$disk.SerialNumber).Trim()
        if (!$serial) { $serial = $null }
        $volumesUnavailable=$false
        try { $volumes=@(Get-DiskVolumes $disk) }
        catch {
            $volumes=@()
            $volumesUnavailable=$true
            Add-Notice ('disk-volumes/'+$id) ('Не удалось получить тома USB-диска '+$id+': '+$_.Exception.Message)
        }
        $result[$id] = [pscustomobject]@{
            deviceId=$id; serial=$serial; model=[string]$disk.Model
            volumes=$volumes; volumesUnavailable=$volumesUnavailable
        }
    }
    return $result
}
function Get-Paths($Volumes) {
    foreach ($volume in $Volumes) { foreach ($path in $volume.paths) { $path.TrimEnd('\') } }
}
function Get-VolumeIdentity($Volume) {
    # GUID тома устойчивее буквы и системного имени HarddiskVolumeN.
    $paths=@(Get-Paths $Volume)
    $guid=$paths | Where-Object { $_ -match '^\\\\\?\\Volume\{' } | Select-Object -First 1
    if ($guid) { return $guid }
    $paths | Where-Object { $_ -match '^\\Device\\HarddiskVolume\d+$' } | Select-Object -First 1
}
function Add-SessionRecord([string]$Type, [datetime]$Time, $Item, [string]$EndSource) {
    $fields=@{session=$Item.session; deviceId=$Item.deviceId; serial=$Item.serial
        model=$Item.model; volumes=$Item.volumes; observedOnly=$Item.observedOnly}
    if ($EndSource) {
        $fields.endSource=$EndSource
        $fields.lastSeen=$Item.lastSeen
    }
    New-Entry $Type $Time $fields
}
function Close-Session($Item, [datetime]$Time, [string]$EndSource) {
    $Item.end = Get-UtcText $Time
    foreach ($binding in $Item.bindings) {
        if ($binding.end) { continue }
        $binding.end=$Item.end
        # Между опросами буква или папка монтирования могла перейти другому тому.
        # Системное имя тома позволяет привязать запись даже непосредственно перед извлечением.
        if ($EndSource -eq 'inventory' -and $binding.path -match '^[a-z]:') { $binding.end=$Item.lastSeen }
        if ($Item.volumeGap -and (Get-Instant $Item.volumeGap) -lt (Get-Instant $binding.end)) {
            $binding.end=$Item.volumeGap
        }
    }
    $type=if ($EndSource -in 'volumeEvent','inventory') { 'disconnect' } else { 'end_unknown' }
    Add-SessionRecord $type $Time $Item $EndSource
}
function Refresh-Inventory($Snapshot, $Signals, [datetime]$Now) {
    $open = @{}
    foreach ($s in $state.sessions) { if (!$s.end) { $open[$s.deviceId]=$s } }
    foreach ($id in $open.Keys) {
        $s=$open[$id]
        $letters=@($s.volumes | ForEach-Object { $_.letter } | Where-Object { $_ })
        $removals=@($Signals | Where-Object { $_.kind -eq 3 -and $_.letter -in $letters -and $_.time -ge (Get-Instant $s.start) -and $_.time -le $Now })
        $removed=$null
        if ($letters.Count -and $letters.Count -eq @($s.volumes).Count) {
            $firstByLetter=@($removals | Group-Object letter | ForEach-Object { $_.Group | Sort-Object time | Select-Object -First 1 })
            if ($firstByLetter.Count -eq $letters.Count) {
                $removed=$firstByLetter | Sort-Object time -Descending | Select-Object -First 1
            }
        }
        # Уведомление об извлечении тома может прийти раньше, чем исчезнет сам диск.
        # Сохраняем его за этим сеансом, даже если буквы томов пропадут при следующем опросе.
        if ($removed) { $s.removalSignal=[pscustomobject]@{time=Get-UtcText $removed.time} }
        elseif ($s.removalSignal -and ($Now-(Get-Instant $s.removalSignal.time)).TotalSeconds -gt 15) { $s.removalSignal=$null }
        $present=$Snapshot.ContainsKey($id)
        $removalTime=$null
        $insertedAgain=$false
        if ($s.removalSignal) {
            $removalTime=Get-Instant $s.removalSignal.time
            if ($present) {
                # При повторном подключении Windows может выдать тому другую букву.
                $currentLetters=@($Snapshot[$id].volumes | ForEach-Object { $_.letter } | Where-Object { $_ })
                $arrival=$Signals | Where-Object {
                    $_.kind -eq 2 -and $_.letter -in $currentLetters -and $_.time -ge $removalTime -and $_.time -le $Now
                } | Select-Object -First 1
                $insertedAgain=[bool]$arrival
            }
        }
        if ($removalTime -and (!$present -or $insertedAgain)) {
            if ($s.firstAbsent -and $removalTime -gt (Get-Instant $s.firstAbsent)) {
                Close-Session $s (Get-Instant $s.firstAbsent) 'inventory'
            } else { Close-Session $s $removalTime 'volumeEvent' }
        } elseif (!$present) {
            # Один снимок может пропустить устройство. Повторное отсутствие подтверждает
            # отключение; время первого отсутствия является верхней границей интервала.
            if ($s.firstAbsent) { Close-Session $s (Get-Instant $s.firstAbsent) 'inventory' }
            else { $s.firstAbsent=Get-UtcText $Now }
        } elseif ($s.firstAbsent) {
            $absent=Get-Instant $s.firstAbsent
            $newLetters=@($Snapshot[$id].volumes | ForEach-Object { $_.letter } | Where-Object { $_ })
            $arrivalAfterAbsence=$Signals | Where-Object {
                $_.kind -eq 2 -and $_.letter -in $newLetters -and $_.time -ge $absent -and $_.time -le $Now
            } | Select-Object -First 1
            if ($arrivalAfterAbsence) { Close-Session $s $absent 'inventory' }
            else { $s.firstAbsent=$null }
        }
    }
    foreach ($device in $Snapshot.Values) {
        $id = $device.deviceId
        $paths = @(Get-Paths $device.volumes)
        $letters = @($device.volumes | ForEach-Object { $_.letter } | Where-Object { $_ })
        $s = $open[$id]
        if (!$s -or $s.end) {
            $arrival = $Signals | Where-Object { $_.kind -eq 2 -and $_.letter -in $letters } | Sort-Object time -Descending | Select-Object -First 1
            $start=$Now
            if ($arrival -and $arrival.time -le $Now -and (!$s -or $arrival.time -ge (Get-Instant $s.end))) { $start=$arrival.time }
            $s=[pscustomobject]@{session=[guid]::NewGuid().ToString(); deviceId=$id; serial=$device.serial; model=$device.model
                start=Get-UtcText $start; end=$null; lastSeen=Get-UtcText $Now; firstAbsent=$null; removalSignal=$null; volumeGap=$null
                observedOnly=($start -eq $Now); volumes=$device.volumes; bindings=@()}
            foreach ($path in $paths) { $s.bindings+= [pscustomobject]@{path=$path;start=$s.start;end=$null} }
            $node=Get-ItemProperty -LiteralPath ('HKLM:\SYSTEM\CurrentControlSet\Enum\'+$id) -ErrorAction SilentlyContinue
            $s | Add-Member NoteProperty uniqueInstance (([int]$node.Capabilities -band 16) -ne 0)
            $state.sessions+= $s
            Add-SessionRecord 'connect' $start $s
        } else {
            if (!$s.PSObject.Properties['volumeGap']) { $s | Add-Member NoteProperty volumeGap $null }
            if ($device.volumesUnavailable) {
                if (!$s.volumeGap) { $s.volumeGap=$s.lastSeen }
                $s.lastSeen=Get-UtcText $Now
                # Краткий сбой чтения томов не должен разрывать их привязки к сеансу.
                if (($Now-(Get-Instant $s.volumeGap)).TotalSeconds -lt 15) { continue }
            }
            $changed=$false
            $unmounted=$s.lastSeen
            if ($s.volumeGap) {
                $unmounted=$s.volumeGap
            } elseif ($s.removalSignal -and (Get-Instant $s.removalSignal.time) -ge (Get-Instant $s.lastSeen)) {
                $unmounted=$s.removalSignal.time
            }
            $verifiedPaths=$paths
            if ($s.volumeGap -and $s.volumes.Count -and $paths.Count) {
                # После паузы сохраняем общую букву только при совпадении самого тома.
                $identities=@{}
                foreach ($volume in $s.volumes) {
                    $identity=Get-VolumeIdentity $volume
                    foreach ($path in (Get-Paths $volume)) { $identities[$path]=$identity }
                }
                $verifiedPaths=@(foreach ($volume in $device.volumes) {
                    $identity=Get-VolumeIdentity $volume
                    foreach ($path in (Get-Paths $volume)) {
                        if ($identity -and $identity -eq $identities[$path]) { $path }
                    }
                })
            }
            foreach ($b in $s.bindings) {
                if (!$b.end -and $b.path -notin $verifiedPaths) { $b.end=$unmounted; $changed=$true }
            }
            $formerly=@($s.bindings | Where-Object { !$_.end } | ForEach-Object { $_.path })
            $earliestMount=Get-Instant $s.start
            if ($s.volumeGap) { $earliestMount=Get-Instant $s.volumeGap }
            foreach ($path in $paths) {
                if ($path -notin $formerly) {
                    $since=$Now
                    $mount=$device.volumes | Where-Object { $path -in @($_.paths | ForEach-Object { $_.TrimEnd('\') }) } | Select-Object -First 1
                    $arrival = $Signals | Where-Object { $_.kind -eq 2 -and $_.letter -eq $mount.letter } | Sort-Object time -Descending | Select-Object -First 1
                    if ($arrival -and $arrival.time -ge $earliestMount -and $arrival.time -le $Now) { $since=$arrival.time }
                    $s.bindings+= [pscustomobject]@{path=$path;start=Get-UtcText $since;end=$null}
                    $changed=$true
                }
            }
            $s.volumes=$device.volumes
            $s.lastSeen=Get-UtcText $Now
            if (!$device.volumesUnavailable) { $s.volumeGap=$null }
            if ($changed) { New-Entry 'status' $Now @{kind='volumes';session=$s.session;volumes=$s.volumes;message='Изменились точки подключения тома.'} }
        }
    }
}

function New-SecurityReader([string]$XPath, [bool]$Reverse) {
    $query = New-Object System.Diagnostics.Eventing.Reader.EventLogQuery('Security','LogName',$XPath)
    $query.ReverseDirection = $Reverse
    return New-Object System.Diagnostics.Eventing.Reader.EventLogReader($query)
}
function Get-LogAnchor([string]$XPath, [bool]$Reverse) {
    $reader=New-SecurityReader $XPath $Reverse
    try {
        $record=$reader.ReadEvent()
        if ($record) {
            try { return [pscustomobject]@{id=[long]$record.RecordId;time=Get-UtcText ($record.TimeCreated)} }
            finally { $record.Dispose() }
        }
    } finally { $reader.Dispose() }
}
function ConvertFrom-AuditHex([string]$Value) {
    if ($Value -match '\A(?:0x)?([0-9a-f]{1,8})\z') {
        return [Convert]::ToUInt32($Matches[1],16)
    }
}

function Get-AccessDescription([uint32]$Mask) {
    $words=@()
    # Младшие биты маски имеют разные значения для файла и для каталога.
    if ($Mask -band 1) { $words+='Чтение данных / списка каталога' }
    if ($Mask -band 2) { $words+='Запись данных / создание файла' }
    if ($Mask -band 4) { $words+='Добавление данных / создание каталога' }
    if ($Mask -band 32) { $words+='Выполнение / проход по каталогу' }
    if ($Mask -band 65536 -or $Mask -band 64) { $words+='Использование права удаления' }
    if ($Mask -band 136) { $words+='Чтение атрибутов' }
    if ($Mask -band 272) { $words+='Запись атрибутов' }
    if (!$words.Count) { return ('Доступ 0x{0:X}' -f $Mask) }
    $words -join ', '
}
# Для файлового события учитываем путь и время подключения: после извлечения букву диска может получить другой СНИ.
function ConvertTo-SessionPath([string]$Path) {
    if ($Path.StartsWith('\??\')) { $Path='\\?\'+$Path.Substring(4) }
    if ($Path -match '^\\\\\?\\[A-Z]:') { $Path=$Path.Substring(4) }
    return $Path
}

function Test-UsbFileAudit([uint32]$Mask,[string]$Path,$Session) {
    # Чтение атрибутов/разрешений не сообщает об операции над данными. Не повторяем
    # в своём журнале успешный просмотр корня; Windows Security хранит исходное событие.
    if (($Mask -band [uint32]0x120088) -eq $Mask) { return $false }
    if (($Mask -band [uint32]0x1200A9) -ne $Mask) { return $true }
    $pathKey=(ConvertTo-SessionPath $Path).TrimEnd('\')
    return $pathKey -notin @($Session.bindings | ForEach-Object { $_.path.TrimEnd('\') })
}

function Find-Session([string]$Path, [datetime]$Date) {
    $normalized=ConvertTo-SessionPath $Path
    $best=$null
    $length=-1
    foreach ($s in $state.sessions) {
        if ($Date -lt (Get-Instant $s.start) -or ($s.end -and $Date -ge (Get-Instant $s.end))) { continue }
        foreach ($b in $s.bindings) {
            $name=$b.path
            if ($name.Length -lt $length -or ($normalized -ne $name -and
                !$normalized.StartsWith($name+'\',[StringComparison]::OrdinalIgnoreCase))) { continue }
            if ($Date -lt (Get-Instant $b.start) -or ($b.end -and $Date -ge (Get-Instant $b.end))) { continue }
            if ($name.Length -eq $length -and (!$best -or $best.session -ne $s.session)) { $best=$null }
            else { $best=$s; $length=$name.Length }
        }
    }
    return $best
}

function Import-SecurityRecord($Record,[datetime]$Date,[string]$XmlText,[string]$Epoch,[ref]$Unmapped) {
    $xml=[xml]::new()
    try { $xml.LoadXml($XmlText) }
    catch [Xml.XmlException] {
        Add-Notice 'security-invalid-xml' ("Пропущена запись журнала «Безопасность» $($record.RecordId) с некорректным XML.")
        return
    }
    $fields=@{}
    foreach ($node in $xml.Event.EventData.Data) {
        if ($node.Name) { $fields[$node.Name]=[string]$node.'#text' }
    }
    $denied=([long]$record.Keywords -band 0x0010000000000000L) -ne 0
    $archive=$null
    if ($record.Task -eq 12800) {
        $archive=ConvertFrom-ArchiveSecurityEvent -EventId $record.Id -Fields $fields -Denied $denied -ArchiveDirectory (Join-Path $root 'Data\Archive')
    }
    if ($record.Id -eq 6423 -or ($record.Id -eq 4656 -and !$archive -and $denied -and $record.Task -in 12800,12812)) {
        Add-WindowsDeviceDenial $record $fields $date $denied $Epoch
    } elseif ($record.Id -eq 6416) {
        # Если носитель извлекли до обнаружения его томов, фиксируем распознавание Windows.
        # Серийный номер и связь с файловыми операциями указываем только по данным СНИ.
        $id=[string]$fields.DeviceId
        if ($id -like 'USBSTOR\*' -or ([string]$fields.ClassId -eq '{4d36e967-e325-11ce-bfc1-08002be10318}' -and [UsbAuditNative]::IsUsb($id))) {
            $known=@($state.sessions | Where-Object { $_.deviceId -eq $id -and
                (Get-Instant $_.start) -le $date.AddSeconds(15) -and
                (!$_.end -or (Get-Instant $_.end) -ge $date) })
            if (!$known.Count) {
                New-Entry 'status' $date @{kind='recognition';deviceId=$id;serial=$null;model=$fields.DeviceDescription
                    message="Windows распознала USB-диск $id. Достоверный сеанс и серийный номер на момент события не установлены."
                    recordId=[long]$record.RecordId;logEpoch=$Epoch}
            }
        }
    } elseif ($archive) {
        $archive.recordId=[long]$record.RecordId
        $archive.logEpoch=$Epoch
        New-Entry 'archiveAudit' $date $archive
    } elseif ($record.Id -eq 4663 -and !$denied -and $fields.ObjectType -eq 'File' -and $fields.ObjectName) {
        # Windows может отнести обращение к USB-файлу к File System или Removable Storage.
        # Определяем СНИ по пути объекта и времени сеанса для обеих подкатегорий.
        $match=Find-Session $fields.ObjectName $date
        $mask=ConvertFrom-AuditHex $fields.AccessMask
        if ($null -eq $mask) {
            Add-Notice 'security-invalid-mask' ("Пропущена запись журнала «Безопасность» $($record.RecordId) без корректной маски доступа.")
            return
        }
        # Служебные обращения сборщика исключаются из событий пользователя.
        $ownRead=$fields.SubjectUserSid -eq 'S-1-5-19' -and (ConvertFrom-AuditHex $fields.ProcessId) -eq $PID
        if ($match) {
            $account=$fields.SubjectUserName
            if ($fields.SubjectDomainName) { $account=$fields.SubjectDomainName+'\'+$account }
            if (!$ownRead -and (Test-UsbFileAudit $mask $fields.ObjectName $match)) {
                New-Entry 'file' $date @{session=$match.session;deviceId=$match.deviceId;serial=$match.serial;model=$match.model
                    account=$account;path=$fields.ObjectName;process=$fields.ProcessName;action=Get-AccessDescription $mask
                    accessMask=$fields.AccessMask;recordId=[long]$record.RecordId;logEpoch=$Epoch}
                if ($Epoch -eq $state.logEpoch -and ($mask -band 7)) {
                    $usbPath=ConvertTo-TransferSource $fields.ObjectName $match $date
                    if ([IO.Path]::GetFileName($usbPath) -and $usbPath -notin @($match.bindings | ForEach-Object { $_.path })) {
                        if ($script:transferFolders.Count -and ($mask -band 1)) {Add-TransferObservation 'read' $usbPath $fields $match $date $record.RecordId}
                        if ($mask -band 6) {
                            Add-TransferObservation 'write' $usbPath $fields $match $date $record.RecordId -ToUsb
                            Add-AuditedUsbWrite $fields.ObjectName $usbPath $match $fields $date $record.RecordId
                        }
                    }
                }
            }
        } elseif ($record.Task -eq 12812) {
            $Unmapped.Value++
        } elseif ($Epoch -eq $state.logEpoch -and !$ownRead -and ($mask -band 7) -and (Test-TransferSessionNear $date)) {
            $local=ConvertTo-TransferDestination $fields.ObjectName
            if ($local -and !(Find-Session $local $date)) {
                if ($mask -band 6) {Add-TransferObservation 'write' $local $fields $null $date $record.RecordId}
            }
            if ($mask -band 1) {
                # 4663 может уже существовать для любого файла на локальном диске.
                # Папки из настроек определяют назначения только для обратного направления.
                if (!$local) { $local=ConvertTo-LocalReadPath $fields.ObjectName $date }
                if ($local -and !(Find-Session $local $date)) {Add-TransferObservation 'read' $local $fields $null $date $record.RecordId -ToUsb}
            }
        }
    }
}

function Read-DeferredSecurity([datetime]$Through,[ref]$Unmapped) {
    if (!$state.PSObject.Properties['deferredSecurity']) {
        $state | Add-Member NoteProperty deferredSecurity ([Collections.Generic.List[object]]::new())
    } elseif ($state.deferredSecurity -isnot [Collections.Generic.List[object]]) {
        $restored=[Collections.Generic.List[object]]::new()
        foreach ($record in $state.deferredSecurity) { $restored.Add($record) }
        $state.deferredSecurity=$restored
    }
    for ($i=0; $i -lt $state.deferredSecurity.Count;) {
        $record=$state.deferredSecurity[$i]
        $date=Get-Instant $record.time
        if ($date -gt $Through) { $i++; continue }
        Import-SecurityRecord $record $date $record.xml $record.logEpoch $Unmapped
        $state.deferredSecurity.RemoveAt($i)
        $script:securityDeferredDirty=$true
    }
}

# Читаем события Windows после сохранённой позиции. В запись файла переносим процесс, пользователя и использованные права.
function Import-SecurityEvents([datetime]$Through) {
    $script:backlog=$false
    $bound=Get-UtcText $Through
    if ($state.cursor -lt 0) {
        # Если при запуске журнал был пуст или временно недоступен, учитываем и его первое событие.
        $baseline=$bound
        if ($state.baselineSince -and (Get-Instant $state.baselineSince) -lt $Through) { $baseline=$state.baselineSince }
        # Ищем первое по номеру событие, которое попадает в период наблюдения.
        $first=Get-LogAnchor "*[System[TimeCreated[@SystemTime >= '$baseline']]]" $false
        if (!$first) {
            # Для уже подтверждённых переносов ETW появление записи Security не требуется.
            Complete-TransferObservations $Through
            return
        }
        $initial=if ($first.id -gt 1) { Get-LogAnchor "*[System[EventRecordID < $($first.id)]]" $true }
        $state.cursor=0L
        $state.cursorTime=$null
        if ($initial) { $state.cursor=$initial.id; $state.cursorTime=$initial.time }
    }
    $latest=Get-LogAnchor "*[System[TimeCreated[@SystemTime <= '$bound']]]" $true
    # После очистки Security номер записи может повториться. Сверяем также сохранённое время.
    $anchor=$null
    if ($latest -and $state.cursor -gt 0) { $anchor=Get-LogAnchor "*[System[EventRecordID=$($state.cursor)]]" $false }
    if ($latest -and $state.cursor -gt 0 -and (!$anchor -or $anchor.time -ne $state.cursorTime)) {
        $oldest=Get-LogAnchor '*' $false
        if (!$oldest) { return }
        if ($oldest.id -gt $latest.id) { return }
        if ($script:kernelObserver) { $script:kernelObserver.ResetAuditedWrites() }
        $state.cursor=[long]$oldest.id-1
        $state.logEpoch=[guid]::NewGuid().ToString()
        # Старые ссылки Security больше не действуют. Пары с собственными чтением и записью ETW остаются.
        [void]$script:transferEvents.RemoveAll([Predicate[object]]{
            param($edge)
            $edge.kind -notin 'kernel','kernelDone' -or $edge.auditedOnly
        })
        $state.transferGapUntil=''
        $script:transferWatchDirty=$true
        Add-Notice 'retention' 'Изменился или был перезаписан журнал «Безопасность». Сбор продолжен с доступных записей.'
    }
    $unmapped=0
    Read-DeferredSecurity $Through ([ref]$unmapped)
    if (!$latest -or $state.cursor -ge $latest.id) {
        if ($unmapped) { Add-Notice 'unmapped' "Обнаружены операции со съёмными носителями без достоверной связи с сеансом. За этот опрос: $unmapped." }
        Complete-TransferObservations $Through
        return
    }
    $range="(EventRecordID > $($state.cursor)) and (EventRecordID <= $($latest.id))"
    $query="*[System[(((EventID=4663 or (EventID=4656 and band(Keywords,4503599627370496))) and Task=12812) or ((EventID=4656 or EventID=4663) and Task=12800) or EventID=6416 or EventID=6423) and $range]]"
    $reader=New-SecurityReader $query $false
    $deferredFull=$false
    try {
        for ($i=0; $i -lt 256; $i++) {
            $record=$reader.ReadEvent()
            if (!$record) {
                $state.cursor=$latest.id
                $state.cursorTime=$latest.time
                break
            }
            try {
                $date=$record.TimeCreated.ToUniversalTime()
                if ($date -gt $Through) {
                    if ($state.deferredSecurity.Count -ge 1024) {
                        $deferredFull=$true
                        Add-Notice 'security-deferred-limit' 'Ждём записи журнала «Безопасность» с более поздними отметками времени. Позиция чтения сохранена.'
                        break
                    }
                    # Номер события сохраняем вместе с его содержимым до продвижения курсора.
                    $state.deferredSecurity.Add([pscustomobject]@{RecordId=[long]$record.RecordId; Id=$record.Id; Task=$record.Task
                        Keywords=[long]$record.Keywords; time=Get-UtcText $date; xml=$record.ToXml(); logEpoch=$state.logEpoch})
                    $script:securityDeferredDirty=$true
                } else {
                    Import-SecurityRecord $record $date ($record.ToXml()) $state.logEpoch ([ref]$unmapped)
                }
                $state.cursor=[long]$record.RecordId
                $state.cursorTime=Get-UtcText $date
            } finally { $record.Dispose() }
        }
    } finally { $reader.Dispose() }
    if ($state.cursor -lt $latest.id) {
        $script:backlog=!$deferredFull
        # Следующая порция может содержать более раннее событие. Время курсора само по себе
        # не подтверждает, что все источники до этой отметки обработаны.
        if ($state.cursorTime -and ($Through-(Get-Instant $state.cursorTime)).TotalMinutes -gt 2) {
            Add-Notice 'backlog' 'Сборщик обрабатывает накопленные события. Последние операции появятся с задержкой.'
        }
    } else { Complete-TransferObservations $Through }
    if ($unmapped) {
        Add-Notice 'unmapped' "Обнаружены операции со съёмными носителями без достоверной связи с сеансом. За этот опрос: $unmapped."
    }
}

# Блокировка защищает журнал и сохранённую позицию чтения событий от одновременного запуска двух сборщиков.
$instanceFile=Join-Path $root 'State\collector.instance'
$instance=[IO.File]::Open($instanceFile,'OpenOrCreate','ReadWrite','None')
$source='LocalUsbAudit.Volumes'
$subscription=$null
try {
    $script:lastNotice=@{}
    $script:pending=New-Object 'Collections.Generic.List[object]'
    $state=[pscustomobject]@{version=1;sessions=@();cursor=[long]-1;cursorTime=$null;baselineSince=Get-UtcText ([datetime]::UtcNow)
        logEpoch=[guid]::NewGuid().ToString();pending=@()}
    if ([IO.File]::Exists($checkpoint)) {
        $state=[IO.File]::ReadAllText($checkpoint,$utf8) | ConvertFrom-Json
        if ($state.version -ne 1) { throw 'Unsupported collector state version.' }
        Publish-Pending
    }
    try { Initialize-DenialSources }
    catch { Add-Notice 'denial-config' ('Ошибка настройки источников запрета: '+$_.Exception.Message) }
    $lastDenialRead=[datetime]::MinValue
    Initialize-TransferQueue
    $script:transferFolders=@()
    try { $script:transferFolders=@(Get-TransferFolders (Join-Path $PSScriptRoot 'destinations.json')) }
    catch { Add-Notice 'destination-config' ('Ошибка настроек папок назначения: '+$_.Exception.Message) }
    foreach ($s in $state.sessions) {
        if (!$s.end) { Close-Session $s (Get-Instant $s.lastSeen) 'collectorRestart' }
    }
    New-Entry 'status' ([datetime]::UtcNow) @{message='Сборщик запущен. Для ранее подключённых носителей отмечается время обнаружения.'}
    try {
        $null=Register-WmiEvent -Query 'SELECT * FROM Win32_VolumeChangeEvent WHERE EventType=2 OR EventType=3' -SourceIdentifier $source
        $subscription=$true
    } catch {
        Add-Notice 'wmi' 'Уведомления об изменении томов недоступны. Работает периодическая проверка.'
    }
    Commit-State
    $lastScan=[datetime]::MinValue
    $lastRead=[datetime]::MinValue
    $lastCommit=[datetime]::MinValue
    $lastHeartbeat=[datetime]::MinValue
    $securityHealthy=$false
    $watchConnected=$false
    $lastAttempt=[datetime]::MinValue
    $retryScan=[datetime]::MinValue
    $script:backlog=$false
    $ready=$false
    $signals=@()
    while ($true) {
        $now=[datetime]::UtcNow
        if ($subscription) {
            foreach ($item in @(Get-Event -SourceIdentifier $source -ErrorAction SilentlyContinue)) {
                try {
                    $volumeEvent=$item.SourceEventArgs.NewEvent
                    $timestamp=[datetime]::FromFileTimeUtc([long]$volumeEvent.TIME_CREATED)
                    if (!$volumeEvent.TIME_CREATED) { $timestamp=$item.TimeGenerated.ToUniversalTime() }
                    $signals+= [pscustomobject]@{kind=[int]$volumeEvent.EventType;letter=([string]$volumeEvent.DriveName).TrimEnd('\');time=$timestamp}
                    if ($signals.Count -gt 128) {
                        $signals=@()
                        foreach ($s in $state.sessions) { if (!$s.end) { Close-Session $s (Get-Instant $s.lastSeen) 'queueOverflow' } }
                        Add-Notice 'queue-limit' 'Слишком много уведомлений о томах. Границы незавершённых сеансов помечены как неизвестные.'
                    }
                } finally { Remove-Event -EventIdentifier $item.EventIdentifier }
            }
        }
        $dirty=$false
        $scanAge=($now-$lastAttempt).TotalSeconds
        if ($now -ge $retryScan -and (($signals.Count -and $scanAge -ge 0.7) -or $scanAge -ge 4)) {
            try {
                $lastAttempt=$now
                $snapshot=Get-UsbSnapshot
                $scanTime=[datetime]::UtcNow
                if ($lastScan -gt [datetime]::MinValue -and ($scanTime-$lastScan).TotalSeconds -gt 30) {
                    foreach ($s in $state.sessions) {
                        if (!$s.end) { Close-Session $s (Get-Instant $s.lastSeen) 'observationGap' }
                    }
                    $signals=@()
                    Add-Notice 'gap' 'Был перерыв в наблюдении. Для подключённых устройств открыты новые сеансы.'
                }
                Refresh-Inventory $snapshot $signals $scanTime
                $watchConnected=$snapshot.Count -gt 0
                $lastScan=$scanTime
                # Уведомление может опередить перечисление томов. На короткое время
                # сохраняем его вместе с исходной отметкой времени подключения.
                $mounted=@(foreach ($disk in $snapshot.Values) { foreach ($v in $disk.volumes) { $v.letter } })
                $latestSignals=@($signals | Sort-Object time -Descending | Group-Object letter | ForEach-Object { $_.Group[0] })
                $signals=@($latestSignals | Where-Object { $_.kind -eq 2 -and $_.letter -notin $mounted -and ($lastScan-$_.time).TotalSeconds -lt 15 })
                $dirty=$true
            } catch {
                $retryScan=[datetime]::UtcNow.AddSeconds(4)
                if ($lastScan -gt [datetime]::MinValue -and ([datetime]::UtcNow-$lastScan).TotalSeconds -gt 30) {
                    $watchConnected=$false
                    foreach ($s in $state.sessions) { if (!$s.end) { Close-Session $s (Get-Instant $s.lastSeen) 'observationGap' } }
                    $signals=@()
                }
                Add-Notice 'inventory-error' ('Ошибка опроса USB-устройств: '+$_.Exception.Message)
            }
        }
        if ($script:denialRules.Count -and ($now-$lastDenialRead).TotalSeconds -ge 5) {
            Read-DenialSources
            $lastDenialRead=$now
        }
        Update-KernelTransferObserver $now
        if ($script:transferFolders.Count) { Update-TransferWatchers $watchConnected $now }
        if ($lastScan -gt [datetime]::MinValue -and ($script:backlog -or ($now-$lastRead).TotalSeconds -ge 1)) {
            try {
                $before=$state.cursor
                if (!$lastArchiveUiRead -or ($now-$lastArchiveUiRead).TotalSeconds -ge 3) {
                    try { if (Read-UsbArchiveInterfaceEvents) { $dirty=$true } }
                    catch { Add-Notice 'archive-ui-error' ('Ошибка чтения уведомлений об архивах: '+$_.Exception.Message) }
                    $lastArchiveUiRead=$now
                }
                # Обрабатываем события до момента последнего успешного сопоставления томов.
                $through=$lastScan
                foreach ($signal in $signals) { if ($signal.time -lt $through) { $through=$signal.time } }
                # Пока ждём подтверждения отсутствия, не двигаем курсор Security за последнее
                # наблюдение носителя. Поздние записи разберём, когда граница сеанса уточнится.
                foreach ($s in $state.sessions) {
                    if (!$s.end -and $s.removalSignal) {
                        $notified=Get-Instant $s.removalSignal.time
                        if ($notified -lt $through) { $through=$notified }
                    }
                    if (!$s.end -and $s.volumeGap -and $s.volumes.Count) {
                        $lastVerified=Get-Instant $s.volumeGap
                        if ($lastVerified -lt $through) { $through=$lastVerified }
                    }
                    if (!$s.end -and $s.firstAbsent) {
                        $lastSeen=Get-Instant $s.lastSeen
                        if ($lastSeen -lt $through) { $through=$lastSeen }
                    }
                }
                Import-SecurityEvents ($through.AddSeconds(-2))
                $securityHealthy=$true
                if (!$ready) {
                    New-Entry 'status' ([datetime]::UtcNow) @{key='ready';message='Сборщик готов. Опрос устройств и чтение журнала «Безопасность» доступны.'}
                    $ready=$true
                }
                if ($state.cursor -ne $before) { $dirty=$true }
            } catch {
                $securityHealthy=$false
                Add-Notice 'security-error' ('Чтение журнала «Безопасность» недоступно: '+$_.Exception.Message)
                # Данные ETW самостоятельны, даже если Windows временно запрещает чтение Security.
                if ($through) {Complete-TransferObservations ($through.AddSeconds(-2)) -KernelOnly}
            }
            $lastRead=$now
        }
        if ($script:pending.Count -or $script:transferWatchDirty -or $script:securityDeferredDirty -or
            ($dirty -and ($now-$lastCommit).TotalSeconds -ge 30)) {
            # Закрытый сеанс нужен для привязки запоздавших событий Security.
            # Его удаление из рабочего списка сохраняет историю в журнале.
            $cutoff=$now.AddHours(-1)
            if ($state.cursorTime) {
                $readTime=Get-Instant $state.cursorTime
                if ($readTime -lt $cutoff) { $cutoff=$readTime }
            }
            $state.sessions=@($state.sessions | Where-Object { !$_.end -or (Get-Instant $_.end) -ge $cutoff })
            Commit-State
            $script:transferWatchDirty=$false
            $script:securityDeferredDirty=$false
            $lastCommit=$now
        }
        if ($securityHealthy -and ($now-$lastScan).TotalSeconds -lt 15 -and ($now-$lastHeartbeat).TotalSeconds -ge 10) {
            # Подтверждаем только цикл с рабочим опросом, чтением Security и сохранением данных.
            $lastHeartbeat=$now
            try { [UsbAuditNative]::SetHeartbeat($healthFile,$now.ToFileTimeUtc()) }
            catch { Add-Notice 'collector-health' ('Не удалось обновить метку состояния сборщика: '+$_.Exception.GetBaseException().Message) }
        }
        if ($script:backlog) { Start-Sleep -Milliseconds 50 } else { Start-Sleep -Milliseconds 700 }
    }
} finally {
    if ($script:kernelObserver) {$script:kernelObserver.Dispose()}
    if ($script:folderWatches) { foreach ($watch in $script:folderWatches.Values) { $watch.Dispose() } }
    if ($subscription) { Unregister-Event -SourceIdentifier $source -ErrorAction SilentlyContinue }
    $instance.Dispose()
}
