#requires -version 5.1
# События запрета хранят собственное время и основание. Буква диска для привязки не нужна.
function Add-UsbDenial([string]$DeviceId,[datetime]$Date,[string]$Basis,[string]$EvidenceKey,
        [string]$Model,[string]$Serial,$Session) {
    if (!$Session) {
        $matches=@($state.sessions | Where-Object { $_.deviceId -eq $DeviceId -and
            (Get-Instant $_.start) -le $Date -and (Get-Instant $_.lastSeen) -ge $Date -and
            (!$_.end -or (Get-Instant $_.end) -gt $Date) })
        if ($matches.Count -eq 1) { $Session=$matches[0] }
    }
    $sessionKey='denial:'+$EvidenceKey
    if ($Session) {
        $sessionKey=$Session.session
        if ($Session.serial) { $Serial=$Session.serial }
        if ($Session.model) { $Model=$Session.model }
    }
    if (!$Serial -and !$Session) {
        $node=Get-ItemProperty -LiteralPath ('HKLM:\SYSTEM\CurrentControlSet\Enum\'+$DeviceId) -ErrorAction SilentlyContinue
        if (([int]$node.Capabilities -band 16) -ne 0 -or @($state.sessions | Where-Object { $_.deviceId -eq $DeviceId -and $_.uniqueInstance }).Count) {
            $known=@($state.sessions | Where-Object { $_.deviceId -eq $DeviceId -and $_.serial -and
                (Get-Instant $_.start) -le $Date } | ForEach-Object { $_.serial } | Sort-Object -Unique)
            if ($known.Count -eq 1) { $Serial=$known[0] }
        }
    }
    # Только у USB-узла с флагом CM_DEVCAP_UNIQUEID шина подтверждает уникальность ID.
    # В сгенерированных Windows путях часто встречается адрес порта вместо заводского номера.
    $serialSource=$null
    if (!$Serial) {
        $usbNode=$DeviceId
        if ($DeviceId -like 'USBSTOR\*') {
            try { $usbNode=(Get-PnpDeviceProperty -InstanceId $DeviceId -KeyName 'DEVPKEY_Device_Parent' -ErrorAction Stop).Data }
            catch { $usbNode=$null }
        }
        if ($usbNode -match '^USB\\VID_[0-9A-F]{4}&PID_[0-9A-F]{4}\\([^&\\]+)$') {
            $candidate=$Matches[1]
            $node=Get-ItemProperty -LiteralPath ('HKLM:\SYSTEM\CurrentControlSet\Enum\'+$usbNode) -ErrorAction SilentlyContinue
            if (([int]$node.Capabilities -band 16) -ne 0) {
                $Serial=$candidate
                $serialSource='Серийный номер USB-устройства по данным шины'
            }
        }
    }
    $arrival=$null
    if (!$Session) {
        # LastArrivalDate относится к экземпляру PnP. Не берём значение от следующего подключения.
        $property=$null
        try { $property=Get-PnpDeviceProperty -InstanceId $DeviceId -KeyName 'DEVPKEY_Device_LastArrivalDate' -ErrorAction Stop }
        catch { $property=$null }
        if ($property.Data -is [datetime]) {
            $seen=$property.Data.ToUniversalTime()
            if ($seen -le $Date -and ($Date-$seen).TotalSeconds -le 30) { $arrival=Get-UtcText $seen }
        }
    }
    New-Entry 'deviceDenied' $Date @{session=$sessionKey;deviceId=$DeviceId;serial=$Serial;model=$Model
        arrival=$arrival;serialSource=$serialSource;basis=$Basis;evidenceKey=$EvidenceKey;standalone=(!$Session)}
}

function Test-UsbDiskInstance([string]$Id,[string]$ClassId,[string]$CompatibleIds) {
    if ($Id -notmatch '^(USBSTOR|USB|SCSI)\\[^\\]+\\[^\\\s]+$') { return $false }
    if ($Id -like 'USBSTOR\Disk*' -or @($state.sessions | Where-Object deviceId -eq $Id).Count) { return $true }
    if ($Id -like 'USB\*') {
        # Класс 08 означает USB Mass Storage. VID/PID сам по себе бывает и у клавиатуры.
        if ($CompatibleIds -match '(?i)USB\\Class_08(?:&|\s|$)') { return $true }
        $properties=Get-ItemProperty -LiteralPath ('HKLM:\SYSTEM\CurrentControlSet\Enum\'+$Id) -ErrorAction SilentlyContinue
        return (($properties.CompatibleIDs -join ' ') -match '(?i)USB\\Class_08(?:&|\s|$)' -or
            $properties.Service -in 'USBSTOR','UASPStor')
    }
    return ($ClassId -eq '{4d36e967-e325-11ce-bfc1-08002be10318}' -and [UsbAuditNative]::IsUsb($Id))
}

function Add-WindowsDeviceDenial($Record,$Fields,[datetime]$Date,[bool]$Failure) {
    $key='Security/'+$state.logEpoch+'/'+$Record.RecordId
    if ($Record.Id -eq 6423) {
        if (Test-UsbDiskInstance $Fields.DeviceId $Fields.ClassId $Fields.CompatibleIds) {
            Add-UsbDenial $Fields.DeviceId $Date 'Windows Security 6423 · политика запретила установку устройства' $key $Fields.DeviceDescription $null $null
        }
    } elseif ($Record.Id -eq 4656 -and $Record.Task -in 12800,12812 -and $Failure -and
            $Fields.ObjectType -eq 'File' -and $Fields.ObjectName -and $Fields.AccessMask) {
        $mask=[Convert]::ToUInt32($Fields.AccessMask,16)
        if (!($mask -band 1)) { return }
        $path=$Fields.ObjectName.TrimEnd('\')
        if ($path.StartsWith('\??\')) { $path='\\?\'+$path.Substring(4) }
        if ($path -match '^\\\\\?\\[A-Z]:') { $path=$path.Substring(4) }
        $s=Find-Session $path $Date
        if ($s -and $path -in @($s.bindings | ForEach-Object { $_.path })) {
            $who=(@($Fields.SubjectDomainName,$Fields.SubjectUserName) | Where-Object { $_ }) -join '\'
            Add-UsbDenial $s.deviceId $Date ("Windows Security 4656 · отказ в чтении корня тома $path · "+$who) $key $null $null $s
        }
    }
}

function Test-UsbVolumeAccess($Session,[datetime]$Date) {
    # Только открываем корень для просмотра списка. Файлы не читаем. Проверяем каждый новый том один раз.
    if (!$Session.PSObject.Properties['probedVolumes']) { $Session | Add-Member NoteProperty probedVolumes @() }
    foreach ($volume in $Session.volumes) {
        $rootPath=$volume.paths | Where-Object { $_ -match '^\\\\\?\\Volume\{[a-fA-F0-9-]+\}\\?$' } | Select-Object -First 1
        # Иногда Windows сообщает букву, но отказывает в получении имени тома GUID.
        if (!$rootPath -and $volume.letter -match '^[A-Z]:$') { $rootPath=$volume.letter+'\' }
        if (!$rootPath -or $rootPath -in $Session.probedVolumes) { continue }
        $code=[UsbAuditNative]::ProbeRoot($rootPath.TrimEnd('\')+'\')
        if ($code -notin 0,5,1260) { continue }
        $Session.probedVolumes+= $rootPath
        if ($code) {
            Add-UsbDenial $Session.deviceId $Date "Windows · отказ при открытии корня тома $rootPath для чтения от имени сборщика (код $code)" ('probe/'+$Session.session+'/'+$rootPath) $null $null $Session
        }
    }
}

# Администратор задаёт точные канал, издателя, код запрета и поля XML в защищённом каталоге App.
# Число в селекторе обозначает индекс неназванного EventData/Data, начиная с нуля.
function Get-DenialField($Nodes,$Selector) {
    if ($null -eq $Selector) { return }
    if ([string]$Selector -match '^\d+$') {
        $index=[int]$Selector
        if ($index -lt $Nodes.Count) { return $Nodes[$index].InnerText }
    } else {
        foreach ($node in $Nodes) { if ($node.GetAttribute('Name') -ceq $Selector) { return $node.InnerText } }
    }
}

function Import-DenialRecord($Rule,$Record) {
    if ($Record.ProviderName -ne $Rule.provider -or $Record.Id -ne $Rule.eventId -or $Record.LogName -ne $Rule.channel) { return }
    $xml=[xml]$Record.ToXml()
    $nodes=@($xml.SelectNodes("/*[local-name()='Event']/*[local-name()='EventData']/*[local-name()='Data']"))
    $id=([string](Get-DenialField $nodes $Rule.deviceField)).Trim()
    $date=$Record.TimeCreated.ToUniversalTime()
    if (!(Test-UsbDiskInstance $id (Get-DenialField $nodes $Rule.classField) (Get-DenialField $nodes $Rule.compatibleField))) {
        Add-Notice ('denial-id/'+$Rule.provider) 'Получено событие запрета, но установить идентификатор экземпляра USB-накопителя не удалось. Проверьте поля правила источника.'
        return
    }
    $key=$Rule.channel+'/'+$Record.RecordId+'/'+(Get-UtcText $date)
    Add-UsbDenial $id $date ($Rule.provider+' · событие '+$Record.Id) $key (Get-DenialField $nodes $Rule.modelField) (Get-DenialField $nodes $Rule.serialField) $null
}

function Initialize-DenialSources {
    $script:denialRules=@()
    $config=Join-Path $PSScriptRoot 'denial-sources.json'
    if (!(Test-Path -LiteralPath $config -PathType Leaf)) { return }
    $rules=Get-Content -LiteralPath $config -Raw -Encoding UTF8 | ConvertFrom-Json
    $keys=@{}
    foreach ($rule in $rules) {
        if (!$rule.channel -or !$rule.provider -or $rule.provider -match "['""]" -or
            ([int]$rule.eventId -lt 1 -or [int]$rule.eventId -gt 65535) -or [string]::IsNullOrWhiteSpace([string]$rule.deviceField)) {
            throw 'Укажите channel, provider, eventId и deviceField для каждого источника.'
        }
        $key=$rule.channel+'|'+$rule.provider+'|'+$rule.eventId
        if ($keys.ContainsKey($key)) { throw ('Повтор правила источника: '+$key) }
        $keys[$key]=$true
    }
    $script:denialRules=@($rules | Where-Object { $_ })
    if (!$state.PSObject.Properties['denialPositions']) { $state | Add-Member NoteProperty denialPositions ([pscustomobject]@{}) }
}

function Read-DenialSources {
    foreach ($rule in $script:denialRules) {
        $reader=$null
        try {
            $key=$rule.channel+'|'+$rule.provider+'|'+$rule.eventId
            $position=$state.denialPositions.PSObject.Properties[$key]
            $after="TimeCreated[@SystemTime >= '$($state.baselineSince)']"
            if ($position) {
                # Номер записи сохраняет порядок при переводе часов и для пачки с одной меткой времени.
                $anchorSpec=New-Object System.Diagnostics.Eventing.Reader.EventLogQuery($rule.channel,'LogName',("*[System[EventRecordID="+$position.Value.id+"]]"))
                $anchorReader=New-Object System.Diagnostics.Eventing.Reader.EventLogReader($anchorSpec)
                try {
                    $anchor=$anchorReader.ReadEvent()
                    try {
                        if ($anchor -and (Get-UtcText $anchor.TimeCreated) -eq $position.Value.time) {
                            $after="EventRecordID > $($position.Value.id)"
                        } else {
                            $state.denialPositions.PSObject.Properties.Remove($key)
                            $position=$null
                            Add-Notice ('denial-retention/'+$key) ('Изменился журнал источника запретов '+$rule.channel+'. Сбор продолжен с доступных записей.')
                        }
                    } finally { if ($anchor) { $anchor.Dispose() } }
                } finally { $anchorReader.Dispose() }
            }
            $query="*[System[Provider[@Name='$($rule.provider)'] and EventID=$([int]$rule.eventId) and $after]]"
            $spec=New-Object System.Diagnostics.Eventing.Reader.EventLogQuery($rule.channel,'LogName',$query)
            $reader=New-Object System.Diagnostics.Eventing.Reader.EventLogReader($spec)
            for ($i=0;$i -lt 256;$i++) {
                $record=$reader.ReadEvent()
                if (!$record) { break }
                try {
                    $time=Get-UtcText $record.TimeCreated
                    Import-DenialRecord $rule $record
                    $cursor=[pscustomobject]@{time=$time;id=[long]$record.RecordId}
                    $state.denialPositions | Add-Member NoteProperty $key $cursor -Force
                } finally { $record.Dispose() }
            }
        } catch { Add-Notice ('denial-source/'+$key) ('Ошибка чтения источника запретов '+$rule.channel+': '+$_.Exception.Message) }
        finally { if ($reader) { $reader.Dispose() } }
    }
}
