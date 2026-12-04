#requires -version 5.1
$ErrorActionPreference='Stop'
# Загружаем те же функции и нативный код, что использует сборщик, без фонового задания.
$src=(Resolve-Path (Join-Path $PSScriptRoot '..\src')).Path
$text=[IO.File]::ReadAllText((Join-Path $src 'Collector.ps1'))
$text=$text.Substring(0,$text.IndexOf('$instanceFile=Join-Path')).Replace('$PSScriptRoot',("'"+$src.Replace("'","''")+"'"))
. ([scriptblock]::Create($text))
$script:pending=New-Object 'Collections.Generic.List[object]'
$script:lastNotice=@{}
$state=[pscustomobject]@{sessions=@();logEpoch='qa'}
$at=[datetime]::UtcNow
$disk='USBSTOR\Disk&Ven_Test&Prod_Reader\QA001&0'
$record=[pscustomobject]@{Id=6423;RecordId=90}
Add-WindowsDeviceDenial $record @{DeviceId=$disk;DeviceDescription='Test'} $at $false
$r=$script:pending[0]
if ($r.type -ne 'deviceDenied' -or !$r.standalone -or $r.serial -or $r.deviceId -ne $disk -or $r.time -ne (Get-UtcText $at)) { throw '6423 without volume' }
Add-WindowsDeviceDenial $record @{DeviceId='USB\VID_0000&PID_0001\111';CompatibleIds='USB\Class_03'} $at $false
if ($script:pending.Count -ne 1) { throw 'HID treated as disk' }
$s=[pscustomobject]@{session='attached';deviceId=$disk;serial='QA001';start=Get-UtcText $at.AddSeconds(-3);lastSeen=Get-UtcText $at;end=$null
    bindings=@([pscustomobject]@{path='\Device\HarddiskVolume99';start=Get-UtcText $at.AddSeconds(-3);end=$null})}
$state.sessions=@($s)
$record=[pscustomobject]@{Id=4656;Task=12812;RecordId=91}
$fields=@{ObjectName='\Device\HarddiskVolume99\';ObjectType='File';AccessMask='0x1';SubjectUserName='qa'}
Add-WindowsDeviceDenial $record $fields $at $true
if ($script:pending[1].serial -ne 'QA001' -or $script:pending[1].session -ne 'attached') { throw 'Root denial' }
Add-WindowsDeviceDenial $record $fields $at $false
$fields.ObjectName+='\example.txt'
Add-WindowsDeviceDenial $record $fields $at $true
if ($script:pending.Count -ne 2) { throw 'Ordinary file or success marked denied' }
$rule=@{provider='Device Control QA';channel='Test';eventId=42;deviceField=0;serialField='Serial'}
$other=[pscustomobject]@{ProviderName=$rule.provider;LogName='Test';Id=42;RecordId=93;TimeCreated=$at}
$other | Add-Member ScriptMethod ToXml { '<Event><EventData><Data>USBSTOR\Disk&amp;Ven_QA\NoSerial</Data><Data Name="Serial">S-42</Data></EventData></Event>' }
Import-DenialRecord $rule $other
if ($script:pending[2].serial -ne 'S-42' -or $script:pending[2].basis -notmatch '42') { throw 'Configured XML source' }
$other.ProviderName='Other'
Import-DenialRecord $rule $other
if ($script:pending.Count -ne 3) { throw 'Wrong provider accepted' }
$other.ProviderName=$rule.provider
$other | Add-Member ScriptMethod ToXml -Force { '<Event><EventData>' }
Import-DenialRecord $rule $other
if ($script:pending.Count -ne 4 -or $script:pending[3].type -ne 'status') { throw 'Missing diagnostic for invalid denial XML' }
$other | Add-Member ScriptMethod ToXml -Force { '<Event><EventData><Data>USBSTOR\Disk&amp;Ven_QA\Test</Data><Data Name="Serial">S-43</Data></EventData></Event>' }
$other.RecordId=94
Import-DenialRecord $rule $other
if ($script:pending.Count -ne 5 -or $script:pending[4].serial -ne 'S-43') { throw 'Valid denial after invalid XML was not recorded' }
if (Get-DenialField @() '999999999999') { throw 'Out-of-range selector accepted' }
# Старая запись о присутствии не подтверждает, что это прежний сеанс устройства.
& {
    $local:state=[pscustomobject]@{sessions=@([pscustomobject]@{deviceId=$disk;serial='DISK-0042';uniqueInstance=$true
        session='old';start=Get-UtcText $at.AddSeconds(-20);lastSeen=Get-UtcText $at.AddSeconds(-10);end=$null})}
    function Get-PnpDeviceProperty { param($InstanceId,$KeyName,$ErrorAction)
        if ($KeyName -eq 'DEVPKEY_Device_Parent') { return [pscustomobject]@{Data='USB\VID_0001&PID_0002\BUS-17'} }
    }
    function Get-ItemProperty { param($LiteralPath,$ErrorAction) [pscustomobject]@{Capabilities=$capabilities} }
    $capabilities=16
    Add-UsbDenial $disk $at 'QA' 'before-mount' $null $null $null
    $r=$script:pending[$script:pending.Count-1]
    if (!$r.standalone -or $r.serial -ne 'DISK-0042') { throw 'Использован прошлый сеанс или потерян подтверждённый номер' }
    $state.sessions=@()
    Add-UsbDenial $disk $at 'QA' 'bus-serial' $null $null $null
    $r=$script:pending[$script:pending.Count-1]
    if ($r.serial -ne 'BUS-17' -or !$r.serialSource) { throw 'Утрачено происхождение номера шины' }
    $capabilities=0
    Add-UsbDenial $disk $at 'QA' 'port' $null $null $null
    if ($script:pending[$script:pending.Count-1].serial) { throw 'Адрес порта принят за серийный номер' }
}
'Passed: PnP, root scope, device identity, vendor-neutral source, passive collection.'


& {
    $script:pending.Clear()
    $state.sessions=@($s)
    $record=[pscustomobject]@{Id=4656;Task=12800;RecordId=95}
    $fields=@{ObjectName='\Device\HarddiskVolume99\';ObjectType='File';AccessMask='0x3'}
    Add-WindowsDeviceDenial $record $fields $at $true
    $fields.AccessReason='%%4416: %%1801 D:(A;;LC;;;WD) %%4417: %%1802 D:(D;;DC;;;WD)'
    Add-WindowsDeviceDenial $record $fields $at $true
    if ($script:pending.Count) { throw 'Отказ в совместном запросе ошибочно принят за отказ в чтении' }
    $fields.AccessReason='%%4416: %%1802 D:(D;;LC;;;WD) %%4417: %%1801 D:(A;;DC;;;WD)'
    Add-WindowsDeviceDenial $record $fields $at $true
    if ($script:pending.Count -ne 1 -or $script:pending[0].type -ne 'deviceDenied') {
        throw 'Потерян явный отказ в чтении корня при смешанном запросе'
    }
}
