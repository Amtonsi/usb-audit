
# Формируем снимок только из локальных WMI и PnP, без чтения файлов с носителя.
$ProgressPreference='SilentlyContinue'
[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false)
function Add-Notice([string]$Key,[string]$Message) { throw $Message }
function Get-UsbDevices { foreach($device in (Get-UsbSnapshot).Values) {
    $current=$device.deviceId
    $vid=$null
    $pidText=$null
    for($i=0;$i -lt 16 -and $current;$i++){
        if($current -match '^USB\\VID_([0-9A-F]{4})&PID_([0-9A-F]{4})(?:&|\\)') {
            $vid=$Matches[1]
            $pidText=$Matches[2]
            break
        }
        try { $current=(Get-PnpDeviceProperty -InstanceId $current -KeyName 'DEVPKEY_Device_Parent' -ErrorAction Stop).Data }
        catch { break }
    }
    [pscustomobject]@{
        deviceId=$device.deviceId
        serial=$device.serial
        model=$device.model
        vid=$vid
        pid=$pidText
        volumes=@($device.volumes)
    }
} }
