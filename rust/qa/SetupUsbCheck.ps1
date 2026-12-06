# Автопроверка условий установки. Загружаются функции установщика без изменения политики этого компьютера.
$ErrorActionPreference='Stop'
$scriptPath=Join-Path (Split-Path $PSScriptRoot -Parent) 'Manage-Service.ps1'
$tokens=$null
$errors=$null
$tree=[Management.Automation.Language.Parser]::ParseFile($scriptPath,[ref]$tokens,[ref]$errors)
if($errors.Count){throw ($errors -join ' ')}
$names='Test-UpdatedUsbReport','Get-UsbSetupStatus','Enable-ManagedAuditPolicy','Test-RequiredAuditPolicy','Enable-ManagedUsbAudit'
foreach($function in $tree.FindAll({param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst]},$false)){
    if($function.Name -in $names){. ([scriptblock]::Create($function.Extent.Text))}
}
$script:installedAudit=$null
$script:audit=1
$script:usb=@()
$script:partitions=@()
$script:pnp=@()
$script:hotPlug=$true
$script:hotPlugWrites=0
function Get-CimInstance {
    param($ClassName,$Namespace,$Property,$Filter,$OperationTimeoutSec)
    if($OperationTimeoutSec -ne 5){throw "The installer must bound the WMI query"}
    if($ClassName -eq 'MSFT_Disk' -and $Filter -eq 'BusType = 7'){$script:usb}
    if($ClassName -eq 'MSFT_Partition'){$script:partitions}
    if($ClassName -eq 'Win32_ComputerSystem'){[pscustomobject]@{Manufacturer='VMware, Inc.'}}
    if($ClassName -eq 'Win32_PnPEntity'){$script:pnp}
}
function Get-ItemProperty { param($LiteralPath,$ErrorAction) [pscustomobject]@{WindowsAuditChanges=$script:installedAudit} }
function Set-ItemProperty { param($LiteralPath,$Name,$Value) $script:installedAudit=$Value }
function Get-WindowsAuditSetting {param($Id) $script:audit}
function Set-WindowsAuditSetting {param($Id,$Setting) $script:audit=$Setting}
function Test-ManagedUsbAuditEnabled { $script:hotPlug }
function New-ItemProperty {
    param($LiteralPath,$Name,$Value,$PropertyType,[switch]$Force)
    $script:hotPlugWrites++
    $script:hotPlug=$true
}
function Require([bool]$Condition,[string]$Message){if(!$Condition){throw $Message}}

$status=Get-UsbSetupStatus $true $false
Require ($status -like '*не видит USB-накопитель*Removable Devices*') 'A missing VMware USB device needs passthrough guidance'
$script:pnp=@([pscustomobject]@{ConfigManagerErrorCode=10})
$status=Get-UsbSetupStatus $true $false
Require ($status -like '*обнаружила USB-накопитель, но не предоставила диск*') 'A PnP device without disk must have a distinct diagnosis'
$script:usb=@([pscustomobject]@{Number=7;IsOffline=$false;PartitionStyle=2})
$status=Get-UsbSetupStatus $true $false
Require ($status -like '*не предоставила смонтированный раздел*') 'A visible USB disk without a mount must have a distinct diagnosis'
$script:partitions=@([pscustomobject]@{DiskNumber=0;DriveLetter='C';AccessPaths=@('C:\')})
Require ((Get-UsbSetupStatus $true $false) -like '*не предоставила смонтированный раздел*') 'A host system volume must not be counted as removable'
$script:partitions=@([pscustomobject]@{DiskNumber=7;DriveLetter='F';AccessPaths=@('F:\')})
Require ((Get-UsbSetupStatus $true $false) -like '*разделы: 1*') 'The USB volume must be visible in the final diagnosis'
$script:audit=0
Require ((Get-UsbSetupStatus $false $false) -like '*включите аудит сменных носителей*') 'Audit-off must describe missing auditing without changing it'
$script:audit=1
$auditCategories=[ordered]@{'0cce9245-69ae-11d9-bed3-505054503030'=3}
Enable-ManagedAuditPolicy 'mock-key'
Require (Test-RequiredAuditPolicy) 'The missing failure bit must be enabled'
$script:audit=1
Enable-ManagedAuditPolicy 'mock-key'
Require (Test-RequiredAuditPolicy) 'A reverted setup setting must be applied again'
$snapshot=@($script:installedAudit | ConvertFrom-Json)
Require ($snapshot.Count -eq 1 -and $snapshot[0].Before -eq 1) 'Retry must preserve the original audit policy once'
$storageAuditKey=$env:TEMP
$storageAuditValue='HotPlugSecureOpen'
Enable-ManagedUsbAudit
Require ($script:hotPlugWrites -eq 0) 'A correct USB audit setting must not be rewritten'
$script:hotPlug=$false
Enable-ManagedUsbAudit
Require ($script:hotPlugWrites -eq 1 -and $script:hotPlug) 'Missing USB audit setting must be corrected'
$check=[IO.Path]::GetTempFileName()
try {
    [IO.File]::WriteAllText($check,'<html><head><title>Старый отчёт</title></head></html>')
    $baseline=[IO.File]::GetLastWriteTimeUtc($check)
    Require (!(Test-UpdatedUsbReport $check $baseline.AddSeconds(-1))) 'An old viewer must not pass the freshness check'
    [IO.File]::WriteAllText($check,'<html><head><meta name="usb-audit-viewer" content="es2019"></head></html>')
    [IO.File]::SetLastWriteTimeUtc($check,$baseline)
    Require (!(Test-UpdatedUsbReport $check $baseline)) 'A stale compatible report must not pass the freshness check'
    [IO.File]::SetLastWriteTimeUtc($check,$baseline.AddSeconds(2))
    Require (Test-UpdatedUsbReport $check $baseline) 'The newly published compatible viewer must pass'
} finally {
    [IO.File]::Delete($check)
}
'PASS: VMware USB detection, PnP status, unmounted disk, volume, opt-in audit, retry, originals and report freshness'
