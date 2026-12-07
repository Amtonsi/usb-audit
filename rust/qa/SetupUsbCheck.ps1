# Автопроверка условий установки. Загружаются функции установщика без изменения политики этого компьютера.
$ErrorActionPreference='Stop'
$scriptPath=Join-Path (Split-Path $PSScriptRoot -Parent) 'Manage-Service.ps1'
$tokens=$null
$errors=$null
$tree=[Management.Automation.Language.Parser]::ParseFile($scriptPath,[ref]$tokens,[ref]$errors)
if($errors.Count){throw ($errors -join ' ')}
$names='Test-UpdatedUsbReport','Get-UsbSetupStatus','Enable-ManagedAuditPolicy','Test-RequiredAuditPolicy','Enable-ManagedUsbAudit','Read-ManagedAuditChanges','Restore-ManagedAuditPolicy','Get-NormalizedScriptHash','Get-InstalledVersions'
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
$script:policies=@{}
function Get-WindowsAuditSetting {
    param($Id)
    if($script:policies.ContainsKey($Id)){$script:policies[$Id]}else{$script:audit}
}
function Set-WindowsAuditSetting {
    param($Id,$Setting)
    if($script:policies.ContainsKey($Id)){$script:policies[$Id]=$Setting}else{$script:audit=$Setting}
}
function Remove-ItemProperty {param($LiteralPath,$Name) $script:installedAudit=$null}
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
Require ((Get-UsbSetupStatus $true $true) -like '*переподключите*') 'A changed audit policy needs a reconnect warning even if HotPlug was already enabled'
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
$removable='0cce9245-69ae-11d9-bed3-505054503030'
$pnpAudit='0cce9248-69ae-11d9-bed3-505054503030'
$auditCategories[$pnpAudit]=1
$script:policies=@{$removable=3;$pnpAudit=1}
$valid=@(
    @{Id=$removable;Before=0;Applied=3}
    @{Id=$pnpAudit;Before=0;Applied=1}
)
$script:installedAudit=ConvertTo-Json -InputObject $valid -Compress
Require (@(Read-ManagedAuditChanges $script:installedAudit).Count -eq 2) 'Windows PowerShell must decode two separate saved settings'
Restore-ManagedAuditPolicy 'mock-key'
Require ($script:policies[$removable] -eq 0 -and $script:policies[$pnpAudit] -eq 0 -and !$script:installedAudit) 'Both saved settings must be restored'
$single=ConvertTo-Json -InputObject $valid[0] -Compress
Require (@(Read-ManagedAuditChanges $single).Count -eq 1) 'Legacy single object must be accepted'
$wrapped=ConvertTo-Json -InputObject @($valid[0]) -Compress
Require (@(Read-ManagedAuditChanges $wrapped).Count -eq 1) 'A single object in an array must be accepted'
$script:policies[$removable]=3
$script:installedAudit=ConvertTo-Json -InputObject @($valid[0],@{Id='invalid';Before=0;Applied=1}) -Compress
$rejected=$false
try{Restore-ManagedAuditPolicy 'mock-key'}catch{$rejected=$true}
Require ($rejected -and $script:policies[$removable] -eq 3 -and $script:installedAudit) 'A malformed snapshot must be rejected before any policy change'
$script:installedAudit=$null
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
$project=Split-Path $PSScriptRoot -Parent
$fixture=Join-Path $env:TEMP ('UsbAuditDetect-'+[guid]::NewGuid().ToString('N'))
[void][IO.Directory]::CreateDirectory($fixture)
$legacy=Join-Path $fixture 'LocalUsbAudit'
$rust=Join-Path $fixture 'USB-Audit-Rust'
$catalogFile=Join-Path $fixture 'Installed-Releases.json'
$collector=Join-Path $legacy 'Collector.ps1'
$viewer=Join-Path $legacy 'viewer.html'
$archiveScript=Join-Path $legacy 'ArchiveAudit.ps1'
$marker=Join-Path $legacy 'installation.json'
try {
    [void][IO.Directory]::CreateDirectory($legacy)
    [void][IO.Directory]::CreateDirectory($rust)
    $catalog=Get-Content -LiteralPath (Join-Path $project 'Installed-Releases.json') -Raw -Encoding UTF8 | ConvertFrom-Json
    Require ($catalog.legacy.Count -eq 14 -and @($catalog.rust.PSObject.Properties).Count -eq 12) 'Historical releases missing from catalog'
    $body=(Get-Item Function:\Get-InstalledVersions).ScriptBlock.ToString().Replace('$PSScriptRoot', '$fixture')
    Set-Item Function:\Get-InstalledVersions ([scriptblock]::Create($body))
    function Assert-ProtectedPath {param($Target)}
    function Get-Service {param($Name,$ErrorAction) if($script:mockService){[pscustomobject]@{Name=$Name}}}
    function Get-ScheduledTask {param($TaskName,$TaskPath,$ErrorAction) if($script:mockTask){[pscustomobject]@{TaskName=$TaskName}}}
    $catalog | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $catalogFile -Encoding UTF8
    Require (@(Get-InstalledVersions $null $rust $legacy).Count -eq 0) 'Empty directories must not be treated as installed programs'
    [IO.File]::WriteAllText($collector,"collector"+[char]13+[char]10,[Text.UTF8Encoding]::new($true))
    [IO.File]::WriteAllText($viewer,'fixture report')
    [IO.File]::WriteAllText($marker,'{}')
    $collectorHash=Get-NormalizedScriptHash $collector
    $catalog.legacy=@(
        @{version='1.3.7';collector=$collectorHash;viewer='other'}
        @{version='1.3.8';collector=$collectorHash;viewer=(Get-NormalizedScriptHash $viewer)}
    )
    $catalog | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $catalogFile -Encoding UTF8
    $script:mockTask=$true
    $both=@(Get-InstalledVersions ([pscustomobject]@{InstallDir=$rust}) $rust $legacy)
    Require ($both.Count -eq 2) 'Coexisting installations must be listed separately'
    Require ($both[0].Family -eq 'rust' -and $both[0].Partial -and !$both[0].Version) 'A partial install must remain removable'
    Require ($both[1].Version -eq '1.3.8' -and !$both[1].Partial) 'Viewer must disambiguate builds with identical collectors'
    [IO.File]::WriteAllText($archiveScript,'fixture archive')
    $viewerHash=Get-NormalizedScriptHash $viewer
    $catalog.legacy=@(
        @{version='1.3.3';collector=$collectorHash;viewer=$viewerHash;archive='other'}
        @{version='1.3.4';collector=$collectorHash;viewer=$viewerHash;archive=(Get-NormalizedScriptHash $archiveScript)}
    )
    $catalog | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $catalogFile -Encoding UTF8
    $archiveMatch=@(Get-InstalledVersions $null $rust $legacy)
    Require ($archiveMatch[0].Version -eq '1.3.4') 'Archive script must disambiguate identical collectors and viewers'
    [IO.File]::WriteAllText($viewer,'modified report')
    $unknown=@(Get-InstalledVersions $null $rust $legacy)
    Require ($unknown.Count -eq 1 -and $unknown[0].Family -eq 'legacy' -and !$unknown[0].Version) 'Modified builds must retain the family without a false version'
} finally {
    foreach($file in $catalogFile,$collector,$viewer,$marker,$archiveScript){if([IO.File]::Exists($file)){[IO.File]::Delete($file)}}
    [IO.Directory]::Delete($legacy)
    [IO.Directory]::Delete($rust)
    [IO.Directory]::Delete($fixture)
}
'PASS: USB diagnostics, audit rollback, report freshness, version selection, coexistence and partial installation'
