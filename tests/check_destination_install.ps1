# Временные каталоги создаются на NTFS. Чтение и запись SACL выполняются в памяти.
$ErrorActionPreference='Stop'
$src=Join-Path (Split-Path $PSScriptRoot) 'src'
. (Join-Path $src 'Access.ps1')
$code=[IO.File]::ReadAllText((Join-Path $src 'DestinationAudit.ps1'))
$read='[IO.Directory]::GetAccessControl($path,[Security.AccessControl.AccessControlSections]::Audit)'
$write='[IO.Directory]::SetAccessControl($path,$sec)'
$code=$code.Replace($read,'(Read-TestSecurity $path)').Replace($write,'Write-TestSecurity $path $sec')
if ($code.Contains('::SetAccessControl(') -or $code.Contains('::GetAccessControl(')) {throw 'Проверка не должна обращаться к системной SACL.'}
. ([scriptblock]::Create($code))

$rules=[Collections.Generic.Dictionary[string,string]]::new([StringComparer]::OrdinalIgnoreCase)
$failRead=$null
function Read-TestSecurity([string]$Path) {
    if ([string]::Equals($Path,$script:failRead,[StringComparison]::OrdinalIgnoreCase)) {throw 'Test: busy'}
    $security=[Security.AccessControl.DirectorySecurity]::new()
    if ($rules.ContainsKey($Path)) {
        $security.SetSecurityDescriptorSddlForm($rules[$Path],[Security.AccessControl.AccessControlSections]::Audit)
    }
    return $security
}
function Write-TestSecurity([string]$Path,$Security) { $rules[$Path]=Get-UsbAuditDescriptor $Security }
function Get-Partition([string]$DriveLetter) { $DriveLetter }
function Get-Disk { process { [pscustomobject]@{BusType='SATA'} } }
function Set-GuardedFile([string]$Path,[string]$Sddl) { [IO.File]::Create($Path).Dispose() }

$root=Join-Path ([IO.Path]::GetTempPath()) ('UsbAudit-Destination-QA-'+[guid]::NewGuid().ToString('N'))
$appDir=Join-Path $root 'settings'
# Одно имя содержит букву й, второе — букву и со следующим комбинируемым знаком.
$nfc=Join-Path $root ('test-'+[char]0x439)
$nfd=Join-Path $root ('test-'+[char]0x438+[char]0x306)
try {
    foreach ($path in $appDir,$nfc,$nfd) { [void][IO.Directory]::CreateDirectory($path) }
    if ([IO.Directory]::GetDirectories($root).Count -ne 3) {throw 'Для проверки нужны два разных имени на NTFS.'}
    Set-UsbDestinationAudit $appDir @($nfc,$nfd,$nfc.ToUpperInvariant())
    $cfg=Read-UsbDestinationSettings $appDir
    if (@($cfg.folders).Count -ne 2 -or !$rules.ContainsKey($nfc) -or !$rules.ContainsKey($nfd)) {
        throw "Установлены правила для $(@($cfg.folders).Count) из 2 разных каталогов."
    }
    Set-UsbDestinationAudit $appDir @()
    $cfg=Read-UsbDestinationSettings $appDir
    if (@($cfg.folders).Count -ne 2) {throw 'Повторная установка изменила список папок.'}
    $failRead=$cfg.folders[1].path
    try { Remove-UsbDestinationAudit $appDir; throw 'Ожидалось прерывание восстановления.' }
    catch { if ($_.Exception.Message -ne 'Test: busy') {throw} }
    $cfg=Read-UsbDestinationSettings $appDir
    if (@($cfg.folders).Count -ne 1 -or ![string]::Equals($cfg.folders[0].path,$failRead,[StringComparison]::OrdinalIgnoreCase)) {
        throw 'После прерывания потеряна запись о втором каталоге.'
    }
    $failRead=$null
    Remove-UsbDestinationAudit $appDir
    if ($rules[$nfc] -ne 'S:' -or $rules[$nfd] -ne 'S:' -or [IO.File]::Exists((Join-Path $appDir 'destinations.json'))) {
        throw 'Повторное восстановление не вернуло исходные правила.'
    }
    'Проверены разные Unicode-имена на NTFS, повтор имени в другом регистре, обновление и восстановление после прерывания.'
} finally {
    $configFile=Join-Path $appDir 'destinations.json'
    if ([IO.File]::Exists($configFile)) { [IO.File]::Delete($configFile) }
    foreach ($path in $nfc,$nfd,$appDir,$root) {
        if ([IO.Directory]::Exists($path)) { [IO.Directory]::Delete($path,$false) }
    }
}
