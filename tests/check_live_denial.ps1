#requires -version 5.1
#requires -RunAsAdministrator
[CmdletBinding()]
param([Parameter(Mandatory)][string]$DeviceId,[Parameter(Mandatory)][string]$ResultPath)
$ErrorActionPreference='Stop'
# Натурный тест политики установки для одного экземпляра. Пакеты драйверов и данные тома сохраняются.
$src=(Resolve-Path (Join-Path $PSScriptRoot '..\src')).Path
$text=[IO.File]::ReadAllText((Join-Path $src 'Collector.ps1'))
$text=$text.Substring(0,$text.IndexOf('$instanceFile=Join-Path')).Replace('$PSScriptRoot',("'"+$src.Replace("'","''")+"'"))
. ([scriptblock]::Create($text))
$script:pending=New-Object 'Collections.Generic.List[object]'
$script:lastNotice=@{}
$state=[pscustomobject]@{sessions=@();cursor=-1L;cursorTime=$null;baselineSince=Get-UtcText ([datetime]::UtcNow);logEpoch=[guid]::NewGuid().ToString()}
Initialize-TransferQueue
$initial=Get-UsbSnapshot
if ($DeviceId -notlike 'USBSTOR\Disk*' -or !$initial.ContainsKey($DeviceId)) { throw 'Тестовый USB-диск отсутствует' }
$disk=$initial[$DeviceId]
$letter=$disk.volumes | Where-Object letter | Select-Object -First 1 -ExpandProperty letter
if (!$letter -or !(Test-Path -LiteralPath ($letter+'\') -PathType Container)) { throw 'Нет исходного доступа к тестовому USB-диску' }
$base='HKLM:\SOFTWARE\Policies\Microsoft\Windows\DeviceInstall'
$policy=Join-Path $base 'Restrictions'
$list=Join-Path $policy 'DenyInstanceIDs'
$hadBase=Test-Path -LiteralPath $base
$hadPolicy=Test-Path -LiteralPath $policy
if ((Test-Path -LiteralPath $list) -or ($hadPolicy -and
    (Get-Item -LiteralPath $policy).Property -match '^DenyInstanceIDs')) { throw 'Существует политика запрета экземпляров. Проверка остановлена до изменения настроек.' }
$auditGuid='/subcategory:{0CCE9248-69AE-11D9-BED3-505054503030}'
$check=[IO.File]::ReadAllText((Join-Path $src 'Check.ps1'))
$policyCode=$check.Substring($check.IndexOf("if (-not ('LocalUsbAudit.CheckPolicy'"))
. ([scriptblock]::Create($policyCode.Substring(0,$policyCode.IndexOf('foreach ($policy in'))))
function Get-PnpAuditFlags { [LocalUsbAudit.CheckPolicy]::Flags([guid]'0CCE9248-69AE-11D9-BED3-505054503030') }
$before=Get-PnpAuditFlags
$start=[datetime]::UtcNow
Refresh-Inventory $initial @() $start
$result=[ordered]@{computer=$env:COMPUTERNAME;deviceId=$DeviceId;serial=$disk.serial;initialRead=0;phase='baseline';denied=$false
    auditBefore=$before;hadPolicy=$hadPolicy;hadBase=$hadBase;restored=$false}
function Save-TestResult { [IO.File]::WriteAllText($ResultPath,($result | ConvertTo-Json -Depth 9),$utf8) }
Save-TestResult
try {
    if (!($before -band 1)) {
        & auditpol.exe /set $auditGuid /success:enable | Out-Null
        if ($LASTEXITCODE) { throw 'Не удалось включить аудит PnP' }
        $changedAudit=$true
    }
    if (!$hadPolicy) { $null=New-Item -Path $policy -Force }
    $null=New-Item -Path $list
    $madeList=$true
    $null=New-ItemProperty -LiteralPath $list -Name '1' -Value $DeviceId -PropertyType String
    $null=New-ItemProperty -LiteralPath $policy -Name DenyInstanceIDs -Value 1 -PropertyType DWord
    $madeSwitch=$true
    $result.phase='testing';Save-TestResult
    # Штатное удаление только узла PnP без /force. Windows может отказать при занятом устройстве.
    & pnputil.exe /remove-device $DeviceId | Out-Null
    if ($LASTEXITCODE -notin 0,3010) { throw "Windows отклонила снятие тестового устройства ($LASTEXITCODE)" }
    $result.removalExit=$LASTEXITCODE
    $removed=$true
    & pnputil.exe /scan-devices | Out-Null
    if ($LASTEXITCODE) { throw 'Не удалось запустить поиск устройства' }
    for ($i=0;$i -lt 20;$i++) {
        $now=[datetime]::UtcNow
        Refresh-Inventory (Get-UsbSnapshot) @() $now
        Import-SecurityEvents $now
        $result.record=$script:pending | Where-Object { $_.type -eq 'deviceDenied' -and $_.deviceId -eq $DeviceId -and $_.basis -like '*6423*' } | Select-Object -First 1
        if ($result.record) { $result.denied=$true;break }
        Start-Sleep -Seconds 1
    }
} catch { $result.error=$_.Exception.Message }
finally {
    if ($madeSwitch) { Remove-ItemProperty -LiteralPath $policy -Name DenyInstanceIDs }
    if ($madeList) {
        if ('1' -in (Get-Item -LiteralPath $list).Property) { Remove-ItemProperty -LiteralPath $list -Name '1' }
        if (!(Get-Item -LiteralPath $list).ValueCount -and !(Get-Item -LiteralPath $list).SubKeyCount) { Remove-Item -LiteralPath $list }
    }
    foreach ($item in @(@{path=$policy;existed=$hadPolicy},@{path=$base;existed=$hadBase})) {
        if (!$item.existed -and (Test-Path -LiteralPath $item.path)) {
            $key=Get-Item -LiteralPath $item.path
            if (!$key.ValueCount -and !$key.SubKeyCount) { Remove-Item -LiteralPath $item.path }
        }
    }
    if ($changedAudit) { & auditpol.exe /set $auditGuid /success:disable | Out-Null }
    $result.auditAfter=Get-PnpAuditFlags
    $result.restored=($result.auditAfter -eq $before -and !(Test-Path -LiteralPath $list) -and
        (Test-Path -LiteralPath $policy) -eq $hadPolicy -and (Test-Path -LiteralPath $base) -eq $hadBase)
    $result.phase='recovering';Save-TestResult
    if ($removed) {
        # После отмены запрета удаляем лишь неработающий узел этого же экземпляра и обнаруживаем его снова.
        $dev=Get-PnpDevice -PresentOnly -InstanceId $DeviceId -ErrorAction SilentlyContinue
        if ($dev -and $dev.Status -ne 'OK') { & pnputil.exe /remove-device $DeviceId | Out-Null }
        & pnputil.exe /scan-devices | Out-Null
    }
    $result.finalRead=-1
    for ($i=0;$i -lt 20;$i++) {
        $snap=Get-UsbSnapshot
        if ($snap.ContainsKey($DeviceId)) {
            $v=$snap[$DeviceId].volumes | Where-Object letter | Select-Object -First 1
            if ($v -and (Test-Path -LiteralPath ($v.letter+'\') -PathType Container)) { $result.finalRead=0; break }
        }
        Start-Sleep -Seconds 1
    }
    $result.records=@($script:pending | Where-Object { $_.deviceId -eq $DeviceId -and $_.type -in 'deviceDenied','connect','disconnect','end_unknown' })
    $result.phase='finished';Save-TestResult
}
if (!$result.denied -or !$result.restored -or $result.finalRead -ne 0) { throw 'Проверьте результат теста и восстановление доступа' }
