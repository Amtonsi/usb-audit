# Проверяем прерванное обновление с временным файлом и имитацией Планировщика.
$ErrorActionPreference='Stop'
$source=Join-Path $PSScriptRoot '..\src\Install.ps1'
$tokens=$null; $errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile($source,[ref]$tokens,[ref]$errors)
if ($errors.Count) { throw $errors[0].Message }
$setup=$ast.EndBlock.Statements | Where-Object { $_ -is [Management.Automation.Language.TryStatementAst] -and $_.Body.Extent.Text.Contains('$priorMaintenance = Get-ScheduledTask') }
$body=$setup.Body.Extent.Text
$start=$body.IndexOf('$priorMaintenance = Get-ScheduledTask',[StringComparison]::Ordinal)
$end=$body.IndexOf('$priorCollector = Get-ScheduledTask',[StringComparison]::Ordinal)
if ($start -lt 0 -or $end -le $start) { throw 'Не найдены проверяемые этапы обновления.' }
$attempt=[scriptblock]::Create("try {`n"+$body.Substring($start,$end-$start)+"`n} finally "+$setup.Finally.Extent.Text)

function Get-ScheduledTask { param($TaskPath,$TaskName,$ErrorAction) $script:task }
function Disable-ScheduledTask { param($InputObject) $script:task.State='Disabled' }
function Enable-ScheduledTask { param($InputObject) $script:task.State='Ready' }
function New-Object { param($ComObject) if ($ComObject -ne 'Schedule.Service') { throw 'Unexpected COM object' }; $script:schedulerFixture }
function Assert-RegularPath { param($Path) }
function Enter-FileLock { param($Path) [IO.File]::Open($Path,'Open','ReadWrite','None') }

$stage=Join-Path ([IO.Path]::GetTempPath()) ('usb-audit-setup-qa-'+[guid]::NewGuid().ToString('N'))
[void][IO.Directory]::CreateDirectory($stage)
$path=Join-Path $stage 'worker.lock'
$holder=[IO.File]::Open($path,'CreateNew','ReadWrite','None')
$controlTask='LocalUsbAuditMaintenance'
$script:schedulerFixture=[pscustomobject]@{}
$script:schedulerFixture | Add-Member ScriptMethod Connect {}
$script:schedulerFixture | Add-Member ScriptMethod GetRunningTasks {param($flags) if ($script:inFlight) { [pscustomobject]@{Path=('\'+$controlTask)} } }
try {
    foreach ($state in 'Ready','Disabled') {
        foreach ($script:inFlight in $false,$true) {
            $script:task=[pscustomobject]@{State=$state}
            $setupLock=[IO.MemoryStream]::new()
            $failure=$null
            try { & $attempt } catch { $failure=$_.Exception.GetBaseException() }
            if (!$failure -or $setupLock.CanRead) { throw 'Прерывание установки не проверено.' }
            if ($script:inFlight) {
                if ($failure.Message -notlike 'Обслуживание архива уже выполняется.*') { throw $failure }
            } elseif ($failure -isnot [IO.IOException]) { throw $failure }
            if ($script:task.State -ne $state) { throw "После прерванного обновления ожидалось $state, получено $($script:task.State): $($failure.Message)" }
        }
    }
} finally {
    $holder.Dispose()
    [IO.File]::Delete($path)
    [IO.Directory]::Delete($stage)
}
# Ошибка уже после выключения старого задания, перед первой сменой прав.
$end=$body.IndexOf('    $config = [ordered]@{',[StringComparison]::Ordinal)
$attempt=[scriptblock]::Create("try {"+$body.Substring($start,$end-$start)+"} finally "+$setup.Finally.Extent.Text)
$script:inFlight=$false
$collectorTask='fixture-collector'
function Get-ScheduledTask { param($TaskPath,$TaskName,$ErrorAction) if ($TaskName -eq $controlTask) { $script:task } }
function Get-LocalGroup { param($Name,$ErrorAction) [pscustomobject]@{SID=[pscustomobject]@{Value='fixture-sid'}} }
function Set-GuardedDirectory { throw 'Fixture: ACL failure' }
foreach ($initial in 'Ready','Disabled') {
    $script:task=[pscustomobject]@{State=$initial}
    $setupLock=[IO.MemoryStream]::new()
    try { & $attempt; throw 'Ожидалась ошибка прав доступа.' }
    catch { if ($_.Exception.Message -ne 'Fixture: ACL failure') { throw } }
    if ($setupLock.CanRead -or $script:task.State -ne $initial) {
        throw 'Ошибка прав оставила существующее архивирование в другом состоянии.'
    }
}

# Ошибка после регистрации нового задания, но до подтверждения новой конфигурации.
$from=$body.IndexOf('    $adminPrincipal = New-ScheduledTaskPrincipal',[StringComparison]::Ordinal)
$to=$body.IndexOf('    $lockedWorker.Dispose()',$from,[StringComparison]::Ordinal)
$attempt=[scriptblock]::Create("try {"+$body.Substring($from,$to-$from)+"} finally "+$setup.Finally.Extent.Text)
$script:worker=[pscustomobject]@{Xml='old XML';Acl='old DACL'}
$script:worker | Add-Member ScriptMethod GetSecurityDescriptor {param($sections) $this.Acl}
$script:worker | Add-Member ScriptMethod SetSecurityDescriptor {param($acl,$flags) $this.Acl=$acl}
$script:schedulerFixture | Add-Member ScriptMethod GetFolder {param($path) $this}
$script:schedulerFixture | Add-Member ScriptMethod GetTask {param($task) $script:worker}
$scheduler=$script:schedulerFixture
function New-ScheduledTaskPrincipal {}
function New-ScheduledTaskAction {}
function New-ScheduledTaskSettingsSet { param([switch]$Disable,[switch]$AllowStartIfOnBatteries,[switch]$DontStopIfGoingOnBatteries,[switch]$StartWhenAvailable,[string]$MultipleInstances,$ExecutionTimeLimit) }
function Register-ScheduledTask {
    param($TaskPath,$TaskName,$Action,$Trigger,$Principal,$Settings,[switch]$Force,$Xml)
    $script:worker.Xml=if ($Xml) {$Xml} else {'new XML'}
    $script:worker.Acl='default DACL'
    $script:task.State='Disabled'
    $script:task
}
function Get-SelectedLocalAdmin { }
function Save-Config { throw 'Fixture: failed to commit settings' }
$setupLock=[IO.MemoryStream]::new()
$priorMaintenance=$script:task
$restorePriorMaintenance=$true
$app=$PSScriptRoot
try { & $attempt; throw 'Ожидалась ошибка публикации настроек.' }
catch { if ($_.Exception.Message -ne 'Fixture: failed to commit settings') { throw } }
if ($setupLock.CanRead -or $script:worker.Xml -ne 'old XML' -or $script:worker.Acl -ne 'old DACL' -or $script:task.State -ne 'Ready') {
    throw 'Прежние XML, DACL или состояние задания не восстановлены.'
}

# Запуск сборщика может оставить оборванный хвост JSON при аварии.
# Выполняем тот же блок цикла, который установщик использует для чтения метки.
$readiness=$setup.Find({param($node)
    $node -is [Management.Automation.Language.DoUntilStatementAst] -and
        $node.Body.Extent.Text.Contains('Get-Content -LiteralPath $active')
},$true)
if (!$readiness) { throw 'Не найден цикл готовности установщика.' }
& {
    function Start-Sleep {}
    function Get-Content {
        '{"type":"status","key":"ready","time":'
        '{"type":"status","key":"ready","time":"incomplete"}'
        (@{type='status';key='ready';time=([datetimeoffset]::UtcNow.ToString('o'))} | ConvertTo-Json -Compress)
    }
    $active='fixture'
    $start=[datetime]::UtcNow.AddSeconds(-1)
    $deadline=[datetime]::UtcNow.AddSeconds(-1)
    $ready=$false
    . ([scriptblock]::Create($readiness.Extent.Text))
    if (!$ready) {throw 'Оборванная метка помешала обнаружить готовность сборщика.'}
}
Write-Output 'Проверено сохранение исходного состояния задания архива после прерванного обновления.'
