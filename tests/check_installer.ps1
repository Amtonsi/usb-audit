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
Write-Output 'Проверено сохранение исходного состояния задания архива после прерванного обновления.'
