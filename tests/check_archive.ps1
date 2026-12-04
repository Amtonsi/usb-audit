# Синтетические события и локальные временные файлы. Прав администратора не требуется.
$ErrorActionPreference = 'Stop'
. (Join-Path (Split-Path $PSScriptRoot) 'src\Access.ps1')
. (Join-Path (Split-Path $PSScriptRoot) 'src\ArchiveAudit.ps1')
$archives = 'C:\example\Archive'
$name = 'usb-20261124T195542Z-0123456789abcdef0123456789abcdef.jsonl'
$path = Join-Path $archives $name
function Get-Record([int]$EventId,[string]$Object,[string]$Mask,[bool]$Failure) {
    $values = @{ObjectType='File';ObjectName=$Object;AccessMask=$Mask;SubjectUserSid='S-1-5-18'
        SubjectUserName='demo';SubjectDomainName='EXAMPLE';ProcessName='test.exe'}
    ConvertFrom-ArchiveSecurityEvent $EventId $values $Failure $archives
}
function Assert-True([bool]$Ok,[string]$Case) { if (!$Ok) { throw "Не прошла проверка: $Case" } }
$write = Get-Record 4663 $path '0x2' $false
Assert-True ($write.action -eq 'Запись данных' -and $write.archive -eq $name -and
    $write.account -eq 'EXAMPLE\demo' -and $write.result -eq 'Право доступа использовано') 'запись данных'
$deny = Get-Record 4656 $path '0x10000' $true
Assert-True ($deny.action -match 'Удаление' -and $deny.result -eq 'Отказано в доступе') 'отказ при удалении'
$opened = Get-Record 4656 $path '0x10000' $false
Assert-True ($opened.result -eq 'Доступ запрошен и разрешён') 'выданное разрешение не означает удаление'
$parent = Get-Record 4663 $archives '0x40' $false
Assert-True ($parent.archive -eq '(каталог архивов)' -and $parent.action -match 'Удаление') 'удаление через родителя'
$writeAcl = Get-Record 4663 $path '0xc0000' $false
Assert-True ($writeAcl.action -match 'разрешений') 'изменение прав'
Assert-True ($null -eq (Get-Record 4663 $path '0x120089' $false)) 'чтение исключено'
Assert-True ($null -eq (Get-Record 4663 ($archives+'-copy\other.jsonl') '0x2' $false)) 'соседний каталог'
Assert-True ($null -eq (Get-Record 4663 ($archives+'\..\other.jsonl') '0x2' $false)) 'выход из каталога'
Assert-True ($null -eq (Get-Record 4663 $path 'bogus' $false)) 'недействительная маска'
Assert-True ($null -eq (Get-Record 4660 $path '0x10000' $false)) 'неподдерживаемое событие'
Assert-True ((Get-Record 4656 ('\??\'+$path) '0x2' $true).archive -eq $name) 'NT префикс буквы'
$script:archiveScopeRoots += '\Device\HarddiskVolume99\example\Archive','\\?\Volume{deadbeef}\example\Archive'
Assert-True ((Get-Record 4656 ('\Device\HarddiskVolume99\example\Archive\'+$name) '0x2' $true).archive -eq $name) 'NT имя тома'
Assert-True ((Get-Record 4656 ('\??\Volume{deadbeef}\example\Archive\'+$name) '0x2' $true).archive -eq $name) 'GUID тома'
# Пустое или неполное правило не проходит проверку. Полный наследуемый SACL
# проверяем на дескрипторе в памяти без изменения разрешений тестового компьютера.
$descriptor = [Security.AccessControl.DirectorySecurity]::new()
Assert-True (!(Test-ArchiveAuditRule $descriptor $true)) 'пустой SACL'
$everyone = [Security.Principal.SecurityIdentifier]::new('S-1-1-0')
$rule = [Security.AccessControl.FileSystemAuditRule]::new($everyone,[Security.AccessControl.FileSystemRights]0xd0156,
    [Security.AccessControl.InheritanceFlags]'ObjectInherit,ContainerInherit',[Security.AccessControl.PropagationFlags]::None,
    [Security.AccessControl.AuditFlags]'Success,Failure')
$descriptor.AddAuditRule($rule)
Assert-True (Test-ArchiveAuditRule $descriptor $true) 'успех и отказ унаследованы всеми архивами'
# Проверяем запись и корреляцию этапов, сохраняя уже существующие данные.
$base = [IO.Directory]::CreateDirectory((Join-Path ([IO.Path]::GetTempPath()) ('usb-audit-test-'+[guid]::NewGuid().ToString('N'))))
$active = Join-Path $base.FullName 'test.jsonl'
$lockFile = Join-Path $base.FullName 'lock'
try {
    [IO.File]::WriteAllText($active,'{"prior":true}',$utf8)
    [IO.File]::WriteAllText($lockFile,'',$utf8)
    Write-ArchiveOperationRecord 'Удаление архива' $name 'Запрошено в программе' 'abc' 'requested'
    Write-ArchiveOperationRecord 'Удаление архива' $name 'Проверка учётной записи отклонена' 'abc' 'auth'
    $rows = @(Get-Content -Encoding UTF8 -LiteralPath $active | Where-Object { $_ } | ForEach-Object {$_ | ConvertFrom-Json})
    Assert-True ($rows.Count -eq 3 -and $rows[0].prior -and $rows[1].requestId -eq $rows[2].requestId -and
        $rows[1].uid -ne $rows[2].uid -and $rows[1].type -eq 'archiveAudit' -and $rows[1].actorSid -and
        $rows[2].path -eq $path) 'журнал этапов'
} finally {
    [IO.File]::Delete($active)
    [IO.File]::Delete($lockFile)
    $base.Delete()
}
Write-Output 'Проверки аудита архивов пройдены.'


# После очистки Application номер может совпасть со старым курсором.
$root='C:\example'
$since=[datetime]::UtcNow.AddMinutes(-5)
$original=[datetime]::UtcNow.AddMinutes(-1)
$state=[pscustomobject]@{baselineSince=$since.ToString('o');archiveUiCursor=10L;archiveUiCursorTime=$original.ToString('o')}
$script:uiRecords=[Collections.Generic.List[object]]::new()
function Add-Notice { param($Key,$Message) }
function New-Entry { param($Type,$Time,$Fields) $script:uiRecords.Add($Fields) }
$script:fixtureEvents=@()
function New-ArchiveFixtureRecord($id,$time,$eventId=0) {
    $entry=[pscustomobject]@{RecordId=$id;TimeCreated=$time;Id=$eventId;Properties=@([pscustomobject]@{Value=$name});UserId=$null}
    $entry | Add-Member ScriptMethod Dispose {}
    $entry
}
function New-ArchiveEventReader([string]$XPath,[bool]$Reverse) {
    $queue=[Collections.Generic.Queue[object]]::new()
    if ($XPath -eq '*') {
        if ($script:fixtureEvents.Count) { $queue.Enqueue($script:fixtureEvents[-1]) }
    } elseif ($XPath -match '^.\[System\[EventRecordID\s*=\s*(\d+)') {
        $id=[long]$Matches[1]
        foreach ($event in $script:fixtureEvents) { if ($event.RecordId -eq $id) { $queue.Enqueue($event) } }
    } elseif ($XPath -match 'EventRecordID > (\d+)') {
        $after=[long]$Matches[1]
        foreach ($event in $script:fixtureEvents) { if ($event.RecordId -gt $after -and $event.Id -ge 4101) { $queue.Enqueue($event) } }
    } else { throw "Unexpected query: $XPath" }
    $reader=[pscustomobject]@{queue=$queue}
    $reader | Add-Member ScriptMethod ReadEvent { if ($this.queue.Count) { $this.queue.Dequeue() } }
    $reader | Add-Member ScriptMethod Dispose {}
    $reader
}
$script:fixtureEvents=@((New-ArchiveFixtureRecord 4 ($original.AddSeconds(30)) 4102),
    (New-ArchiveFixtureRecord 10 ($original.AddSeconds(31))))
$null=Read-UsbArchiveInterfaceEvents
Assert-True ($script:uiRecords.Count -eq 1 -and $script:uiRecords[0].recordId -eq 4) 'запись после очистки и повторного номера Application'
$null=Read-UsbArchiveInterfaceEvents
Assert-True ($script:uiRecords.Count -eq 1) 'обновление курсора Application без повторной записи'

# Журнал мог успеть перерасти прежний курсор до возобновления сбора.
$state.archiveUiCursorTime=$original.ToString('o')
$script:uiRecords.Clear()
$script:fixtureEvents+=New-ArchiveFixtureRecord 11 ($original.AddSeconds(32))
$null=Read-UsbArchiveInterfaceEvents
Assert-True ($script:uiRecords.Count -eq 1 -and $state.archiveUiCursor -eq 11) 'сброс курсора Application после его повторного использования'


# Выполняем штатную ротацию на NTFS, имитируя права без изменения политик Windows.
$repo=Split-Path $PSScriptRoot
$tokens=$null; $errors=$null
$maintenanceAst=[Management.Automation.Language.Parser]::ParseFile((Join-Path $repo 'src\Maintenance.ps1'),[ref]$tokens,[ref]$errors)
if ($errors) { throw $errors[0] }
foreach ($name in 'Read-Message','Read-Tolerant','Save-Message','Publish-UsbArchive','Invoke-Worker','Copy-ArchiveRemainder','Complete-ArchiveCutover','Complete-ArchiveBeforeDeletion') {
    $definition=$maintenanceAst.Find({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $name},$true)
    if ($definition) { . ([scriptblock]::Create($definition.Extent.Text)) }
}
function Set-GuardedFile([string]$Path,[string]$Sddl) {
    if (![IO.File]::Exists($Path)) { [IO.File]::WriteAllBytes($Path,[byte[]]@()) }
}
function Set-ArchiveAuditRule([string]$Path) {}
$base=Join-Path ([IO.Path]::GetTempPath()) ('UsbAudit-Rotation-'+[guid]::NewGuid().ToString('N'))
$data=Join-Path $base 'Data'
$active=Join-Path $data 'Active\events.jsonl'
$archiveFolder=Join-Path $data 'Archive'
$archives=$archiveFolder
$stage=Join-Path $base 'Maintenance'
$lockFile=Join-Path $stage 'journal.lock'
$snapshot=Join-Path $base 'report.html'
$meta=Join-Path $stage 'fixture-settings.json'
$requestFile=Join-Path $stage 'fixture-request.json'
$responseFile=Join-Path $stage 'fixture-response.json'
$workerLock=Join-Path $stage 'worker.lock'
$intentFile=Join-Path $stage 'fixture-intent.json'
$failedArchive=Join-Path $archives 'usb-20261204T000000Z-0123456789abcdef0123456789abcdef.jsonl'
$target=Join-Path $archives 'usb-20261204T000001Z-fedcba9876543210fedcba9876543210.jsonl'
$legacy=Join-Path $archives 'usb-20261204T000002Z-0123456789abcdef0123456789abcdef.jsonl'
$pending=Join-Path $stage ((Split-Path $legacy -Leaf)+'.pending')
$history='{"type":"status","uid":"rotation-qa","time":"2026-12-04T00:00:00Z","message":"Before rotation"}'
$config=@{readersSid='S-1-5-32-545';custodianSid='S-1-5-32-544';taskSid='S-1-5-19'}
try {
    foreach ($directory in (Split-Path $active),$archives,$stage) { [void][IO.Directory]::CreateDirectory($directory) }
    [IO.File]::WriteAllText($active,$history)
    [IO.File]::WriteAllBytes($lockFile,[byte[]]@())
    $reader=[IO.File]::Open($active,'Open','Read','ReadWrite')
    $blocked=$false
    try { Publish-UsbArchive $failedArchive $config }
    catch [IO.IOException] { $blocked=$true }
    finally { $reader.Dispose() }
    Assert-True ($blocked -and [IO.File]::ReadAllText($active) -ceq $history -and
        [IO.File]::ReadAllText($failedArchive) -ceq $history) 'сбой замены сохраняет старый журнал и опубликованный архив'
    $tail=[Environment]::NewLine+$history.Replace('rotation-qa','after-cutover-qa')
    [IO.File]::AppendAllText($active,$tail)
    $identity='S-1-5-18'
    $archivePattern='\Ausb-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{32}\.jsonl\z'
    [IO.File]::WriteAllText($meta,($config | ConvertTo-Json -Compress))
    [IO.File]::WriteAllText($requestFile,(@{id='0123456789abcdef0123456789abcdef';action='Rotate';archive=(Split-Path $failedArchive -Leaf)} | ConvertTo-Json -Compress))
    [IO.File]::WriteAllBytes($workerLock,[byte[]]@())
    [IO.File]::WriteAllBytes($responseFile,[byte[]]@())
    function Set-RequestPaths($Settings) {}
    function Confirm-JobActor($Job,$Settings) {}
    function Get-CustodianAccount($Settings) { 'QA\Administrator' }
    function Write-Ops([int]$Id,[string]$Message) {}
    function Write-ArchiveOperationRecord {}
    Invoke-Worker
    $result=Get-Content -LiteralPath $responseFile -Raw | ConvertFrom-Json
    Assert-True ($result.status -eq 'ok' -and [IO.File]::ReadAllText($active) -ceq $tail -and
        [IO.File]::ReadAllText($failedArchive) -ceq $history) 'повтор операции завершает ротацию и сохраняет новые записи'
    [IO.File]::WriteAllBytes($responseFile,[byte[]]@())
    Invoke-Worker
    $result=Get-Content -LiteralPath $responseFile -Raw | ConvertFrom-Json
    Assert-True ($result.status -eq 'ok' -and [IO.File]::ReadAllText($active) -ceq $tail) 'повтор после замены не трогает новые записи'
    [IO.File]::Delete($failedArchive)
    [IO.File]::WriteAllText($active,$history)
    $reader=[IO.File]::Open($active,'Open','Read','ReadWrite')
    try { Publish-UsbArchive $failedArchive $config; throw 'Активный журнал должен быть занят.' }
    catch [IO.IOException] {}
    finally { $reader.Dispose() }
    [IO.File]::WriteAllText($active,$tail)
    $rejected=$false
    try { Publish-UsbArchive $target $config }
    catch { $rejected=$_.Exception.Message -like '*Журнал сохранён*' }
    Assert-True ($rejected -and ![IO.File]::Exists($target) -and [IO.File]::ReadAllText($active) -ceq $tail) 'активный файл с другим содержимым сохранён'
    [IO.File]::WriteAllText($active,$history+$tail)
    Publish-UsbArchive $target $config
    Assert-True ((Get-Item -LiteralPath $active).Length -eq 0 -and [IO.File]::ReadAllText($target) -ceq $tail -and
        [IO.File]::ReadAllText($failedArchive) -ceq $history) 'запрос с новым номером не дублирует записи закрываемого архива'
    [IO.File]::WriteAllText($pending,$history.Replace('rotation-qa','legacy-qa'))
    Restore-UsbPendingArchives $config
    Assert-True (![IO.File]::Exists($pending) -and [IO.File]::Exists($legacy)) 'возврат архива предыдущей версии'
    & (Join-Path $repo 'src\Report.ps1') -DataRoot $data -OutputPath $snapshot -NoOpen -RequireComplete | Out-Null
    $logs=@(foreach ($block in [regex]::Matches([IO.File]::ReadAllText($snapshot),'class="log-source"[^>]*>([^<]*)</script>')) {
        [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($block.Groups[1].Value))
    })
    Assert-True (($logs -contains $history) -and ($logs -contains $history.Replace('rotation-qa','legacy-qa'))) 'оба журнала в полном отчёте'
    # Ответственный удаляет опубликованный архив до завершения замены активного файла.
    [IO.File]::Delete($failedArchive)
    [IO.File]::WriteAllText($active,$history)
    $reader=[IO.File]::Open($active,'Open','Read','ReadWrite')
    try { Publish-UsbArchive $failedArchive $config; throw 'Активный журнал должен быть занят.' }
    catch [IO.IOException] {}
    finally { $reader.Dispose() }
    [IO.File]::WriteAllBytes($intentFile,[byte[]]@())
    [IO.File]::WriteAllText($requestFile,(@{id='22222222222222222222222222222222';action='Delete';archive=(Split-Path $failedArchive -Leaf)} | ConvertTo-Json -Compress))
    [IO.File]::WriteAllText($active,$tail)
    Invoke-Worker
    $result=Get-Content -LiteralPath $responseFile -Raw | ConvertFrom-Json
    Assert-True ($result.status -eq 'error' -and [IO.File]::Exists($failedArchive) -and
        [IO.File]::ReadAllText($active) -ceq $tail) 'при несверяемом журнале архив остаётся на месте'
    [IO.File]::WriteAllText($active,$history+$tail)
    [IO.File]::WriteAllText($requestFile,(@{id='33333333333333333333333333333333';action='Delete';archive=(Split-Path $failedArchive -Leaf)} | ConvertTo-Json -Compress))
    Invoke-Worker
    $result=Get-Content -LiteralPath $responseFile -Raw | ConvertFrom-Json
    Assert-True ($result.status -eq 'ok' -and ![IO.File]::Exists($failedArchive) -and
        [IO.File]::ReadAllText($active) -ceq $tail) 'удалённые записи не остаются в активном журнале, новые сохранены'
} finally {
    foreach ($file in $snapshot,$active,$failedArchive,$target,$legacy,$pending,$lockFile,
        $meta,$requestFile,$responseFile,$workerLock,$intentFile,($intentFile+'.tmp'),(Join-Path $stage 'rotation.json'),(Join-Path $stage 'rotation.json.tmp'),
        (Join-Path $stage 'next.journal'),(Join-Path $stage 'archive-copy.tmp')) { if ([IO.File]::Exists($file)) { [IO.File]::Delete($file) } }
    foreach ($directory in (Split-Path $active),$archives,$stage,$data,$base) {
        if ([IO.Directory]::Exists($directory)) { [IO.Directory]::Delete($directory) }
    }
}
Write-Output 'Проверены публикация архива, ошибка замены активного журнала и восстановление прежней истории.'
