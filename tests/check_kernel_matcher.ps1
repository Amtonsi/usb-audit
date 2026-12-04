$ErrorActionPreference = 'Stop'
$src = Join-Path (Split-Path $PSScriptRoot -Parent) 'src'
Add-Type -Path @((Join-Path $src 'KernelFileTrace.cs'),(Join-Path $src 'KernelTransferMatcher.cs'))
$pc = '\Device\HarddiskVolume1'
$usb = '\Device\HarddiskVolume2'
$t = [DateTime]::UtcNow.Ticks
$second = [TimeSpan]::TicksPerSecond
function New-Matcher {
    [UsbAuditTransferMatcher]::new([string[]]@($usb),[string[]]@($pc),999)
}
function Open-File($m,$obj,$path) { $m.OnFile(12,100,$t,$obj,0,$path,0) }
function Read-File($m,$obj,$who=100) { $m.OnFile(15,$who,$t,$obj,0,$null,8192) }
function Write-Usb($m,$obj,$who=100) { $m.OnFile(16,$who,$t+$second,$obj,0,$null,8192) }
foreach ($case in 'copy','sameName','otherProcess','noRead','reusedHandle','network','loss','ownProcess','keyOnly','laterRead','copyThenProbe','delayedDelivery') {
    $m = New-Matcher
    $from = "$pc\Произвольная папка\Вложенная\план.txt"
    $to = "$usb\Передача\план.txt"
    Open-File $m 10 $from
    Open-File $m 11 $to
    switch ($case) {
        'copy' {Read-File $m 10; Write-Usb $m 11}
        'laterRead' { Write-Usb $m 11; $m.OnFile(15,100,$t+3*$second,10,0,$null,8192) }
        'copyThenProbe' {
            Read-File $m 10; Write-Usb $m 11
            Open-File $m 22 "$pc\другая\план.txt"
            $m.OnFile(15,100,$t+3*$second,22,0,$null,8192)
        }
        'delayedDelivery' {Write-Usb $m 11; Read-File $m 10}
        'sameName' {Read-File $m 10; Write-Usb $m 11; Open-File $m 22 "$pc\другая\план.txt"; Read-File $m 22}
        'otherProcess' {Read-File $m 10; Write-Usb $m 11 121}
        'noRead' {Write-Usb $m 11}
        'reusedHandle' {$m.OnFile(14,100,$t,10,0,$null,0); Read-File $m 10; Write-Usb $m 11}
        'network' {Open-File $m 10 '\Device\Mup\srv\share\план.txt'; Read-File $m 10; Write-Usb $m 11}
        'loss' {Read-File $m 10; Write-Usb $m 11; $m.OnLoss()}
        'ownProcess' {Read-File $m 10 999; Write-Usb $m 11 999}
        'keyOnly' {$m.OnFile(10,100,$t,0,73,$from,0); $m.OnFile(15,100,$t,0,73,$null,8192); Write-Usb $m 11}
    }
    if ($m.Drain($t+2*$second).Length) {throw "Early attribution: $case"}
    $pairs = $m.Drain($t+20*$second)
    if ($case -in 'copy','keyOnly','copyThenProbe','delayedDelivery') {
        if ($pairs.Length -ne 1 -or $pairs[0].SourceNt -cne $from -or $pairs[0].DestinationNt -cne $to) {throw "Source or destination missing: $case"}
    } elseif ($pairs.Length) {throw "False attribution: $case"}
    if ($m.Drain($t+25*$second).Length) {throw "Duplicate: $case"}
}
# Частые обращения к одноимённым файлам другого приложения не должны
# лишать Проводник информации о каталоге его собственного файла.
$m = New-Matcher
for ($i=1; $i -le 40; $i++) {
    Open-File $m 50 "$pc\lib$i\index.js"
    Read-File $m 50 201
}
Open-File $m 10 "$pc\проекты\план.txt"
Open-File $m 11 "$usb\план.txt"
Read-File $m 10
Write-Usb $m 11
if ($m.TakeLoss() -or $m.Drain($t+20*$second).Length -ne 1) {throw 'Unrelated read saturation raised a warning or hid the copy'}
Write-Output 'ETW matcher: 13 source-path, ambiguity, timing, saturation, loss and identity cases passed.'
foreach ($case in 'overwrite','late','duplicate','both','ambiguous','wrongPid','gap','early','noRead','nonUsb','zeroId') {
    $m=New-Matcher
    $t=[DateTime]::UtcNow.Ticks
    $from="$pc\Документы\тест.exe"
    $to="$usb\ранее существующий\тест.exe"
    Open-File $m 20 $from
    Open-File $m 21 $to
    if ($case -ne 'noRead') {Read-File $m 20}
    if ($case -eq 'ambiguous') {Open-File $m 22 "$pc\Вторая\тест.exe";Read-File $m 22}
    if ($case -in 'both','duplicate') {Write-Usb $m 21}
    if ($case -eq 'late') {
        # Один опрос уже прошел; ядро позже ещё раз прочитало тот же источник.
        [void]$m.Drain($t+12*$second)
        $m.OnFile(15,100,$t+14*$second,20,0,$null,4096)
    }
    if ($case -eq 'duplicate') {
        $pairs=$m.Drain($t+12*$second)
        if ($pairs.Length -ne 1 -or !$pairs[0].HasKernelWrite) { throw 'Missing original ETW pair' }
    }
    if ($case -eq 'gap') {$m.OnLoss()}
    $pidOfWriter=if ($case -eq 'wrongPid') {115} else {100}
    $dest=if ($case -eq 'nonUsb') {$from} else {$to}
    $ticks=if ($case -eq 'early') {$t-2*$second} else {$t+$second}
    $id=if ($case -eq 'zeroId') {0} else {4123}
    $m.RecordAuditedUsbWrite($dest,$pidOfWriter,$ticks,$id)
    $pairs=$m.Drain($t+22*$second)
    if ($case -in 'overwrite','late','both') {
        if ($pairs.Length -ne 1 -or $pairs[0].SourceNt -cne $from -or $pairs[0].DestinationNt -cne $to -or
            $pairs[0].SecurityWriteId -ne 4123 -or $pairs[0].HasKernelWrite -ne ($case -eq 'both') -or
            $pairs[0].ReadTicks -ne $t) {throw "Invalid Security write pairing: $case"}
    } elseif ($pairs.Length) {throw "False Security write pairing: $case"}
}
Write-Output 'Named audited writes: overwrite, delayed delivery, read history, provenance, gaps, duplicates and ambiguity passed.'

# При смене Security очередь ядра ещё может содержать кандидатов со старыми номерами.
$m=New-Matcher
$t=[datetime]::UtcNow.Ticks
Open-File $m 1 "$pc\source\old.txt"
Open-File $m 2 "$usb\old.txt"
Open-File $m 3 "$pc\source\written.txt"
Open-File $m 4 "$usb\written.txt"
Read-File $m 1
Read-File $m 3
Write-Usb $m 4
$m.RecordAuditedUsbWrite("$usb\old.txt",100,$t+$second,1)
$m.RecordAuditedUsbWrite("$usb\written.txt",100,$t+$second,2)
$m.ResetAuditedWrites()
$pairs=$m.Drain($t+20*$second)
if ($pairs.Length -ne 1 -or $pairs[0].DestinationNt -ne "$usb\written.txt" -or
    !$pairs[0].HasKernelWrite -or $pairs[0].SecurityWriteId -ne 0) {
    throw 'Незавершённая ссылка на старый Security пережила смену журнала или вытеснила независимую пару.'
}
Write-Output 'Security reset preserved pending kernel evidence and removed stale audit references.'
# Одна запись большого файла продолжается несколько окон. Security может
# доставить её начало после последних блоков ETW или после выдачи результата.
$failures=@()
foreach ($case in 'single','ambiguousPending','ambiguousDrained') {
    $m=New-Matcher
    $t=[datetime]::UtcNow.Ticks
    $from="$pc\A\long.bin"; $to="$usb\long.bin"
    Open-File $m 1 $from
    Open-File $m 2 $to
    Read-File $m 1
    foreach ($offset in 1,7,13) { $m.OnFile(16,100,$t+$offset*$second,2,0,$null,8192) }
    if ($case -ne 'single') {
        Open-File $m 3 "$pc\B\long.bin"
        $m.OnFile(15,100,$t+12*$second,3,0,$null,8192)
    }
    if ($case -eq 'ambiguousDrained' -and $m.Drain($t+24*$second).Length) { throw 'Premature ambiguous pair' }
    $m.RecordAuditedUsbWrite($to,100,$t+$second,4188)
    $pairs=$m.Drain($t+26*$second)
    if ($case -eq 'single') {
        if ($pairs.Length -ne 1 -or !$pairs[0].HasKernelWrite -or $pairs[0].SecurityWriteId -ne 4188 -or
            $pairs[0].SourceNt -cne $from) { $failures+="single: expected one combined pair, got $($pairs.Length)" }
    } elseif ($pairs.Length) { $failures+="$case returned a source for an ambiguous write" }
    if ($case -eq 'ambiguousDrained') {
        $next="$pc\C\long.bin"
        Open-File $m 4 $next
        $m.OnFile(15,100,$t+29*$second,4,0,$null,8192)
        $m.OnFile(16,100,$t+30*$second,2,0,$null,8192)
        $pairs=$m.Drain($t+42*$second)
        if ($pairs.Length -ne 1 -or $pairs[0].SourceNt -cne $next) { throw 'Later independent write was suppressed' }
    }
}
if ($failures.Count) { throw ($failures -join '. ') }
Write-Output 'Long writes: delayed Security evidence merged, ambiguous sources suppressed before and after drain.'
# При заполнении лимита имён запись и её подтверждённый источник должны
# пережить посторонний поток. Дополнительные чтения идут от отдельного PID.
$m=New-Matcher
$t=[datetime]::UtcNow.Ticks
$from="$pc\A\test.bin"; $to="$usb\test.bin"
Open-File $m 1 $from
Read-File $m 1
for ($i=0;$i -lt 16500;$i++) {
    Open-File $m 2 "$pc\library\f$i.bin"
    Read-File $m 2 201
}
$m.RecordAuditedUsbWrite($to,100,$t+$second,6001)
$pairs=$m.Drain($t+20*$second)
if($m.TakeLoss() -or $pairs.Length -ne 1 -or $pairs[0].SecurityWriteId -ne 6001) {throw 'Unrelated name limit erased an observed source'}
Write-Output 'Unrelated read pressure preserved the pending transfer and stayed quiet.'
$m=New-Matcher
$t=[datetime]::UtcNow.Ticks
for ($i=0;$i -lt 33;$i++) {
    Open-File $m 2 "$pc\library\d$i\same.bin"
    Read-File $m 2
}
if ($m.TakeLoss()) {throw 'Read-only overload produced a warning'}
Open-File $m 3 "$usb\same.bin"
Write-Usb $m 3
if (!$m.TakeLoss()) {throw 'A USB write affected by capacity pressure was not reported'}
if ($m.Drain($t+20*$second).Length) {throw 'Suppressed write obtained an ambiguous source'}
Write-Output 'Capacity warning emitted only when USB write evidence was affected.'
