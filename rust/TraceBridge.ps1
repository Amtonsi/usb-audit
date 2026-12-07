# The Rust service requests one snapshot at a time. The existing ETW callbacks keep
# collecting on their own threads while there is a mounted USB storage volume.
[Console]::InputEncoding=[Text.UTF8Encoding]::new($false)
$trace=$null
$fixed=@{}
$nextFixed=[datetime]::MinValue
$nextCounters=[datetime]::MinValue
$lastWarning=''
try {
    while ($null -ne ($request=[Console]::ReadLine())) {
        try {
            $devices=@(Get-UsbDevices)
            $usb=[string[]]@($devices | ForEach-Object {$_.volumes} | ForEach-Object {$_.paths} |
                Where-Object {$_ -match '^\\Device\\HarddiskVolume\d+$'} | Sort-Object -Unique)
            $observations=@()
            $fileWrites=@()
            $warning=''
            try {
                if($trace) {
                    $decoded=ConvertFrom-Json -InputObject $request
                    foreach ($hint in $decoded) {
                        $nt=[string]$hint.path
                        if($nt.Length -gt 2 -and $nt[1] -eq ':' ){
                            $alias=[UsbAuditNative]::NtName($nt.Substring(0,2))
                            if(!$alias){continue}
                            $nt=$alias+$nt.Substring(2)
                        }
                        $trace.Audit($nt,[Convert]::ToInt32($hint.processId,16),[DateTimeOffset]::Parse($hint.time).UtcTicks,
                            [Convert]::ToInt32($hint.accessMask,16),[long]$hint.recordId,[string]$hint.account,[string]$hint.actorSid)
                    }
                    $observations=@(
                        foreach ($o in $trace.DrainShell()) {
                            $identity=$trace.ShellIdentity($o.ProcessId,$o.Ticks)
                            [pscustomobject]@{kind='shell';operation=$o.Operation;from=$o.SourceNt;to=$o.DestinationNt
                                fileSize=$o.FileSize;account=$identity.Account;actorSid=$identity.ActorSid;accountSource=$identity.AccountSource
                                time=[datetime]::new($o.Ticks,[DateTimeKind]::Utc).ToString('o');pid=$o.ProcessId}
                        }
                        foreach ($o in $trace.Drain()) {
                            [pscustomobject]@{kind='pair';operation='';from=$o.Pair.SourceNt;to=$o.Pair.DestinationNt
                                time=[datetime]::new($o.Pair.WriteTicks,[DateTimeKind]::Utc).ToString('o')
                                account=$o.Account;actorSid=$o.ActorSid;accountAccess=$o.Access;accountRecords=$o.Records;accountSource=$o.AccountSource
                                securityReadId=$o.Pair.SecurityReadId;securityWriteId=$o.Pair.SecurityWriteId;kernelWrite=$o.Pair.HasKernelWrite;readTime=[datetime]::new($o.Pair.ReadTicks,[DateTimeKind]::Utc).ToString('o');pid=$o.Pair.ProcessId}
                        }
                    )
                    $fileWrites=@(foreach($event in $trace.DrainUsbWrites()){
                        $account=$event.Sid
                        try {$account=([Security.Principal.SecurityIdentifier]$event.Sid).Translate([Security.Principal.NTAccount]).Value} catch [Security.Principal.IdentityNotMappedException] {}
                        [pscustomobject]@{path=$event.Path;pid=$event.ProcessId;actorSid=$event.Sid;account=$account
                            time=[datetime]::new($event.Ticks,[DateTimeKind]::Utc).ToString('o')}
                    })
                    if ($trace.TakeLoss() -or $trace.TakeShellLoss()) { $warning='ETW reported lost file events.' }
                }
                if ($usb.Count) {
                    if ([datetime]::UtcNow -ge $nextFixed) {
                        $fixed=Get-LocalTransferRoots
                        $nextFixed=[datetime]::UtcNow.AddSeconds(30)
                    }
                    $roots=[string[]]@($fixed.Keys | Where-Object {$_ -match '^\\Device\\HarddiskVolume\d+$' -and $_ -notin $usb})
                    if ($roots.Count) {
                        if (!$trace) {
                            if (!('UsbRustObserver' -as [type])) {
                                Add-Type -Path @((Join-Path $PSScriptRoot 'KernelFileTrace.cs'),(Join-Path $PSScriptRoot 'KernelTransferMatcher.cs'),(Join-Path $PSScriptRoot 'TraceObserver.cs'))
                            }
                            $trace=[UsbRustObserver]::new($usb,$roots,$PID)
                        } else { $trace.UpdateRoots($usb,$roots) }
                        if (!$trace.IsRunning) {throw 'ETW reader stopped.'}
                        if ($trace.ShellStatus) { $warning=$trace.ShellStatus }
                    }
                } elseif ($trace) { $trace.Dispose();$trace=$null }
            } catch {
                if ($trace) { $trace.Dispose();$trace=$null }
                $warning=$_.Exception.GetBaseException().Message
            }
            $message=if($warning -and $warning -ne $lastWarning){$warning}else{''}
            $lastWarning=$warning
            if($trace -and [datetime]::UtcNow -ge $nextCounters){$nextCounters=[datetime]::UtcNow.AddSeconds(30);[IO.File]::WriteAllText((Join-Path $PSScriptRoot 'trace-counters.txt'),$trace.Counters())}
            $frame=@{devices=$devices;trace=$observations;fileWrites=$fileWrites;fixed=$fixed;warning=$message}
        } catch { $frame=@{error=$_.Exception.GetBaseException().Message} }
        [Console]::WriteLine((ConvertTo-Json -InputObject $frame -Depth 8 -Compress))
    }
} finally { if($trace){$trace.Dispose()} }
