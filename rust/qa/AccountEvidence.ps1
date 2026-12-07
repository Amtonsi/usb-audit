param([string]$repo=(Split-Path (Split-Path $PSScriptRoot -Parent) -Parent))
$ErrorActionPreference='Stop'
Add-Type -Path @((Join-Path $repo 'src/KernelFileTrace.cs'),(Join-Path $repo 'src/KernelTransferMatcher.cs'),(Join-Path $repo 'rust/TraceObserver.cs'))
$observer=[Runtime.Serialization.FormatterServices]::GetUninitializedObject([UsbRustObserver])
$flags=[Reflection.BindingFlags]'Instance,NonPublic'
$field=[UsbRustObserver].GetField('audited',$flags)
$list=[Activator]::CreateInstance($field.FieldType)
$field.SetValue($observer,$list)
$type=$field.FieldType.GetGenericArguments()[0]
$method=[UsbRustObserver].GetMethod('WithAuditIdentity',$flags)
$pair=New-Object 'UsbAuditTransferMatcher+Pair'
$pair.ProcessId=42
$pair.ReadTicks=100000000
$pair.WriteTicks=105000000
$pair.SourceNt='\Device\HarddiskVolume1\source.txt'
$pair.DestinationNt='\Device\HarddiskVolume2\dest.txt'
function AddRef($process,$path,$ticks,$mask,$number,$sid,$account){
 $entry=[Activator]::CreateInstance($type,$true)
 $entry.ProcessId=$process
 $entry.Path=$path
 $entry.Ticks=[long]$ticks
 $entry.Mask=$mask
 $entry.Number=[long]$number
 $entry.ActorSid=$sid
 $entry.Account=$account
 $list.Add($entry)
}
AddRef 41 $pair.SourceNt $pair.ReadTicks 1 81 'S-1-5-30' 'LAB\Unrelated'
AddRef 42 $pair.SourceNt ($pair.ReadTicks-11000000) 1 82 'S-1-5-31' 'LAB\TooOld'
if($method.Invoke($observer,@($pair.PSObject.BaseObject)).Account){throw 'An unrelated event supplied an identity'}
AddRef 42 $pair.DestinationNt ($pair.WriteTicks-1000) 2 83 'S-1-5-32' 'LAB\Operator'
$one=$method.Invoke($observer,@($pair.PSObject.BaseObject))
if($one.Account -cne 'LAB\Operator' -or $one.Access -ne 'write' -or $one.Records[0] -ne 83){throw 'A valid event did not supply identity and evidence'}
AddRef 42 $pair.SourceNt ($pair.ReadTicks-1500) 1 84 'S-1-5-33' 'LAB\Other'
if($method.Invoke($observer,@($pair.PSObject.BaseObject)).Account){throw 'A conflict supplied an identity'}
$pair.ProcessId=$PID
$pair.ReadTicks=[DateTime]::UtcNow.Ticks
$pair.WriteTicks=$pair.ReadTicks
$owner=$method.Invoke($observer,@($pair.PSObject.BaseObject))
if($owner.AccountSource -ne 'processToken' -or $owner.ActorSid -ne [Security.Principal.WindowsIdentity]::GetCurrent().User.Value){
 throw 'The current PID must supply its process token SID'
}
$pair.ReadTicks=100000000
$pair.WriteTicks=105000000
if($method.Invoke($observer,@($pair.PSObject.BaseObject)).Account){throw 'The reused PID supplied a newer process identity'}
$writers=[UsbRustObserver].GetField('writers',$flags)
$writers.SetValue($observer,[Activator]::CreateInstance($writers.FieldType))
$remember=[UsbRustObserver].GetMethod('RememberWriter',$flags)
$child=Start-Process "$env:SystemRoot\System32\ping.exe" -ArgumentList '-n 3 127.0.0.1' -WindowStyle Hidden -PassThru
try{
 $pair.ProcessId=$child.Id
 $pair.ReadTicks=[DateTime]::UtcNow.Ticks
 $pair.WriteTicks=$pair.ReadTicks
 $remember.Invoke($observer,[object[]]@([int]$pair.ProcessId,[long]$pair.WriteTicks))
 if(!$child.WaitForExit(8000)){throw 'Test process did not exit'}
 $captured=$method.Invoke($observer,@($pair.PSObject.BaseObject))
 if($captured.AccountSource -ne 'processToken' -or $captured.ActorSid -ne [Security.Principal.WindowsIdentity]::GetCurrent().User.Value){
  throw 'The writer identity must survive process exit'
 }
}finally{$child.Dispose()}
'PASS: unrelated evidence, matched write, conflicting accounts'

