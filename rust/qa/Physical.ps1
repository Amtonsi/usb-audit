# A unique test file on the Samsung test disk only. Keep evidence without hardware identifiers.
$ErrorActionPreference='Stop'
$disk=@(Get-CimInstance Win32_DiskDrive | Where-Object {$_.InterfaceType -eq 'USB' -and $_.Model -match 'Samsung'})
if($disk.Count -ne 1){throw 'Expected exactly one Samsung USB disk'}
$vol=@(Get-Partition -DiskNumber $disk[0].Index | Where-Object DriveLetter)
if ($vol.Count -ne 1){throw 'Expected one mounted test volume'}
$tag='UsbAuditQA-'+[guid]::NewGuid().ToString('N')+'.txt'
$path=Join-Path ($vol[0].DriveLetter+':\') $tag
$payload=[Guid]::NewGuid().ToByteArray()
$created=$false
try {
    $testFile=[IO.File]::Open($path,'CreateNew','Write','Read')
    $created=$true
    try { $testFile.Write($payload,0,$payload.Length);$testFile.Flush($true) } finally { $testFile.Dispose() }
    $read=[IO.File]::ReadAllBytes($path)
    if([Convert]::ToBase64String($read) -ne [Convert]::ToBase64String($payload)){throw 'read mismatch'}
    [IO.File]::Delete($path)
    if([IO.File]::Exists($path)){throw 'delete failed'}
    [ordered]@{marker=$tag;created=$true;readVerified=$true;deleted=$true;atUtc=[datetime]::UtcNow.ToString('o')} |
        ConvertTo-Json | Set-Content C:\UsbAuditQA\physical.json -Encoding UTF8
} finally {
    if ($created -and [IO.File]::Exists($path)) { [IO.File]::Delete($path) }
}
