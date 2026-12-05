$ErrorActionPreference='Stop'
$disk=@(Get-CimInstance Win32_DiskDrive | Where-Object {$_.InterfaceType -eq 'USB' -and $_.Model -match 'Samsung'})
if ($disk.Count -ne 1){throw 'Expected one Samsung disk'}
$part=@(Get-Partition -DiskNumber $disk[0].Index | Where-Object DriveLetter)
if ($part.Count -ne 1){throw 'Expected one mounted partition'}
$tag='UsbAuditCopy-'+[guid]::NewGuid().ToString('N')
$local=Join-Path C:\UsbAuditQA $tag
$dest=Join-Path $local 'back'
[void][IO.Directory]::CreateDirectory($dest)
$source=Join-Path $local ($tag+'.bin')
$usb=Join-Path ($part[0].DriveLetter+':\') ($tag+'.bin')
$returned=Join-Path $dest ($tag+'.bin')
$bytes=New-Object byte[] 1048576
[Random]::new(252).NextBytes($bytes)
[IO.File]::WriteAllBytes($source,$bytes)
# Add success auditing only on our new local source, preserving its existing ACL.
$acl=Get-Acl -LiteralPath $source -Audit
$acl.AddAuditRule([Security.AccessControl.FileSystemAuditRule]::new(
    [Security.Principal.SecurityIdentifier]'S-1-1-0','ReadData','Success'))
Set-Acl -LiteralPath $source -AclObject $acl
$created=$false
try {
    [IO.File]::Copy($source,$usb,$false)
    $created=$true
    Start-Sleep -Seconds 12
    [IO.File]::Copy($usb,$returned,$false)
    if ((Get-FileHash $source).Hash -ne (Get-FileHash $returned).Hash){throw 'Test payload mismatch'}
    [ordered]@{file=$tag+'.bin';bytes=$bytes.Length;verifiedRoundTrip=$true;source=$source;usb=$usb;destination=$returned} |
        ConvertTo-Json | Set-Content C:\UsbAuditQA\copy-both.json -Encoding UTF8
    Start-Sleep -Seconds 20
} finally {
    if ($created -and [IO.File]::Exists($usb)){[IO.File]::Delete($usb)}
    foreach ($p in $source,$returned){if([IO.File]::Exists($p)){[IO.File]::Delete($p)}}
    if ([IO.Directory]::Exists($dest)){[IO.Directory]::Delete($dest)}
    if ([IO.Directory]::Exists($local)){[IO.Directory]::Delete($local)}
}
