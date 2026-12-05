#requires -Version 5.1
#requires -RunAsAdministrator
[CmdletBinding()]
param([ValidateSet('Install','Remove','Archive','Export','ReportActive','ReportArchive','Import')][string]$Action='Install',
      [string]$Binary=(Join-Path $PSScriptRoot 'target\release\usb-audit.exe'),
      [string]$ReportReader,[string[]]$DestinationFolder,[string]$Path,[string]$ArchiveName)
$ErrorActionPreference='Stop'
$name='UsbAuditRust'
$base=Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'USB-Audit-Rust'
$data=Join-Path $base 'Data'
$exe=Join-Path $base 'usb-audit.exe'
$image='"'+$exe+'" --service "'+$data+'"'
$service=Get-CimInstance Win32_Service -Filter "Name='UsbAuditRust'"
if ($Action -in 'Archive','Export','ReportActive','ReportArchive','Import') {
    if (!$service -or $service.PathName -cne $image) {throw 'Служба с ожидаемым путём отсутствует.'}
    $argsList=@()
    switch ($Action) {
        'Archive' {$argsList=@('archive',$data)}
        'Export' {$argsList=@('export',$data,$Path)}
        'Import' {$argsList=@('import',$data,$Path)}
        'ReportActive' {$argsList=@('report-active',$data,$Path)}
        'ReportArchive' {$argsList=@('report-archive',$data,$Path,$ArchiveName)}
    }
    if ($Action -ne 'Archive' -and !$Path) {throw 'Требуется параметр -Path.'}
    if ($Action -eq 'ReportArchive' -and !$ArchiveName) {throw 'Требуется параметр -ArchiveName.'}
    $restart=$service.State -eq 'Running'
    if ($restart) {Stop-Service $name}
    try { & $exe @argsList; if($LASTEXITCODE){throw "USB-Audit: $LASTEXITCODE"} }
    finally {if ($restart) {Start-Service $name}}
    return
}
if ($Action -eq 'Remove') {
    if ($service) {
        if ($service.PathName -cne $image) { throw 'Путь службы отличается от ожидаемого.' }
        Stop-Service $name
        & "$env:SystemRoot\System32\sc.exe" delete $name
        if ($LASTEXITCODE) { throw "sc delete: $LASTEXITCODE" }
    }
    return
}
if ($service -or (Test-Path -LiteralPath $base)) { throw 'Установка требует свободного каталога и имени службы.' }
$source=Get-Item -LiteralPath $Binary
if ($ReportReader) {
    $readerSid=([Security.Principal.NTAccount]$ReportReader).Translate([Security.Principal.SecurityIdentifier])
}
# Родитель Program Files защищён. Закрываем наследование до размещения кода и журналов.
[void][IO.Directory]::CreateDirectory($base)
$acl=Get-Acl -LiteralPath $base
$acl.SetAccessRuleProtection($true,$false)
foreach ($id in 'S-1-5-18','S-1-5-32-544') {
    $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
        [Security.Principal.SecurityIdentifier]$id,'FullControl','ContainerInherit,ObjectInherit','None','Allow'))
}
Set-Acl -LiteralPath $base -AclObject $acl
foreach ($leaf in 'Runtime','Reports','Archive') { [void][IO.Directory]::CreateDirectory((Join-Path $data $leaf)) }
# Record successful and denied modification requests on this private archive directory.
$folder=Join-Path $data 'Archive'
$archiveAcl=Get-Acl -LiteralPath $folder -Audit
$archiveAcl.AddAuditRule([Security.AccessControl.FileSystemAuditRule]::new(
    [Security.Principal.SecurityIdentifier]'S-1-1-0',[Security.AccessControl.FileSystemRights]0xd0156,
    'ContainerInherit,ObjectInherit','None','Success,Failure'))
Set-Acl -LiteralPath $folder -AclObject $archiveAcl
if ($readerSid) {
    $reports=Join-Path $data 'Reports'
    $acl=Get-Acl -LiteralPath $reports
    $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
        $readerSid,'ReadAndExecute','ContainerInherit,ObjectInherit','None','Allow'))
    Set-Acl -LiteralPath $reports -AclObject $acl
}
if ($DestinationFolder) {
    $folders=@(foreach($f in $DestinationFolder){
        $resolved=Get-Item -LiteralPath $f
        if(!$resolved.PSIsContainer -or $resolved.FullName -notmatch '^[A-Za-z]:\\.+' -or $resolved.Attributes -band [IO.FileAttributes]::ReparsePoint){throw "Недопустимая локальная папка: $f"}
        @{path=$resolved.FullName}
    })
    @{format='usb-destinations-v1';folders=$folders} | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath (Join-Path $data 'destinations.json') -Encoding UTF8
}
Copy-Item -LiteralPath $source.FullName -Destination $exe
if ($readerSid) {
    $exeAcl=Get-Acl -LiteralPath $exe
    $exeAcl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($readerSid,'ReadAndExecute','Allow'))
    Set-Acl -LiteralPath $exe -AclObject $exeAcl
}
New-Service -Name $name -BinaryPathName $image -DisplayName 'USB-Audit (Rust)' -StartupType Automatic | Out-Null
Start-Service $name
Get-Service $name
