#requires -Version 5.1
#requires -RunAsAdministrator
[CmdletBinding()]
param([ValidateSet('Install','Detect','Remove','RemoveLegacy','Archive','DeleteArchive','Export','ReportActive','ReportArchive','Import')][string]$Action='Install',
      [string]$Binary,[string]$InstallDir,[switch]$DesktopShortcut,[switch]$ConfigureWindowsAudit,
      [string]$ReportReader,[string]$ManagerAccount,[string[]]$DestinationFolder,[string]$Path,[string]$ArchiveName,[switch]$ReportUsbSetupStatus,[switch]$ManageFromReader)
$ErrorActionPreference='Stop'
$name='UsbAuditRust'
$pf=[Environment]::GetFolderPath('ProgramFiles')
function Assert-ProtectedPath([string]$Target) {
    $full=[IO.Path]::GetFullPath($Target).TrimEnd('\')
    $prefix=$pf+'\'
    if (!$full.StartsWith($prefix,[StringComparison]::OrdinalIgnoreCase) -or
        $full.Substring($prefix.Length) -match '[:*?"<>|]|(?:^|\\)[^\\]*[ .](?:\\|$)') {
        throw 'Выберите отдельную папку внутри Program Files.'
    }
    $trusted=@('S-1-5-18','S-1-5-32-544','S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')
    $part=$full
    while ($part -ne $pf) {
        $item=$null
        try {$item=Get-Item -LiteralPath $part -Force -ErrorAction Stop}
        catch [System.Management.Automation.ItemNotFoundException] {}
        if ($item) {
            if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {
                throw "Защищённый путь содержит файловую ссылку: $part"
            }
            $security=Get-Acl -LiteralPath $part
            if($security.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $trusted){
                throw "Владелец защищённого пути должен быть SYSTEM, TrustedInstaller или группой администраторов: $part"
            }
            foreach ($rule in $security.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])) {
                if ($rule.AccessControlType -eq 'Allow' -and ($rule.FileSystemRights.value__ -band 0xd0156) -and
                    ($rule.IdentityReference.Value -notin $trusted -and $rule.IdentityReference.Value -ne 'S-1-3-0')) {
                    throw "Путь доступен для записи обычным пользователям: $part"
                }
            }
        }
        $part=Split-Path $part -Parent
    }
}

# Apply only the audit categories the collector and the archive SACL use.
$auditCategories=[ordered]@{
    '0cce9245-69ae-11d9-bed3-505054503030'=3 # Removable Storage
    '0cce9248-69ae-11d9-bed3-505054503030'=1 # Plug and Play Activity
    '0cce921d-69ae-11d9-bed3-505054503030'=3 # File System
}
function Get-WindowsAuditSetting([string]$Id) {
    if(!('UsbAudit.WindowsAuditPolicy' -as [type])){
        Add-Type -TypeDefinition @"
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
namespace UsbAudit {
    public static class WindowsAuditPolicy {
        [StructLayout(LayoutKind.Sequential)]
        private struct AuditInfo {
            public Guid Subcategory;
            public uint Setting;
            public Guid Category;
        }
        [DllImport("advapi32.dll", SetLastError=true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool AuditQuerySystemPolicy(ref Guid subcategory, uint count, out IntPtr info);
        [DllImport("advapi32.dll")] private static extern void AuditFree(IntPtr memory);
        public static int Read(Guid subcategory) {
            IntPtr data;
            if (!AuditQuerySystemPolicy(ref subcategory,1,out data))
                throw new Win32Exception(Marshal.GetLastWin32Error());
            try { return (int)(((AuditInfo)Marshal.PtrToStructure(data,typeof(AuditInfo))).Setting & 3); }
            finally { AuditFree(data); }
        }
    }
}
"@
    }
    [UsbAudit.WindowsAuditPolicy]::Read([guid]$Id)
}
function Set-WindowsAuditSetting([string]$Id,[int]$Setting) {
    $success=if($Setting -band 1){'enable'}else{'disable'}
    $failure=if($Setting -band 2){'enable'}else{'disable'}
    & "$env:SystemRoot\System32\auditpol.exe" /set "/subcategory:{$Id}" "/success:$success" "/failure:$failure" | Out-Null
    if($LASTEXITCODE -or (Get-WindowsAuditSetting $Id) -ne $Setting){
        throw "Windows не подтвердила настройку аудита {$Id}. Проверьте действующую политику АРМ."
    }
}
function Read-ManagedAuditChanges([string]$Saved) {
    # Windows PowerShell 5.1 can emit the whole JSON array as one pipeline object.
    $parsed=ConvertFrom-Json -InputObject $Saved
    $entries=@($parsed)
    $ids=@{}
    foreach($entry in $entries){
        if($entry.Id -isnot [string] -or !$auditCategories.Contains($entry.Id) -or $ids.ContainsKey($entry.Id) -or
            ($entry.Before -isnot [int] -and $entry.Before -isnot [long]) -or $entry.Before -notin 0,1,2,3 -or
            ($entry.Applied -isnot [int] -and $entry.Applied -isnot [long]) -or $entry.Applied -notin 0,1,2,3){
            throw 'Параметры сохранённой политики аудита имеют неверный формат.'
        }
        $ids[$entry.Id]=$true
    }
    $entries
}
function Restore-ManagedAuditPolicy([string]$RegistryKey) {
    $saved=(Get-ItemProperty -LiteralPath $RegistryKey -ErrorAction SilentlyContinue).WindowsAuditChanges
    if(!$saved){return}
    $entries=@(Read-ManagedAuditChanges $saved)
    foreach($entry in $entries){
        $current=Get-WindowsAuditSetting $entry.Id
        if($current -eq [int]$entry.Applied){
            Set-WindowsAuditSetting $entry.Id ([int]$entry.Before)
        } elseif($current -ne [int]$entry.Before){
            Write-Warning "Аудит {$($entry.Id)} изменён после установки. Текущее значение сохранено."
        }
    }
    Remove-ItemProperty -LiteralPath $RegistryKey -Name WindowsAuditChanges
}
function Enable-ManagedAuditPolicy([string]$RegistryKey) {
    $saved=(Get-ItemProperty -LiteralPath $RegistryKey -ErrorAction SilentlyContinue).WindowsAuditChanges
    $managed=@(if($saved){Read-ManagedAuditChanges $saved})
    foreach($id in $auditCategories.Keys){
        $before=Get-WindowsAuditSetting $id
        $applied=$before -bor $auditCategories[$id]
        if($before -eq $applied){continue}
        $entry=$managed | Where-Object Id -eq $id | Select-Object -First 1
        if($entry){
            if([int]$entry.Before -ne $before -or [int]$entry.Applied -ne $applied){
                throw "Политика аудита {$id} изменилась во время установки."
            }
        } else {
            # Keep the original setting across the second verification pass.
            $managed+= [pscustomobject]@{Id=$id;Before=$before;Applied=$applied}
            Set-ItemProperty -LiteralPath $RegistryKey -Name WindowsAuditChanges -Value (ConvertTo-Json -InputObject $managed -Compress)
        }
        Set-WindowsAuditSetting $id $applied
    }
}

function Test-RequiredAuditPolicy {
    foreach($id in $auditCategories.Keys){
        if(((Get-WindowsAuditSetting $id) -band $auditCategories[$id]) -ne $auditCategories[$id]){
            return $false
        }
    }
    return $true
}

# Some Windows 10 builds need this storage setting before they emit removable-media audit events.
$storageAuditKey='HKLM:\SYSTEM\CurrentControlSet\Control\Storage'
$storageAuditValue='HotPlugSecureOpen'
function Read-WindowsUsbAudit {
    $storage=[Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SYSTEM\CurrentControlSet\Control\Storage')
    if(!$storage){return [pscustomobject]@{KeyExisted=$false;ValueExisted=$false;Before=$null;Dword=$false}}
    try{
        $previous=$storage.GetValue($storageAuditValue,$null)
        $existed=$null -ne $previous
        $dword=$existed -and $storage.GetValueKind($storageAuditValue) -eq [Microsoft.Win32.RegistryValueKind]::DWord
        return [pscustomobject]@{KeyExisted=$true;ValueExisted=$existed;Before=$previous;Dword=$dword}
    } finally {$storage.Dispose()}
}
function Test-ManagedUsbAuditEnabled {
    $state=Read-WindowsUsbAudit
    return ($state.Dword -and $state.Before -eq 1)
}
function Enable-ManagedUsbAudit {
    # Applying removable-media policy can recreate the storage security settings.
    for($attempt=0;$attempt -lt 3;$attempt++){
        if(Test-ManagedUsbAuditEnabled){return}
        if(!(Test-Path -LiteralPath $storageAuditKey)){[void](New-Item -Path $storageAuditKey -Force)}
        [void](New-ItemProperty -LiteralPath $storageAuditKey -Name $storageAuditValue -Value 1 -PropertyType DWord -Force)
        Start-Sleep -Milliseconds 350
        if(Test-ManagedUsbAuditEnabled){return}
    }
    throw 'Windows не подтвердила настройку аудита сменных носителей HotPlugSecureOpen.'
}
function Restore-ManagedWindowsAudit([string]$RegistryKey,[switch]$InstallFailed) {
    $saved=(Get-ItemProperty -LiteralPath $RegistryKey -ErrorAction SilentlyContinue).WindowsUsbAuditChange
    # Capture ownership before restoring subcategories, which can change the storage value.
    $restoreUsb=$saved -and ($InstallFailed -or (Test-ManagedUsbAuditEnabled))
    Restore-ManagedAuditPolicy $RegistryKey
    if($saved){
        if($restoreUsb){
            $change=$saved | ConvertFrom-Json
            if($change.ValueExisted){
                if(!(Test-Path -LiteralPath $storageAuditKey)){[void](New-Item -Path $storageAuditKey -Force)}
                [void](New-ItemProperty -LiteralPath $storageAuditKey -Name $storageAuditValue -Value ([int]$change.Before) -PropertyType DWord -Force)
            } else {
                $storage=Get-Item -LiteralPath $storageAuditKey -ErrorAction SilentlyContinue
                if($storage -and $storageAuditValue -in $storage.GetValueNames()){
                    Remove-ItemProperty -LiteralPath $storageAuditKey -Name $storageAuditValue
                }
                if($storage -and !$change.KeyExisted -and $storage.ValueCount -eq 0 -and $storage.SubKeyCount -eq 0){
                    Remove-Item -LiteralPath $storageAuditKey
                }
            }
        }
        Remove-ItemProperty -LiteralPath $RegistryKey -Name WindowsUsbAuditChange
    }
}

# Wait for an updated report so the old HTML does not appear to be the repaired one.
function Test-UpdatedUsbReport([string]$ReportPath, [datetime]$PreviousWriteTime) {
    if([IO.File]::GetLastWriteTimeUtc($ReportPath) -le $PreviousWriteTime){return $false}
    try {
        $sharing=[IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete
        $file=[IO.File]::Open($ReportPath,[IO.FileMode]::Open,[IO.FileAccess]::Read,$sharing)
        try {
            $reader=[IO.StreamReader]::new($file,[Text.Encoding]::UTF8)
            try {
                $buffer=[char[]]::new(1024)
                $length=$reader.ReadBlock($buffer,0,$buffer.Length)
                return ([string]::new($buffer,0,$length)).Contains('<meta name="usb-audit-viewer" content="es2019">')
            } finally {$reader.Dispose()}
        } finally {$file.Dispose()}
    } catch [IO.IOException] {
        return $false
    }
}

# Read-only OS probes distinguish missing USB passthrough from missing audit policy.
function Get-UsbSetupStatus([bool]$ConfigureAudit, [bool]$AuditChanged) {
    $mounts=@()
    $messages=[Collections.Generic.List[string]]::new()
    try {
        $storageNamespace='root/Microsoft/Windows/Storage'
        $usb=@(Get-CimInstance -Namespace $storageNamespace -ClassName MSFT_Disk -Filter 'BusType = 7' -Property Number,IsOffline,PartitionStyle -OperationTimeoutSec 5)
        if(!$usb.Count){
            $computer=Get-CimInstance Win32_ComputerSystem -Property Manufacturer -OperationTimeoutSec 5
            $pnp=@(Get-CimInstance Win32_PnPEntity -Filter "Present = TRUE AND PNPDeviceID LIKE 'USBSTOR%'" -Property ConfigManagerErrorCode -OperationTimeoutSec 5)
            if($pnp.Count){
                $messages.Add('Windows обнаружила USB-накопитель, но не предоставила диск. Проверьте состояние устройства и действующие ограничения в гостевой или локальной Windows.')
            } else {
                $messages.Add('Windows пока не видит USB-накопитель.')
                if($computer.Manufacturer -like '*VMware*'){
                    $messages.Add('Передайте флешку гостевой Windows через VM → Removable Devices → Connect (Disconnect from Host).')
                } else {
                    $messages.Add('Подключите тестовый накопитель и откройте журнал.')
                }
            }
        } else {
            $online=@($usb | Where-Object {!$_.IsOffline -and $_.PartitionStyle -ne 0} | ForEach-Object Number)
            if($online.Count){
                $mounts=@(Get-CimInstance -Namespace $storageNamespace -ClassName MSFT_Partition -Property DiskNumber,AccessPaths -OperationTimeoutSec 5 |
                    Where-Object {$_.DiskNumber -in $online -and $_.AccessPaths.Count -gt 0})
            }
            if(!$mounts.Count){
                $messages.Add('Windows видит USB-диск, но не предоставила смонтированный раздел. Проверьте состояние диска и тома в «Управлении дисками».')
            } else {
                $messages.Add("Windows видит USB-накопители: $($usb.Count). Доступные для наблюдения разделы: $($mounts.Count).")
            }
        }
    } catch {
        $messages.Add('Windows не предоставила сведения о USB-дисках и томах. Проверьте устройство в «Диспетчере устройств».')
    }
    try {
        $audit=(Get-WindowsAuditSetting '0cce9245-69ae-11d9-bed3-505054503030') -band 1
        $needsHotPlug=[Environment]::OSVersion.Version.Build -lt 22000
        if(!$audit -or ($needsHotPlug -and !(Test-ManagedUsbAuditEnabled))){
            if($ConfigureAudit){
                $messages.Add('Windows не подтвердила настройку аудита USB. Проверьте действующую политику Windows.')
            } else {
                $messages.Add('Для регистрации файловых операций включите аудит сменных носителей. Мастер сохранил системную политику, поскольку настройка аудита была отключена.')
            }
        } elseif($mounts.Count -and $AuditChanged) {
            $messages.Add('Аудит настроен. Безопасно извлеките и переподключите уже смонтированный СНИ и проверьте, появилась ли операция с тестовым файлом. Если настройка ещё не вступила в силу, перезагрузите Windows.')
        } else {
            $messages.Add('Параметры аудита USB проверены. Запись файловой операции можно подтвердить контрольным действием с тестовым файлом после подключения.')
        }
    } catch {
        $messages.Add('Windows не предоставила сведения о параметрах аудита USB.')
    }
    $messages -join [Environment]::NewLine
}

function Get-NormalizedScriptHash([string]$File) {
    $lf=[string][char]10
    $text=[IO.File]::ReadAllText($File).Replace(([char]13+$lf),$lf)
    $bytes=[Text.Encoding]::UTF8.GetBytes($text)
    $stream=[IO.MemoryStream]::new($bytes)
    try{(Get-FileHash -InputStream $stream -Algorithm SHA256).Hash.ToLowerInvariant()}finally{$stream.Dispose()}
}
function Get-InstalledVersions($Config,[string]$DefaultRust,[string]$DefaultLegacy) {
    $catalog=Get-Content -LiteralPath (Join-Path $PSScriptRoot 'Installed-Releases.json') -Raw -Encoding UTF8 | ConvertFrom-Json
    $rustPath=if($Config.InstallDir){$Config.InstallDir}else{$DefaultRust}
    $rustBinary=Join-Path $rustPath 'usb-audit.exe'
    $registeredService=Get-Service UsbAuditRust -ErrorAction SilentlyContinue
    if($Config.InstallDir -or $registeredService -or [IO.File]::Exists($rustBinary)){
        $version=$null
        if([IO.File]::Exists($rustBinary)){
            try{
                Assert-ProtectedPath $rustBinary
                $hash=(Get-FileHash -LiteralPath $rustBinary -Algorithm SHA256).Hash.ToLowerInvariant()
                $version=$catalog.rust.$hash
            } catch {
                # The path must still pass the full safety checks before uninstall.
            }
        }
        [pscustomobject]@{Family='rust';Version=$version;Path=$rustPath;Partial=(!$registeredService -or ![IO.File]::Exists($rustBinary))}
    }
    $legacyMarker=Join-Path $DefaultLegacy 'installation.json'
    $legacyCollector=Join-Path $DefaultLegacy 'Collector.ps1'
    $legacyTask=Get-ScheduledTask -TaskName LocalUsbAuditCollector,LocalUsbAuditMaintenance -TaskPath '\' -ErrorAction SilentlyContinue
    if([IO.File]::Exists($legacyMarker) -or [IO.File]::Exists($legacyCollector) -or $legacyTask){
        $version=$null
        if([IO.File]::Exists($legacyCollector)){
            try{
                Assert-ProtectedPath $legacyCollector
                $hash=Get-NormalizedScriptHash $legacyCollector
                $candidates=@($catalog.legacy | Where-Object collector -eq $hash)
                if($candidates.Count -gt 1){
                    $viewer=Join-Path $DefaultLegacy 'viewer.html'
                    Assert-ProtectedPath $viewer
                    $viewerHash=Get-NormalizedScriptHash $viewer
                    $candidates=@($candidates | Where-Object viewer -eq $viewerHash)
                }
                if($candidates.Count -gt 1){
                    $archiveScript=Join-Path $DefaultLegacy 'ArchiveAudit.ps1'
                    Assert-ProtectedPath $archiveScript
                    $archiveHash=Get-NormalizedScriptHash $archiveScript
                    $candidates=@($candidates | Where-Object archive -eq $archiveHash)
                }
                if($candidates.Count -eq 1){$version=$candidates[0].version}
            } catch {
                # An unreadable or modified installation remains identifiable by its registration.
            }
        }
        [pscustomobject]@{Family='legacy';Version=$version;Path=$DefaultLegacy;Partial=(![IO.File]::Exists($legacyMarker) -or !$legacyTask)}
    }
}

$mutex=[Threading.Mutex]::new($false,'Global\UsbAuditRustMaintenance')
$hasLock=$false
try {
    try {$hasLock=$mutex.WaitOne(0)} catch [Threading.AbandonedMutexException] {$hasLock=$true}
    if(!$hasLock){throw 'Уже выполняется другая операция USB-Audit. Дождитесь её завершения.'}
    $legacy=Join-Path $pf 'USB-Audit-Rust'
    $key='HKLM:\SOFTWARE\UsbAuditRustSetup'
    $config=Get-ItemProperty -LiteralPath $key -ErrorAction SilentlyContinue
    if($Action -eq 'Detect'){
        $versions=@(Get-InstalledVersions $config $legacy (Join-Path $pf 'LocalUsbAudit'))
        $text=ConvertTo-Json -InputObject $versions -Compress
        [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($text))
        return
    }
    if($Action -eq 'RemoveLegacy'){
        $uninstaller=Join-Path $PSScriptRoot 'Uninstall-UsbAudit.ps1'
        if(![IO.File]::Exists($uninstaller)){$uninstaller=Join-Path (Split-Path $PSScriptRoot -Parent) 'tools\Uninstall-UsbAudit.ps1'}
        & $uninstaller
        return
    }
    $base=if($config.InstallDir){$config.InstallDir}elseif($InstallDir){[IO.Path]::GetFullPath($InstallDir).TrimEnd('\')}else{$legacy}
    $data=if($config.DataDir){$config.DataDir}elseif(Test-Path -LiteralPath (Join-Path $legacy 'Data')){Join-Path $legacy 'Data'}else{Join-Path $base 'Data'}
    Assert-ProtectedPath $base
    Assert-ProtectedPath $data
    if($base.Equals($data,[StringComparison]::OrdinalIgnoreCase) -or $base.StartsWith($data+'\',[StringComparison]::OrdinalIgnoreCase)) {
        throw 'Папка программы должна находиться вне каталога истории.'
    }
    foreach($leaf in 'Runtime','Reports','Archive','journal.redb','destinations.json','denial-sources.json') {
        Assert-ProtectedPath (Join-Path $data $leaf)
    }
    foreach($file in 'Inventory.ps1','KernelFileTrace.cs','KernelTransferMatcher.cs','TraceObserver.cs'){
        Assert-ProtectedPath (Join-Path (Join-Path $data 'Runtime') $file)
    }
    $link=Join-Path ([Environment]::GetFolderPath('CommonPrograms')) 'USB-Audit — просмотр журнала.lnk'
    $desktop=Join-Path ([Environment]::GetFolderPath('CommonDesktopDirectory')) 'USB-Audit.lnk'
    $exe=Join-Path $base 'usb-audit.exe'
    $image='"'+$exe+'" --service "'+$data+'"'
    $service=Get-CimInstance Win32_Service -Filter "Name='UsbAuditRust'"
    $identity=[Security.Principal.WindowsIdentity]::GetCurrent()
    if($Action -eq 'DeleteArchive' -and !$config.ManagerSid){throw 'Для удаления архива требуется установленная версия с назначенным администратором.'}
    if($ManageFromReader -and ($Action -notin 'Archive','DeleteArchive' -or !$config.ManagerSid)){
        throw 'Для управления архивами требуется установленная версия с назначенным администратором.'
    }
    if(($ManageFromReader -or $Action -in 'Remove','DeleteArchive') -and $config.ManagerSid -and $config.ManagerSid -ne $identity.User.Value) {
        throw 'Действие доступно только администратору, выбранному при установке.'
    }
    if ($Action -in 'Archive','DeleteArchive','Export','ReportActive','ReportArchive','Import') {
        if (!$service -or $service.PathName -cne $image) {throw 'Служба с ожидаемым путём отсутствует.'}
        $argsList=@()
        switch ($Action) {
            'Archive' {$argsList=@('archive',$data)}
            'DeleteArchive' {$argsList=@('delete-archive',$data,$ArchiveName,$identity.Name)}
            'Export' {$argsList=@('export',$data,$Path)}
            'Import' {$argsList=@('import',$data,$Path)}
            'ReportActive' {$argsList=@('report-active',$data,$Path)}
            'ReportArchive' {$argsList=@('report-archive',$data,$Path,$ArchiveName)}
        }
        if ($Action -notin 'Archive','DeleteArchive' -and !$Path) {throw 'Требуется параметр -Path.'}
        if ($Action -in 'ReportArchive','DeleteArchive' -and !$ArchiveName) {throw 'Требуется параметр -ArchiveName.'}
        $restart=$service.State -eq 'Running'
        if ($restart) {Stop-Service $name}
        try {
            & $exe @argsList
            if($LASTEXITCODE){throw "USB-Audit: $LASTEXITCODE"}
            if($ManageFromReader){
                try {
                    & $exe report $data (Join-Path $data 'Reports\USB-Audit.html')
                    if($LASTEXITCODE){throw "USB-Audit: $LASTEXITCODE"}
                } catch {Write-Warning 'Архив обработан. Отчёт обновится после запуска службы.'}
            }
        }
        finally {if ($restart) {Start-Service $name}}
        return
    }
    if ($Action -eq 'Remove') {
        $viewerPath=Join-Path $base 'USB-Audit-Reader.exe'
        if(Get-Process -Name 'USB-Audit-Reader' -ErrorAction SilentlyContinue | Where-Object {$_.Path -eq $viewerPath}){throw 'Закройте окно просмотра USB-Audit и повторите удаление.'}
        if ($service -and $service.PathName -cne $image) { throw 'Путь службы отличается от ожидаемого.' }
        Restore-ManagedWindowsAudit $key
        if ($service) {
            Stop-Service $name
            & "$env:SystemRoot\System32\sc.exe" delete $name
            if ($LASTEXITCODE) { throw "sc delete: $LASTEXITCODE" }
        }
        foreach($shortcutPath in @($desktop,$link)){
            if(Test-Path -LiteralPath $shortcutPath){
                $shortcut=(New-Object -ComObject WScript.Shell).CreateShortcut($shortcutPath)
                if($shortcut.TargetPath -eq (Join-Path $base 'USB-Audit-Reader.exe')){Remove-Item -LiteralPath $shortcutPath}
            }
        }
        foreach($leaf in 'usb-audit.exe','USB-Audit-Reader.exe','USB-Audit-Archive.ps1','Guide.txt','USB-Audit-Guide.html'){
            $file=Join-Path $base $leaf
            if(Test-Path -LiteralPath $file){Remove-Item -LiteralPath $file}
        }
        if($config.InstallDir){Remove-ItemProperty -LiteralPath $key -Name InstallDir}
        if($config.ManagerSid){Remove-ItemProperty -LiteralPath $key -Name ManagerSid}
        return
    }
    if ($service -and $service.PathName -cne $image) { throw 'Имя UsbAuditRust занято другой службой.' }
    if(!$Binary){$Binary=Join-Path $PSScriptRoot 'usb-audit.exe'}
    $source=Get-Item -LiteralPath $Binary
    $identity=[Security.Principal.WindowsIdentity]::GetCurrent()
    $managerSid=$identity.User
    if($ManagerAccount){
        $requestedManager=([Security.Principal.NTAccount]$ManagerAccount).Translate([Security.Principal.SecurityIdentifier])
        if(!$managerSid.Equals($requestedManager)){
            throw 'Установку должен подтвердить выбранный администратор. Используйте его учётную запись в запросе Windows.'
        }
    }
    if ($ReportReader) {
        $readerSid=([Security.Principal.NTAccount]$ReportReader).Translate([Security.Principal.SecurityIdentifier])
    }
    if($service -or $config.InstallDir){throw 'Сначала удалите установленную копию через мастер.'}
    if(Test-Path -LiteralPath $base){
        $contents=@(Get-ChildItem -LiteralPath $base -Force)
        if($contents.Count -and !$config.DataDir -and $base -ne $legacy){throw 'Выберите пустую папку для новой установки.'}
        if(@($contents | Where-Object {$_.Name -ne 'Data' -or $_.FullName -ne $data}).Count){throw 'Выберите пустую папку или удалите предыдущую установку через мастер.'}
    }
    if($DesktopShortcut -and (Test-Path -LiteralPath $desktop)){throw 'На рабочем столе уже есть ярлык USB-Audit. Снимите отметку о создании ярлыка или переименуйте существующий ярлык.'}
    if ($DestinationFolder) {
        $folders=@(foreach($f in $DestinationFolder){
            $resolved=Get-Item -LiteralPath $f
            if(!$resolved.PSIsContainer -or $resolved.FullName -notmatch '^[A-Za-z]:\\.+' -or $resolved.Attributes -band [IO.FileAttributes]::ReparsePoint){throw "Недопустимая локальная папка: $f"}
            @{path=$resolved.FullName}
        })
    }
    $usbAuditBaseline=$null
    $removableAuditWasEnabled=$false
    if($ConfigureWindowsAudit){
        $usbAuditBaseline=Read-WindowsUsbAudit
        $removableAuditWasEnabled=[bool]((Get-WindowsAuditSetting '0cce9245-69ae-11d9-bed3-505054503030') -band 1)
        if($usbAuditBaseline.ValueExisted -and !$usbAuditBaseline.Dword){
            throw 'HotPlugSecureOpen имеет неожиданный тип. Проверьте параметры Windows или снимите галочку настройки аудита.'
        }
    }
    # Записываем путь перед изменениями, чтобы мастер мог удалить частично установленную копию.
    [void](New-Item -Path $key -Force)
    Set-ItemProperty -LiteralPath $key -Name DataDir -Value $data
    Set-ItemProperty -LiteralPath $key -Name ManagerSid -Value $managerSid.Value
    Set-ItemProperty -LiteralPath $key -Name InstallDir -Value $base
    # Родитель Program Files защищён. Закрываем наследование до размещения кода и журналов.
    [void][IO.Directory]::CreateDirectory($base)
    $acl=Get-Acl -LiteralPath $base
    $acl.SetAccessRuleProtection($true,$false)
    $acl.SetOwner([Security.Principal.SecurityIdentifier]'S-1-5-32-544')
    foreach ($id in 'S-1-5-18','S-1-5-32-544') {
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
            [Security.Principal.SecurityIdentifier]$id,'FullControl','ContainerInherit,ObjectInherit','None','Allow'))
    }
    Set-Acl -LiteralPath $base -AclObject $acl
    foreach ($leaf in 'Runtime','Reports','Archive') { [void][IO.Directory]::CreateDirectory((Join-Path $data $leaf)) }
    # Record successful and denied modification requests on this private archive directory.
    $folder=Join-Path $data 'Archive'
    $archiveAcl=Get-Acl -LiteralPath $folder -Audit
    # Храним архивы под отдельным списком прав. Просмотр выполняется через HTML.
    $archiveAcl.SetAccessRuleProtection($true,$false)
    foreach($ace in $archiveAcl.GetAccessRules($true,$false,[Security.Principal.SecurityIdentifier])){
        $archiveAcl.RemoveAccessRuleSpecific($ace)
    }
    foreach($sid in 'S-1-5-18','S-1-5-32-544'){
        $archiveAcl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
            [Security.Principal.SecurityIdentifier]$sid,'FullControl','ContainerInherit,ObjectInherit','None','Allow'))
    }
    $archiveAcl.AddAuditRule([Security.AccessControl.FileSystemAuditRule]::new(
        [Security.Principal.SecurityIdentifier]'S-1-1-0',[Security.AccessControl.FileSystemRights]0xd0156,
        'ContainerInherit,ObjectInherit','None','Success,Failure'))
    Set-Acl -LiteralPath $folder -AclObject $archiveAcl
    $reports=Join-Path $data 'Reports'
    $acl=Get-Acl -LiteralPath $reports
    foreach($rule in $acl.GetAccessRules($true,$false,[Security.Principal.SecurityIdentifier])){
        if($rule.IdentityReference.Value -notin 'S-1-5-18','S-1-5-32-544'){$acl.RemoveAccessRuleSpecific($rule)}
    }
    if($readerSid){$acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($readerSid,'ReadAndExecute','ContainerInherit,ObjectInherit','None','Allow'))}
    Set-Acl -LiteralPath $reports -AclObject $acl
    if ($DestinationFolder) {
        @{format='usb-destinations-v1';folders=$folders} | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath (Join-Path $data 'destinations.json') -Encoding UTF8
    }
    Copy-Item -LiteralPath $source.FullName -Destination $exe
    if ($readerSid) {
        $exeAcl=Get-Acl -LiteralPath $exe
        $exeAcl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($readerSid,'ReadAndExecute','Allow'))
        Set-Acl -LiteralPath $exe -AclObject $exeAcl
    }
    $viewer=Join-Path $PSScriptRoot 'USB-Audit-Reader.exe'
    if(Test-Path -LiteralPath $viewer){
        $target=Join-Path $base 'USB-Audit-Reader.exe'
        Copy-Item -LiteralPath $viewer -Destination $target
        Copy-Item -LiteralPath $PSCommandPath -Destination (Join-Path $base 'USB-Audit-Archive.ps1')
        Set-Acl -LiteralPath $target -AclObject (Get-Acl -LiteralPath $exe)
        foreach($file in 'Inventory.ps1','KernelFileTrace.cs','KernelTransferMatcher.cs','TraceObserver.cs'){
        Assert-ProtectedPath (Join-Path (Join-Path $data 'Runtime') $file)
    }
    $link=Join-Path ([Environment]::GetFolderPath('CommonPrograms')) 'USB-Audit — просмотр журнала.lnk'
        $shortcut=(New-Object -ComObject WScript.Shell).CreateShortcut($link)
        $shortcut.Arguments='"'+(Join-Path $data 'Reports\USB-Audit.html')+'"'
        $shortcut.TargetPath=$target
        $shortcut.Save()
        if($DesktopShortcut){Copy-Item -LiteralPath $link -Destination $desktop}
        $guide=Join-Path $PSScriptRoot 'USB-Audit-Guide.html'
        if(Test-Path -LiteralPath $guide){
            $installedGuide=Join-Path $base 'USB-Audit-Guide.html'
            Copy-Item -LiteralPath $guide -Destination $installedGuide
            Set-Acl -LiteralPath $installedGuide -AclObject (Get-Acl -LiteralPath $exe)
        }
    }
    try {
        if($ConfigureWindowsAudit){
            Set-ItemProperty -LiteralPath $key -Name WindowsUsbAuditChange -Value (ConvertTo-Json -InputObject $usbAuditBaseline -Compress)
            Enable-ManagedAuditPolicy $key
            Enable-ManagedUsbAudit
            # Applying either setting may briefly change the other. Check the final state.
            if(!(Test-RequiredAuditPolicy) -or !(Test-ManagedUsbAuditEnabled)){
                Enable-ManagedAuditPolicy $key
                Enable-ManagedUsbAudit
            }
            if(!(Test-RequiredAuditPolicy) -or !(Test-ManagedUsbAuditEnabled)){
                throw 'Windows не подтвердила параметры аудита USB. Проверьте действующую политику АРМ.'
            }
        }
        $reportPath=Join-Path $data 'Reports\USB-Audit.html'
        $previousReportWrite=[IO.File]::GetLastWriteTimeUtc($reportPath)
        New-Service -Name $name -BinaryPathName $image -DisplayName 'USB-Audit (Rust)' -StartupType Automatic | Out-Null
        Start-Service $name
    } catch {
        if($ConfigureWindowsAudit){Restore-ManagedWindowsAudit $key -InstallFailed}
        throw
    }
    $auditChanged=$ConfigureWindowsAudit -and (!$removableAuditWasEnabled -or !$usbAuditBaseline.Dword -or $usbAuditBaseline.Before -ne 1)
    $usbStatus=Get-UsbSetupStatus ([bool]$ConfigureWindowsAudit) $auditChanged
    $reportWait=[Diagnostics.Stopwatch]::StartNew()
    while(!(Test-UpdatedUsbReport $reportPath $previousReportWrite) -and $reportWait.Elapsed.TotalSeconds -lt 20){
        Start-Sleep -Milliseconds 400
    }
    $reportStatus=if(Test-UpdatedUsbReport $reportPath $previousReportWrite){
        'Создан новый HTML-отчёт со сценарием, совместимым с ранними версиями Chromium Edge.'
    } else {
        'Служба запущена. Новый HTML ещё не готов. Проверьте время обновления перед открытием отчёта.'
    }
    $usbStatus=$reportStatus+[Environment]::NewLine+[Environment]::NewLine+$usbStatus
    if($ReportUsbSetupStatus){
        'USB-AUDIT-SETUP-STATUS:'+ [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($usbStatus))
    } else {
        Write-Information $usbStatus -InformationAction Continue
    }
    Get-Service $name
} finally {
    if($hasLock){$mutex.ReleaseMutex()}
    $mutex.Dispose()
}
