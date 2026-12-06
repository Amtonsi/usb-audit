param([string]$Binary=(Join-Path $PSScriptRoot '..\target\release\usb-audit.exe'),[string]$Output=(Join-Path $PSScriptRoot '..\USB-Audit-Installer.exe'))
$ErrorActionPreference='Stop'
[void][IO.Directory]::CreateDirectory((Join-Path $PSScriptRoot '..\target'))
$guide=Join-Path $PSScriptRoot '..\target\USB-Audit-Guide.html'
& (Join-Path $PSScriptRoot 'Build-Guide.ps1') -Output $guide
Push-Location $PSScriptRoot
try {
    & "$env:SystemRoot\Microsoft.NET\Framework64\v4.0.30319\csc.exe" /nologo /platform:x64 /target:winexe /reference:System.Windows.Forms.dll /reference:System.Drawing.dll /reference:System.Web.Extensions.dll /out:..\target\USB-Audit-Reader.exe Reader.cs ReportFile.cs
    if($LASTEXITCODE){throw "Reader build failed"}
    & "$env:SystemRoot\Microsoft.NET\Framework64\v4.0.30319\csc.exe" /nologo /platform:x64 /target:winexe /win32manifest:setup.manifest /reference:System.Windows.Forms.dll /reference:System.Drawing.dll "/resource:$Binary,usb-audit.exe" '/resource:..\Manage-Service.ps1,Manage-Service.ps1' /resource:..\target\USB-Audit-Reader.exe,USB-Audit-Reader.exe /reference:Microsoft.CSharp.dll /reference:System.Management.dll "/resource:$guide,USB-Audit-Guide.html" "/out:$Output" Setup.cs ReportFile.cs
    if ($LASTEXITCODE){throw 'Setup build failed'}
} finally {Pop-Location}
