$ErrorActionPreference='Stop'
$root=Join-Path $env:ProgramFiles 'USB-Audit-Rust\Data'
$identity=[Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
$svc=Get-CimInstance Win32_Service -Filter "Name='UsbAuditRust'"
$os=Get-CimInstance Win32_OperatingSystem
$report=Join-Path $root 'Reports\USB-Audit.html'
$access=$false
try { $access=[bool](Get-WinEvent -LogName Security -MaxEvents 1 -ErrorAction Stop) } catch {}
[ordered]@{ windows=$os.Caption;build=$os.BuildNumber;boot=$os.LastBootUpTime.ToUniversalTime().ToString('o')
admin=$identity.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
securityReadable=$access;service=$svc.State;startMode=$svc.StartMode;account=$svc.StartName
interactiveUser=(Get-CimInstance Win32_ComputerSystem).UserName;reportExists=(Test-Path -LiteralPath $report)
reportUtc=$(if(Test-Path -LiteralPath $report){[IO.File]::GetLastWriteTimeUtc($report).ToString('o')})
usbCount=@(Get-CimInstance Win32_DiskDrive | Where-Object InterfaceType -eq USB).Count } |
ConvertTo-Json | Set-Content -LiteralPath 'C:\UsbAuditQA\status.json' -Encoding UTF8
