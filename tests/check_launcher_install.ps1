# Test the install button with a hidden form and an ordinary child process.
$ErrorActionPreference='Stop'
Add-Type -AssemblyName System.Windows.Forms
$source=[IO.File]::ReadAllText((Join-Path (Split-Path $PSScriptRoot) 'src\Launcher.cs'))
$elevation='start.Verb = "runas";'
if ([regex]::Matches($source,[regex]::Escape($elevation)).Count -ne 1) { throw 'Expected one installer elevation boundary' }
# Preserve the wait, exit code and WinForms handler. Replace only the elevated command.
$source=$source.Replace($elevation,@'
        start.FileName = Path.Combine(Environment.SystemDirectory,"cmd.exe");
        start.Arguments = "/d /c exit " + Environment.GetEnvironmentVariable("USB_AUDIT_TEST_EXIT");
        start.UseShellExecute = false;
        start.CreateNoWindow = true;
'@)
$types=Add-Type -TypeDefinition $source -PassThru -WarningAction SilentlyContinue -ReferencedAssemblies System.dll,System.Core.dll,System.Drawing.dll,System.Windows.Forms.dll,System.Security.dll,System.Xml.dll
$dashboard=$types | Where-Object Name -eq 'Dashboard'
$flags=[Reflection.BindingFlags]'Instance,NonPublic'
$assembly=$dashboard.Assembly
$pickerType=$assembly.GetType('AdministratorPicker',$true)
$catalogType=$assembly.GetType('UsbAudit+AdminCatalog',$true)
$accountType=$assembly.GetType('UsbAudit+AdminAccount',$true)
$sampleSid='S-1-5-21-100-200-300-1001'
foreach ($mode in 'fresh','saved','missing','empty') {
    $catalog=[Activator]::CreateInstance($catalogType,$true)
    if ($mode -ne 'empty') {
        $account=[Activator]::CreateInstance($accountType,$true)
        $accountType.GetField('Name',$flags).SetValue($account,'QA\operator')
        $accountType.GetField('Sid',$flags).SetValue($account,$sampleSid)
        $catalogType.GetField('Accounts',$flags).GetValue($catalog).Add($account)
    }
    if ($mode -in 'saved','missing') {
        $priorSid=if ($mode -eq 'saved') { $sampleSid } else { 'S-1-5-21-100-200-300-1002' }
        $catalogType.GetField('ConfiguredSid',$flags).SetValue($catalog,$priorSid)
    }
    $picker=[Activator]::CreateInstance($pickerType,$flags,$null,[object[]]@($catalog),$null)
    try {
        if ($picker.AcceptButton.Enabled -ne ($mode -eq 'saved')) { throw "Unexpected default choice: $mode" }
        if ($mode -ne 'empty') {
            $pickerType.GetField('accounts',$flags).GetValue($picker).SelectedIndex=0
            if (!$picker.AcceptButton.Enabled -or $pickerType.GetProperty('SelectedSid',$flags).GetValue($picker) -ne $sampleSid) {
                throw "Cannot confirm the intended account: $mode"
            }
        }
    } finally { $picker.Dispose() }
}
$form=[Activator]::CreateInstance($dashboard,$true)
$original=[Environment]::GetEnvironmentVariable('USB_AUDIT_TEST_EXIT')
try {
    $state=$dashboard.GetField('state',$flags).GetValue($form)
    $initial=$state.Text
    $button=$dashboard.GetField('install',$flags).GetValue($form)
    $handler=$dashboard.GetMethod('Run',$flags)
    $previous=$null
    $lost=@()
    foreach ($code in 3,57,1) {
        [Environment]::SetEnvironmentVariable('USB_AUDIT_TEST_EXIT',[string]$code)
        $task=$handler.Invoke($form,[object[]]@('install'))
        $timer=[Diagnostics.Stopwatch]::StartNew()
        while (!$task.IsCompleted -and $timer.Elapsed.TotalSeconds -lt 10) {
            [Windows.Forms.Application]::DoEvents()
            Start-Sleep -Milliseconds 10
        }
        if (!$task.IsCompleted) { throw 'Installer UI did not finish' }
        $null=$task.GetAwaiter().GetResult()
        if (!$button.Enabled -or $state.Text -eq $initial -or $state.Text -eq $previous) {
            $lost+=$code
        } elseif ($code -ne 3 -and !$state.Text.Contains([string]$code)) { throw "Missing child exit code $code" }
        $previous=$state.Text
    }
    if ($lost.Count) { throw "Lost child exit codes in the main window: $($lost -join ', ')" }
} finally {
    [Environment]::SetEnvironmentVariable('USB_AUDIT_TEST_EXIT',$original)
    $form.Dispose()
}
Write-Output 'Install button: cancellation, abnormal exit, reported failure and subsequent retry passed.'
Write-Output 'Account picker: fresh setup, saved choice, unavailable choice and empty account list passed.'
