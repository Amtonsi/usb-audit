param([Parameter(Mandatory)][string]$Reader)
$ErrorActionPreference='Stop'
Add-Type -AssemblyName System.Windows.Forms
$kind=[Reflection.Assembly]::Load([IO.File]::ReadAllBytes($Reader)).GetType('Reader')
$flags=[Reflection.BindingFlags]'Instance,NonPublic'
$constructor=$kind.GetConstructor($flags,$null,[type[]]@([string]),$null)
$archiveMethod=$kind.GetMethod('Archives',$flags)
$archiveName=$kind.GetMethod('ArchiveName',[Reflection.BindingFlags]'Static,NonPublic')
if($archiveName.Invoke($null,@('Archive/usb-test.jsonl')) -cne 'usb-test.jsonl'){throw 'Valid archive rejected'}
$rejected=$false
try{$null=$archiveName.Invoke($null,@('Archive/..\test.jsonl'))}catch{$rejected=$_.Exception.GetBaseException() -is [ArgumentException]}
if(!$rejected){throw 'Invalid archive should be rejected'}
$path=Join-Path $env:TEMP ('usb-audit-reader-'+[guid]::NewGuid().ToString('N')+'.html')
$encoded=[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes('Archive/usb-test.jsonl'))
$html='<script type="application/octet-stream" class="log-source" data-name="'+$encoded+'"></script>'
[IO.File]::WriteAllText($path,$html)
$form=$constructor.Invoke([object[]]@($path.PSObject.BaseObject))
try{
 $action=@($form.Controls|ForEach-Object {$_.Controls}|Where-Object Text -eq 'Перенести в архив')
 if($action.Count -ne 1 -or $action[0].Enabled){throw 'A detached report must have a disabled Archive button'}
 $script:result=$null
 $timer=New-Object Windows.Forms.Timer
 $timer.Interval=150
 $timer.Add_Tick({
  $timer.Stop()
  $dialog=[Windows.Forms.Application]::OpenForms | Where-Object Text -eq 'Архивы журнала USB' | Select-Object -First 1
  if(!$dialog){$script:result='Archive dialog missing';return}
  try{
   $list=$dialog.Controls|Where-Object {$_ -is [Windows.Forms.ListBox]}
   $buttons=@($dialog.Controls|ForEach-Object {$_.Controls}|Where-Object {$_ -is [Windows.Forms.Button]})
   $delete=$buttons|Where-Object Text -eq 'Удалить архив'
   $save=$buttons|Where-Object Text -eq 'Сохранить копию…'
   if(!$delete -or !$save -or $delete.Enabled -or $save.Enabled){throw 'Archive controls must start disabled'}
   $list.SelectedIndex=0
   if($delete.Enabled -or !$save.Enabled){throw 'Read-only report permits copying but not deletion'}
   $script:result='PASS'
  }catch{$script:result=$_.Exception.Message}finally{$dialog.Close()}
 })
 try{
  $timer.Start()
  $null=$archiveMethod.Invoke($form,$null)
 }finally{$timer.Dispose()}
 if($script:result -ne 'PASS'){throw $script:result}
 'PASS: archive and delete controls, read-only copy, archive name validation'
}finally{$form.Dispose();[IO.File]::Delete($path)}
