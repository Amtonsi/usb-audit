param([Parameter(Mandatory)][string]$Output)
$ErrorActionPreference='Stop'
$root=Split-Path (Split-Path $PSScriptRoot -Parent) -Parent
$source=@(
    Get-ChildItem -LiteralPath (Join-Path $root 'rust\src') -Filter '*.rs' -File | Sort-Object Name | ForEach-Object {"rust/src/$($_.Name)"}
    'rust/Cargo.toml'
    'rust/Cargo.lock'
    'rust/setup/setup.manifest'
    'rust/setup/Build.ps1'
    'rust/setup/Build-Guide.ps1'
    'rust/setup/Guide.template.html'
    'rust/setup/Guide-evidence.json'
    'rust/setup/Setup.cs'
    'rust/setup/Reader.cs'
    'rust/setup/ReportFile.cs'
    'rust/Manage-Service.ps1'
    'rust/Installed-Releases.json'
    'rust/examples/denial-kes-ru.json'
    'tools/Uninstall-UsbAudit.ps1'
    'rust/Inventory.ps1'
    'rust/TraceBridge.ps1'
    'rust/TraceObserver.cs'
    'src/Collector.ps1'
    'src/TransferAudit.ps1'
    'src/KernelFileTrace.cs'
    'src/KernelTransferMatcher.cs'
    'src/Report.ps1'
    'src/viewer.html'
)
$template=Get-Content -LiteralPath (Join-Path $PSScriptRoot 'Guide.template.html') -Raw -Encoding UTF8
$license=[Net.WebUtility]::HtmlEncode((Get-Content -LiteralPath (Join-Path $root 'LICENSE') -Raw -Encoding UTF8))
$listing=foreach($name in $source) {
    $label=[Net.WebUtility]::HtmlEncode($name)
    $code=[Net.WebUtility]::HtmlEncode((Get-Content -LiteralPath (Join-Path $root $name) -Raw -Encoding UTF8))
    "<details><summary>$label</summary><pre><code>$code</code></pre></details>"
}
function Encode-Html([string]$value){[Net.WebUtility]::HtmlEncode($value)}
$evidence=Get-Content -LiteralPath (Join-Path $PSScriptRoot 'Guide-evidence.json') -Raw -Encoding UTF8 | ConvertFrom-Json
$fields=[ordered]@{time='Время';env='Среда';run='Выполнение';expected='Ожидаемое поведение и критерий';fact='Фактический результат'}
$cards=foreach($entry in $evidence){
    $rows=foreach($key in $fields.Keys){"<tr><th scope=""row"">$($fields[$key])</th><td>$(Encode-Html $entry.$key)</td></tr>"}
    $history=$entry.status -eq 'ИСТОРИЯ'
    $class=if($history){'test-badge history'}else{'test-badge'}
    $table="<table><tbody>$($rows -join '')<tr><th scope=""row"">Статус</th><td><span class=""$class"">$(Encode-Html $entry.status)</span></td></tr></tbody></table>"
    $proof=$entry.proof
    if($entry.proofFile){$proof+=[Environment]::NewLine+[Environment]::NewLine+(Get-Content -Raw -Encoding UTF8 -LiteralPath (Join-Path $root $entry.proofFile))}
    $refs=foreach($url in $entry.refs){'<a href="{0}">Выпуск {1}</a>' -f (Encode-Html $url),(Encode-Html ($url.Split('/')[-1]))}
    $kind=if($history){'Архивная выписка'}else{'Протокол проверки'}
    $title=Encode-Html ($entry.id+'. '+$entry.title)
    $protocol=@"
<!doctype html><html lang="ru"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>$kind · $($entry.id)</title>
<style>body{max-width:54rem;margin:2rem auto;padding:0 1.25rem;font:16px/1.55 "Segoe UI",Arial,sans-serif;color:#151515}header{border-bottom:4px solid #f4ce20}h1{font-size:1.65rem;line-height:1.2}table{border-collapse:collapse;width:100%;margin:1.5rem 0}th,td{border-bottom:1px solid #aaa;text-align:left;padding:.5rem;vertical-align:top}th{width:26%;background:#f2f2f2}.body{white-space:pre-wrap;overflow-wrap:anywhere}a{color:inherit}</style></head>
<body><header><p>USB-Audit · $kind</p><h1>$title</h1></header>$table<h2>Подтверждение</h2><div class="body">$(Encode-Html $proof)</div><p>$($refs -join ' · ')</p></body></html>
"@
    $bytes=[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($protocol))
    "<article class=""test-card"" id=""$($entry.id)""><h3>$title</h3>$table<p class=""test-proof""><a download=""USB-Audit-$($entry.id).html"" href=""data:text/html;charset=utf-8;base64,$bytes"">Скачать подтверждение</a> $($refs -join ' · ')</p></article>"
}
$html=$template.Replace('@@CARDS@@',($cards -join [Environment]::NewLine)).Replace('@@LICENSE@@',$license).Replace('@@LISTING@@',($listing -join [Environment]::NewLine))
[IO.File]::WriteAllText($Output,$html,[Text.UTF8Encoding]::new($false))
