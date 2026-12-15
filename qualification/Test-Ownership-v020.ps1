# Compile and run the dedicated inert fixture, not the GUI or worker entry points.
param([ValidateSet('x86','x64')][string]$Arch='x64')
$ErrorActionPreference='Stop'
$root=Split-Path -Parent $PSScriptRoot
$vswhere=Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
$vs=@(& $vswhere -latest -products '*' -requires Microsoft.Component.MSBuild -property installationPath)
if($LASTEXITCODE -ne 0 -or $vs.Count -ne 1 -or !$vs[0]){throw 'Visual Studio missing'}
$csc=Join-Path $vs[0] 'MSBuild\Current\Bin\Roslyn\csc.exe'
$ref=Join-Path ${env:ProgramFiles(x86)} 'Reference Assemblies\Microsoft\Framework\.NETFramework\v4.8'
$refs=@('mscorlib','System','System.Core','System.Drawing','System.Windows.Forms') | ForEach-Object {'/r:'+(Join-Path $ref ($_+'.dll'))}
$src=@(Get-ChildItem -LiteralPath (Join-Path $root 'src') -Filter '*.cs' -File | Sort-Object Name | ForEach-Object FullName)
if($src.Count -ne 16){throw 'Unexpected source set'}
$dest=Join-Path $root ('qualification\runtime-tur020-'+$Arch)
New-Item -ItemType Directory -Path $dest | Out-Null
$exe=Join-Path $dest 'X5RuntimeOwnershipTests.exe'
$policy=Join-Path $root 'src\RepairPolicy.csv'
& $csc @refs /nologo /nostdlib+ /codepage:65001 /deterministic+ ('/platform:'+$Arch) '/target:exe' '/main:X5Compat.RuntimeOwnershipTests' ('/resource:'+$policy+',X5.RepairPolicy.csv') ('/out:'+$exe) @src (Join-Path $root 'tests\RuntimeOwnershipTests.cs')
if($LASTEXITCODE -ne 0 -or !(Test-Path -LiteralPath $exe)){throw 'Runtime fixture compile failed'}
& $exe
if($LASTEXITCODE -ne 0){throw 'Runtime fixture failed'}
Get-FileHash -LiteralPath $exe -Algorithm SHA256 | Select-Object Algorithm,Hash | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $dest 'SHA256.json') -Encoding UTF8
