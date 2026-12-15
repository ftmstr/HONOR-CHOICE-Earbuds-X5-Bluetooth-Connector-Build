# Build only by default. Never launches the GUI or Bluetooth mutation worker.
param([ValidateSet('x86','x64')][string]$Arch='x64',[switch]$RunOfflineTests)
$ErrorActionPreference='Stop'
$root=Split-Path -Parent $PSScriptRoot
$vswhere=Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
if(!(Test-Path -LiteralPath $vswhere)){throw 'BLOCKED: vswhere absent'}
$vs=@(& $vswhere -latest -products '*' -requires Microsoft.Component.MSBuild -property installationPath)
if($LASTEXITCODE -ne 0 -or $vs.Count -ne 1 -or !$vs[0]){throw 'BLOCKED: Visual Studio absent'}
$csc=Join-Path $vs[0] 'MSBuild\Current\Bin\Roslyn\csc.exe'
$ref=Join-Path ${env:ProgramFiles(x86)} 'Reference Assemblies\Microsoft\Framework\.NETFramework\v4.8'
if(!(Test-Path -LiteralPath $csc) -or !(Test-Path -LiteralPath $ref)){throw 'BLOCKED: compiler or reference assemblies absent'}
$refs=@('mscorlib','System','System.Core','System.Drawing','System.Windows.Forms') | ForEach-Object {
    $p=Join-Path $ref ($_+'.dll'); if(!(Test-Path -LiteralPath $p)){throw "Missing reference $p"}; '/r:'+$p
}
$src=@(Get-ChildItem -LiteralPath (Join-Path $root 'src') -Filter '*.cs' -File | Sort-Object Name | ForEach-Object FullName)
if($src.Count -ne 16){throw 'Unexpected source set'}
$policy=Join-Path $root 'src\RepairPolicy.csv'
$dest=Join-Path $root ('qualification\managed-v094-'+$Arch+'-'+[guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $dest | Out-Null
$common=@('/nologo','/nostdlib+','/codepage:65001','/deterministic+',('/platform:'+$Arch),('/resource:'+$policy+',X5.RepairPolicy.csv'))+$refs
function Build-Target([string]$Name,[string]$Main,[string]$Kind,[string[]]$Sources){
    $output=Join-Path $dest $Name
    & $csc @common ('/target:'+$Kind) ('/main:'+$Main) ('/out:'+$output) @Sources
    if($LASTEXITCODE -ne 0 -or !(Test-Path -LiteralPath $output)){throw "COMPILE FAILED: $Name"}
}
# Existing application embeds v0.7.0 worker name; preserve both names unchanged.
Build-Target 'X5Worker-v0.7.0.exe' 'X5Compat.Worker' 'exe' $src
Build-Target 'X5Compat-v0.7.0.exe' 'X5Compat.Program' 'winexe' $src
Build-Target 'X5ManagedTests.exe' 'X5Compat.ManagedTests' 'exe' ($src+@(Join-Path $root 'tests\ManagedTests.cs'))
if($RunOfflineTests){
    & (Join-Path $dest 'X5ManagedTests.exe')
    if($LASTEXITCODE -ne 0){throw 'OFFLINE MANAGED TEST FAILED'}
} else {'MANAGED_RUNTIME=NOT_RUN'}
Get-ChildItem -LiteralPath $dest -Filter '*.exe' | Get-FileHash -Algorithm SHA256 | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $dest 'SHA256.json') -Encoding UTF8
'COMPILE_ONLY_OUTPUT='+$dest
'GUI_AND_WORKER_EXECUTION=NOT_RUN; PHYSICAL=NOT_RUN; RELEASE=HARD_NO_GO'
