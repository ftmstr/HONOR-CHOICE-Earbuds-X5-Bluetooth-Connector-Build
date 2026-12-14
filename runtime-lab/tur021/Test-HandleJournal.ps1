$ErrorActionPreference='Stop'
$root=Join-Path $env:RUNNER_TEMP ('X5-TUR021-'+[guid]::NewGuid().ToString('N'))
$sid=[Security.Principal.WindowsIdentity]::GetCurrent().User
$acl=New-Object Security.AccessControl.DirectorySecurity
$acl.SetOwner($sid);$acl.SetAccessRuleProtection($true,$false)
$acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($sid,'FullControl','ContainerInherit,ObjectInherit','None','Allow')))
[IO.Directory]::CreateDirectory($root,$acl) | Out-Null
$target=Join-Path $root 'target'
New-Item -ItemType Directory -Path $target | Out-Null
New-Item -ItemType Junction -Path (Join-Path $root 'junction') -Target $target | Out-Null
$env:X5_TUR021_ROOT=$root
& (Join-Path $PSScriptRoot 'out\X5HandleJournalFixture.exe')
if($LASTEXITCODE -ne 0){throw 'Isolated handle journal qualification failed'}
# No recursive deletion; the ephemeral runner discards its own isolated test directory.
'FIXTURE_ONLY; PRODUCTION_WRITES_DISABLED'
