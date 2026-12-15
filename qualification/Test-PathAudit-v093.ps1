$ErrorActionPreference='Stop'
$exe=Join-Path $PSScriptRoot 'X5PathAudit-v093.exe'
$root=Join-Path $env:RUNNER_TEMP ('x5q-path-'+[guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory $root | Out-Null
$sid=[Security.Principal.WindowsIdentity]::GetCurrent().User
$acl=New-Object Security.AccessControl.DirectorySecurity
$acl.SetOwner($sid)
$acl.SetAccessRuleProtection($true,$false)
$rule=New-Object Security.AccessControl.FileSystemAccessRule($sid,'FullControl','ContainerInherit,ObjectInherit','None','Allow')
$acl.AddAccessRule($rule)
Set-Acl -LiteralPath $root -AclObject $acl
& $exe $root
if($LASTEXITCODE -ne 0){throw 'Private root rejected'}
# An inherited ACL on the lock must fail the conservative policy.
$lock=Join-Path $root 'lease.lock'
New-Item -ItemType File $lock | Out-Null
& $exe $root
if($LASTEXITCODE -ne 3){throw 'Inherited ACL accepted'}
$facl=New-Object Security.AccessControl.FileSecurity
$facl.SetOwner($sid);$facl.SetAccessRuleProtection($true,$false)
$fr=New-Object Security.AccessControl.FileSystemAccessRule($sid,'FullControl','Allow')
$facl.AddAccessRule($fr);Set-Acl -LiteralPath $lock -AclObject $facl
& $exe $root
if($LASTEXITCODE -ne 0){throw 'Protected lock rejected'}
# Test an extra well-known ordinary-user group in an isolated directory only.
$bad=Join-Path $root 'bad';New-Item -ItemType Directory $bad | Out-Null
$badAcl=Get-Acl -LiteralPath $root
$everyone=New-Object Security.Principal.SecurityIdentifier('S-1-1-0')
$badAcl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($everyone,'ReadAndExecute','Allow')))
Set-Acl -LiteralPath $bad -AclObject $badAcl
& $exe $bad
if($LASTEXITCODE -ne 3){throw 'Unexpected principal accepted'}
# Directory junction should not be traversed. Use isolated directories only.
$junction=Join-Path $root 'junction'
New-Item -ItemType Junction -Path $junction -Target $bad | Out-Null
& $exe $junction
if($LASTEXITCODE -ne 3){throw 'Junction accepted'}
'PASS path audit qualification; snapshot only, same session only'
