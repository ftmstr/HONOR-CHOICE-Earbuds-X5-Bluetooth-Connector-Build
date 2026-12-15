$ErrorActionPreference='Stop'
$exe=Join-Path $PSScriptRoot 'out\X5NativeBridgeFixture.exe'
$managed=Join-Path $PSScriptRoot 'out\X5BoundaryFixture.exe'
$env:X5_TUR028_NATIVE_HASH=(Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash
$env:X5_TUR028_SELF_HASH=(Get-FileHash -LiteralPath $managed -Algorithm SHA256).Hash
$sid=[Security.Principal.WindowsIdentity]::GetCurrent().User
function New-Root {
 $root=Join-Path $env:RUNNER_TEMP ('X5-TUR026-'+[guid]::NewGuid().ToString('N'))
 $acl=New-Object Security.AccessControl.DirectorySecurity
 $acl.SetOwner($sid);$acl.SetAccessRuleProtection($true,$false)
 $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($sid,'FullControl','ContainerInherit,ObjectInherit','None','Allow')))
 [IO.Directory]::CreateDirectory($root,$acl) | Out-Null
 $env:X5_TUR026_ROOT=$root
 return (Join-Path $root 'fixture.pending')
}
function Test-Read([string]$label,[string]$expected,[byte[]]$data,[bool]$exists,[bool]$protect) {
 $path=New-Root
 if($exists){
  [IO.File]::WriteAllBytes($path,$data)
  if($protect){
   $acl=New-Object Security.AccessControl.FileSecurity
   $acl.SetOwner($sid);$acl.SetAccessRuleProtection($true,$false)
   $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($sid,'FullControl','Allow')))
   Set-Acl -LiteralPath $path -AclObject $acl
  }
  $before=(Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash
 }
 $result=@(& $managed native)
 if($LASTEXITCODE -ne 0 -or $result.Count -ne 1 -or $result[0] -ne $expected){throw "Managed bridge failed: $label"}
 if($exists){if((Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash -ne $before){throw 'Reader changed bytes'}}
 elseif(Test-Path -LiteralPath $path){throw 'Reader created a record'}
 "PASS $label"
}
function Make-Record([byte]$state,[byte]$seq){
 $b=New-Object byte[] 52
 [Array]::Copy([Text.Encoding]::ASCII.GetBytes('X5J1'),$b,4)
 $b[4]=1;$b[5]=$state;$b[8]=7;$b[12]=3;$b[16]=$seq
 $sha=[Security.Cryptography.SHA256]::Create()
 try{[Array]::Copy($sha.ComputeHash($b,0,20),0,$b,20,32)}finally{$sha.Dispose()}
 return ,$b
}
$a=Make-Record 3 1;$b=Make-Record 4 2
$chain=[byte[]]($a+$b)
$bad=[byte[]]$chain.Clone();$bad[10]=$bad[10] -bxor 1
Test-Read 'ABSENT_DISTINCT' 'ABSENT_HOLD' $null $false $false
Test-Read 'EMPTY_DISTINCT' 'EMPTY_HOLD' ([byte[]]@()) $true $true
Test-Read 'VALID_PREFIX_PENDING' 'BINARY_PENDING_HOLD' $a $true $true
Test-Read 'LEGACY_RECONNECT_CLASSIFIED' 'LEGACY_RECONNECT_HOLD' ([Text.Encoding]::ASCII.GetBytes('X5V04|RECONNECT|12345678-1234-1234-1234-123456789abc')) $true $true
$cases=@{'extra'='PROCESS_INVALID_HOLD';'stderr'='PROCESS_INVALID_HOLD';'exit'='PROCESS_INVALID_HOLD';'large'='PROCESS_INVALID_HOLD';'timeout'='PROCESS_TIMEOUT_HOLD';'digest'='IMAGE_DIGEST_HOLD'}
foreach($mode in $cases.Keys){
 $r=@(& $managed $mode)
 if($LASTEXITCODE -ne 0 -or $r.Count -ne 1 -or $r[0] -ne $cases[$mode]){throw "Boundary case failed: $mode ($r)"}
 "PASS BOUNDARY_$($mode.ToUpperInvariant())"
}
'TUR028_RUNTIME_PASS=10/10; FIXTURE_ONLY; PRODUCTION_AUTHORIZATION=BLOCKED; BLUETOOTH=NOT_RUN'
exit 0
