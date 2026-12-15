$ErrorActionPreference='Stop'
$exe=Join-Path $PSScriptRoot 'out\X5NativeTimeoutFixture.exe'
$managed=Join-Path $PSScriptRoot 'out\X5ManagedTimeoutFixture.exe'
$env:X5_TUR032_NATIVE_HASH=(Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash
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
 $result=@(& $managed)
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
$a=Make-Record 3 1
Test-Read 'NATIVE_PARTIAL_TIMEOUT_HOLD' 'PROCESS_TIMEOUT_HOLD' $a $true $true
'TUR032_RUNTIME_PASS=1/1; FIXTURE_ONLY; PRODUCTION_AUTHORIZATION=BLOCKED; BLUETOOTH=NOT_RUN'
exit 0
