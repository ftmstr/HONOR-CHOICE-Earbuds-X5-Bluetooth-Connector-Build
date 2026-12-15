$ErrorActionPreference='Stop'
$exe=Join-Path $PSScriptRoot 'out\X5NativeBridgeFixture.exe'
$managed=Join-Path $PSScriptRoot 'out\X5ManagedBridgeFixture.exe'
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
 $lines=@(& $exe)
 if($LASTEXITCODE -ne 0 -or $lines.Count -ne 1 -or $lines[0].Length -gt 2080){throw "Native frame failed: $label"}
 $result=@(& $managed $lines[0])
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
Test-Read 'TWO_RECORD_OBSERVED_HOLD' 'BINARY_OBSERVED_HOLD' $chain $true $true
Test-Read 'CORRUPT_BINARY_HOLD' 'BINARY_INVALID_HOLD' $bad $true $true
Test-Read 'LEGACY_RECONNECT_CLASSIFIED' 'LEGACY_RECONNECT_HOLD' ([Text.Encoding]::ASCII.GetBytes('X5V04|RECONNECT|12345678-1234-1234-1234-123456789abc')) $true $true
Test-Read 'OVERSIZE_HOLD' 'UNQUALIFIED_HOLD' (New-Object byte[] 1025) $true $true
Test-Read 'UNPROTECTED_ACL_HOLD' 'UNQUALIFIED_HOLD' $chain $true $false
Test-Read 'LEGACY_REPAIR_CLASSIFIED' 'LEGACY_REPAIR_HOLD' ([Text.Encoding]::ASCII.GetBytes('X5V04|REPAIR|12345678-1234-1234-1234-123456789abc|2')) $true $true
Test-Read 'LEGACY_INVALID_UTF8' 'INVALID_HOLD' ([byte[]]@(255,254)) $true $true
Test-Read 'LEGACY_UNKNOWN_HOLD' 'LEGACY_UNKNOWN_HOLD' ([Text.Encoding]::ASCII.GetBytes('UNKNOWN')) $true $true
foreach($frame in @('X5JBR1|ABSENT_HOLD|00','X5JBR1|LEGACY_UNPARSED_HOLD|0','X5JBR1|LEGACY_UNPARSED_HOLD|GG','X5JBR1|PRODUCTION_AUTHORIZED|','X5JBR2|EMPTY_HOLD|','X5JBR1|LEGACY_UNPARSED_HOLD|58354A31',('X5JBR1|LEGACY_UNPARSED_HOLD|'+('AA'*1025)))) {
 $r=@(& $managed $frame)
 if($LASTEXITCODE -ne 0 -or $r.Count -ne 1 -or $r[0] -ne 'FRAME_INVALID_HOLD'){throw 'Malformed frame not held'}
}
'PASS SEVEN_MALFORMED_FRAMES_HELD'
'TUR027_RUNTIME_PASS=12/12; FIXTURE_ONLY; PRODUCTION_AUTHORIZATION=BLOCKED; BLUETOOTH=NOT_RUN'
exit 0
