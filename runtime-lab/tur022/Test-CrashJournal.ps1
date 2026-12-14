$ErrorActionPreference='Stop'
$exe=Join-Path $PSScriptRoot 'out\X5CrashJournalFixture.exe'
$sid=[Security.Principal.WindowsIdentity]::GetCurrent().User
function New-FixtureRoot {
 $root=Join-Path $env:RUNNER_TEMP ('X5-TUR022-'+[guid]::NewGuid().ToString('N'))
 $acl=New-Object Security.AccessControl.DirectorySecurity
 $acl.SetOwner($sid);$acl.SetAccessRuleProtection($true,$false)
 $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($sid,'FullControl','ContainerInherit,ObjectInherit','None','Allow')))
 [IO.Directory]::CreateDirectory($root,$acl) | Out-Null
 $env:X5_TUR022_ROOT=$root
}
function Invoke-Fixture([string]$mode) {
 $lines=@(& $exe $mode)
 if($LASTEXITCODE -ne 0 -or $lines.Count -ne 1){throw "Fixture failed: $mode"}
 return [string]$lines[0]
}
$count=0
New-FixtureRoot
if((Invoke-Fixture 'inspect') -ne 'NO_RECORD_NOT_AUTHORIZATION'){throw 'Unexpected fresh state'}
'PASS FRESH_ABSENCE_NOT_AUTHORIZATION';$count++
foreach($case in @(@{mode='seed-empty';state='PENDING_EMPTY';label='EMPTY'},@{mode='seed-partial';state='PENDING_INCOMPLETE';label='INCOMPLETE'},@{mode='seed-full';state='PENDING_INTENT';label='INTENT'})){
 New-FixtureRoot
 $psi=New-Object Diagnostics.ProcessStartInfo
 $psi.FileName=$exe;$psi.Arguments=$case.mode;$psi.UseShellExecute=$false;$psi.RedirectStandardOutput=$true;$psi.CreateNoWindow=$true
 $proc=[Diagnostics.Process]::Start($psi)
 if($null -eq $proc){throw 'Child start failed'}
 try {
  $ready=$proc.StandardOutput.ReadLineAsync()
  if(!$ready.Wait(10000)){throw 'Child readiness timeout'}
  if($ready.Result -notmatch '^READY; ID=([0-9A-F]{8}-[0-9A-F]{8}-[0-9A-F]{8})$'){throw 'Unexpected child readiness'}
  $identity=$Matches[1]
  if($proc.HasExited){throw 'Child exited before stop'}
  $proc.Kill()
  if(!$proc.WaitForExit(10000) -or $proc.ExitCode -eq 0){throw 'Forced process stop not confirmed'}
 } finally {
  if(!$proc.HasExited){$proc.Kill();$proc.WaitForExit(2000) | Out-Null}
  $proc.Dispose()
 }
 $expected=$case.state+'; ID='+$identity
 if((Invoke-Fixture 'inspect') -ne $expected){throw 'Post-stop state or identity mismatch'}
 'PASS STOP_RETAINS_'+$case.label;$count++
 if((Invoke-Fixture 'duplicate') -ne 'DUPLICATE_REJECTED'){throw 'Duplicate result mismatch'}
 if((Invoke-Fixture 'inspect') -ne $expected){throw 'Record changed after duplicate attempt'}
 'PASS DUPLICATE_RETAINS_'+$case.label;$count++
}
if($count -ne 7){throw 'Unexpected case count'}
'TUR022_RUNTIME_PASS=7/7; FORCED_PROCESS_STOP_ONLY; PRODUCTION_JOURNAL=BLOCKED; BLUETOOTH=NOT_RUN'
exit 0
