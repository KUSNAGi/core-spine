param([Parameter(Mandatory)][string]$StateDir,[Parameter(Mandatory)][string]$FixtureDir,[Parameter(Mandatory)][string]$ProjectDir,[Parameter(Mandatory)][string]$NodePath)
$ErrorActionPreference='Stop'
$me=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$trusted=@($me,'S-1-5-18','S-1-5-32-544','S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')
function Check-Object([string]$name,[bool]$leaf,[bool]$private) {
  $item=Get-Item -Force -LiteralPath $name
  if($item.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'reparse object'}
  $acl=$item.GetAccessControl()
  if($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $trusted){throw 'untrusted owner'}
  if(!$acl.AreAccessRulesCanonical){throw 'invalid ACL'}
  $rules=$acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])
  if(!$rules.Count){throw 'unverifiable ACL'}
  foreach($rule in $rules){
    if($rule.AccessControlType -ne 'Allow' -or ($rule.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly)){continue}
    if($rule.IdentityReference.Value -in $trusted){continue}
    # Parent delete-child, object deletion, ACL and ownership changes permit replacement.
    $mask=0xD0040
    if($leaf){$mask=$mask -bor 0x116}
    if($private -or (([long]$rule.FileSystemRights -band $mask) -ne 0)){throw 'unsafe ACL'}
  }
}
function Tree([string]$name,[bool]$private) {
  if([IO.DriveInfo]::new([IO.Path]::GetPathRoot($name)).DriveFormat -ne 'NTFS'){throw 'NTFS required'}
  $cur=$name
  while($cur){Check-Object $cur ($cur -eq $name) ($private -and $cur -eq $name);$cur=[IO.Path]::GetDirectoryName($cur)}
}
$dirs=@($StateDir,$FixtureDir,$ProjectDir)
foreach($a in $dirs){foreach($b in $dirs){if($a -cne $b -and $a.StartsWith($b.TrimEnd('\')+'\',[StringComparison]::OrdinalIgnoreCase)){throw 'overlapping roots'}}}
if(($dirs | Sort-Object -Unique).Count -ne 3){throw 'overlapping roots'}
Tree $StateDir $true
Tree $FixtureDir $true
Tree $ProjectDir $false
Tree $NodePath $false
foreach($name in @('launch.config.json','policy.yaml','ledger.sql','src/fixture/local-fixture-server.js','lib/runtime/job-host.ps1','native/SupervisedTransport.cs')){Tree (Join-Path $ProjectDir $name) $false}
foreach($entry in (Get-ChildItem -Force -LiteralPath $StateDir)){
  if($entry.PSIsContainer -or $entry.Name -notin @('ledger.db','ledger.db-wal','ledger.db-shm','ledger.db-journal','wrapper.lock.db','wrapper.lock.db-journal')){throw 'unexpected state entry'}
  Check-Object $entry.FullName $true $true
}
foreach($entry in (Get-ChildItem -Force -LiteralPath $FixtureDir)){
  if($entry.PSIsContainer -or $entry.Name -cnotin @('note.txt','receipt.txt')){throw 'unexpected fixture entry'}
  Check-Object $entry.FullName $true $true
}
# Inspect every loaded local module and each of its ancestors. Node does not load
# third-party packages in this release.
$pending=[Collections.Generic.Stack[string]]::new()
$pending.Push((Join-Path $ProjectDir 'lib'))
$pending.Push((Join-Path $ProjectDir 'src'))
while($pending.Count){
  $dir=$pending.Pop()
  Tree $dir $false
  foreach($child in (Get-ChildItem -Force -LiteralPath $dir)){
    Check-Object $child.FullName $true $false
    if($child.PSIsContainer){$pending.Push($child.FullName)}
  }
}
Tree (Join-Path $ProjectDir 'core-spine.js') $false
