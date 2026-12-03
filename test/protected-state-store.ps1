$ErrorActionPreference = 'Stop'
Add-Type -LiteralPath (Join-Path $PSScriptRoot '..\native\StateStore.cs')
$base = Join-Path $env:TEMP ('corespine-native-' + [guid]::NewGuid().ToString('N'))
$fixture = Join-Path $base 'fixture'
$state = Join-Path $base 'state'
$other = Join-Path $base 'other'
New-Item -ItemType Directory -Path $fixture,$state,$other -Force | Out-Null
function Restrict([string]$directory) {
  $sid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
  $acl = Get-Acl -LiteralPath $directory
  $acl.SetAccessRuleProtection($true,$false)
  foreach ($entry in @($acl.Access)) { [void]$acl.RemoveAccessRuleSpecific($entry) }
  $acl.SetOwner($sid)
  $acl.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new($sid,'FullControl','ContainerInherit,ObjectInherit','None','Allow'))
  Set-Acl -LiteralPath $directory -AclObject $acl
}
function MustReject([scriptblock]$action, [string]$name) {
  $rejected = $false
  try { & $action | Out-Null } catch { $rejected = $true }
  if (!$rejected) { throw "$name was accepted" }
}
try {
  Restrict $state
  $candidate = [byte[]](1,2,3,4)
  $first = [ProtectedStateStore]::GetOrCreate($state,$fixture,$candidate)
  $second = [ProtectedStateStore]::GetOrCreate($state,$fixture,[byte[]](9,8))
  if ([BitConverter]::ToString($first) -ne '01-02-03-04' -or [BitConverter]::ToString($second) -ne '01-02-03-04') { throw 'create/read mismatch' }
  MustReject { [ProtectedStateStore]::GetOrCreate($fixture,$fixture,$candidate) } 'fixture containment'
  MustReject { [ProtectedStateStore]::GetOrCreate($other,$fixture,$candidate) } 'inherited parent ACL'
  $junction = Join-Path $base 'junction'
  New-Item -ItemType Junction -Path $junction -Target $state | Out-Null
  MustReject { [ProtectedStateStore]::GetOrCreate($junction,$fixture,$candidate) } 'parent junction'
  $linked = Join-Path $base 'hardlink-state'; New-Item -ItemType Directory -Path $linked | Out-Null; Restrict $linked
  $external = Join-Path $linked 'original'; [IO.File]::WriteAllBytes($external,$candidate)
  New-Item -ItemType HardLink -Path (Join-Path $linked 'key.dpapi') -Target $external | Out-Null
  MustReject { [ProtectedStateStore]::GetOrCreate($linked,$fixture,$candidate) } 'hardlink'
  $unsafeFile = Join-Path $base 'unsafe-file-state'; New-Item -ItemType Directory -Path $unsafeFile | Out-Null; Restrict $unsafeFile
  $unsafePath = Join-Path $unsafeFile 'key.dpapi'; [IO.File]::WriteAllBytes($unsafePath,$candidate)
  $acl = Get-Acl -LiteralPath $unsafePath
  $everyone = [System.Security.Principal.SecurityIdentifier]::new('S-1-1-0')
  $acl.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new($everyone,'Read','Allow'))
  Set-Acl -LiteralPath $unsafePath -AclObject $acl
  MustReject { [ProtectedStateStore]::GetOrCreate($unsafeFile,$fixture,$candidate) } 'foreign ACE'
  $race = Join-Path $base 'race'; New-Item -ItemType Directory -Path $race | Out-Null; Restrict $race
  $source = (Resolve-Path (Join-Path $PSScriptRoot '..\native\StateStore.cs')).Path
  $jobs = @(1,2 | ForEach-Object {
    Start-Job -ArgumentList $source,$race,$fixture,$_ -ScriptBlock {
      param($source,$state,$fixture,$number)
      $ErrorActionPreference = 'Stop'; Add-Type -LiteralPath $source
      [BitConverter]::ToString([ProtectedStateStore]::GetOrCreate($state,$fixture,[byte[]]@($number,42)))
    }
  })
  try {
    $results = @($jobs | Wait-Job | Receive-Job -ErrorAction Stop)
    if ($results.Count -ne 2 -or $results[0] -ne $results[1] -or $results[0] -notin @('01-2A','02-2A')) { throw 'concurrent results mismatch' }
  } finally { $jobs | Remove-Job -Force -ErrorAction SilentlyContinue }
  'PASS: create/read, fixture containment, parent ACL, junction, hardlink, foreign ACE, concurrent create'
} finally { Remove-Item -LiteralPath $base -Recurse -Force }


