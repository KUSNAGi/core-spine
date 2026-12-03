$ErrorActionPreference = 'Stop'
Add-Type -LiteralPath (Join-Path $PSScriptRoot '..\native\StateStore.cs')
$base = Join-Path $env:TEMP ('corespine-state-probe-' + [Guid]::NewGuid().ToString('N'))
$target = Join-Path $base 'target'
$link = Join-Path $base 'link'
try {
  New-Item -ItemType Directory -Path $target -Force | Out-Null
  if ([StateStoreDirectoryProbe]::InspectExistingDirectory($target) -lt 2) { throw 'Expected ancestor handles' }
  'PASS: existing NTFS ancestry inspected'
  New-Item -ItemType Junction -Path $link -Target $target | Out-Null
  $rejected = $false
  try { [StateStoreDirectoryProbe]::InspectExistingDirectory($link) | Out-Null } catch { $rejected = $true }
  if (-not $rejected) { throw 'Junction unexpectedly accepted' }
  'PASS: junction rejected'
} finally {
  if (Test-Path -LiteralPath $link) { [IO.Directory]::Delete($link) }
  if (Test-Path -LiteralPath $target) { [IO.Directory]::Delete($target) }
  if (Test-Path -LiteralPath $base) { [IO.Directory]::Delete($base) }
}
