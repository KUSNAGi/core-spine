param([string]$NodePath,[string]$Workspace)
$ErrorActionPreference='Stop'
$project=(Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
Add-Type -Path (Join-Path $project 'native/SupervisedTransport.cs')
$t=[SupervisedTransport]::StartNodeFixture($NodePath,$Workspace,(Join-Path $project 'src/fixture/local-fixture-server.js'))
try {
  $out=$t.Output.CopyToAsync([Console]::OpenStandardOutput())
  $err=$t.Error.CopyToAsync([Console]::OpenStandardError())
  $inbound=[Console]::OpenStandardInput().CopyToAsync($t.Input)
  while (!$out.IsCompleted -and !$inbound.IsCompleted) { [Threading.Thread]::Sleep(10) }
  if ($inbound.IsCompleted) { $inbound.GetAwaiter().GetResult(); return }
  $out.GetAwaiter().GetResult()
  $err.GetAwaiter().GetResult()
} finally { $t.Dispose() }
