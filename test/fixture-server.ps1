$ErrorActionPreference = 'Stop'
$base = Join-Path $env:TEMP ('corespine-fixture-' + [guid]::NewGuid().ToString('N'))
$fixture = Join-Path $base 'fixture'; New-Item -ItemType Directory -Path $fixture -Force | Out-Null
$exe = Join-Path $base 'fixture.exe'
function Request($process, [string]$json) {
  Write-Host ($json.Substring(0,[Math]::Min(60,$json.Length)));
  $bytes = [Text.UTF8Encoding]::new($false).GetBytes($json + [char]10); $process.StandardInput.BaseStream.Write($bytes,0,$bytes.Length); $process.StandardInput.BaseStream.Flush()
  $line = $process.StandardOutput.ReadLine(); if ($null -eq $line) { $process.WaitForExit(); throw ('fixture EOF, exit ' + $process.ExitCode + ': ' + $process.StandardError.ReadToEnd()) }
  return ($line | ConvertFrom-Json)
}
try {
  $sources = @((Join-Path $PSScriptRoot '..\native\StateStore.cs'),(Join-Path $PSScriptRoot '..\native\FixtureServer.cs'))
  Add-Type -Path $sources -ReferencedAssemblies System.Web.Extensions -OutputAssembly $exe -OutputType ConsoleApplication
  $sid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
  $acl = Get-Acl -LiteralPath $fixture; $acl.SetAccessRuleProtection($true,$false)
  foreach ($entry in @($acl.Access)) { [void]$acl.RemoveAccessRuleSpecific($entry) }
  $acl.SetOwner($sid); $acl.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new($sid,'FullControl','ContainerInherit,ObjectInherit','None','Allow')); Set-Acl -LiteralPath $fixture -AclObject $acl
  [IO.File]::WriteAllText((Join-Path $fixture 'note.txt'),'Synthetic note',[Text.UTF8Encoding]::new($false))
  # Test-only harness; host application-control policy blocks unsigned EXEs.
  $harness = Join-Path $base 'harness.ps1'
  $lines = @('$ErrorActionPreference = ''Stop''', 'Add-Type -Path @($env:CORE_FIXTURE_SOURCE1,$env:CORE_FIXTURE_SOURCE2) -ReferencedAssemblies System.Web.Extensions', 'exit [FixtureServer]::Main(@($env:CORE_FIXTURE_DIR))')
  Set-Content -LiteralPath $harness -Value $lines -Encoding utf8
  $env:CORE_FIXTURE_SOURCE1=(Resolve-Path $sources[0]).Path; $env:CORE_FIXTURE_SOURCE2=(Resolve-Path $sources[1]).Path; $env:CORE_FIXTURE_DIR=$fixture; $env:CORE_FIXTURE_HARNESS=$harness
  node (Join-Path $PSScriptRoot 'fixture-server-driver.js')
  if($LASTEXITCODE -ne 0){throw 'fixture driver failed'}
} finally { Remove-Item -LiteralPath $base -Recurse -Force }
