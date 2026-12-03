$ErrorActionPreference = 'Stop'
$nodePath = (Get-Command node.exe).Source
$psPath = (Get-Process -Id $PID).Path
$sourcePath = (Resolve-Path (Join-Path $PSScriptRoot '..\native\SupervisorProbe.cs')).Path
$script = @"
Add-Type -LiteralPath '$($sourcePath.Replace("'", "''"))'
`$type = [AppDomain]::CurrentDomain.GetAssemblies() | ForEach-Object { `$_.GetType('SupervisorProbe') } | Where-Object { `$_ } | Select-Object -First 1
`$method = `$type.GetMethod('Main', [Reflection.BindingFlags] 'Static,NonPublic')
`$arguments = [object[]]::new(1)
`$arguments[0] = [string[]]@('$($nodePath.Replace("'", "''"))', '-e', 'setTimeout(()=>{},10000)')
exit `$method.Invoke(`$null, `$arguments)
"@
$encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($script))
$info = [Diagnostics.ProcessStartInfo]::new($psPath)
$info.UseShellExecute = $false
$info.RedirectStandardOutput = $true
$info.RedirectStandardError = $true
$info.Arguments = '-NoProfile -EncodedCommand ' + $encoded
$p = [Diagnostics.Process]::Start($info)
try {
  $lineTask = $p.StandardOutput.ReadLineAsync()
  if (-not $lineTask.Wait(20000)) { throw 'Probe startup timed out' }
  $line = $lineTask.Result
  if (-not $line) { throw ('Probe failed: ' + $p.StandardError.ReadToEnd()) }
  $target = [Diagnostics.Process]::GetProcessById([int]$line)
  if ($target.HasExited) { throw 'Child exited prematurely' }
  $p.Kill(); $p.WaitForExit()
  if (-not $target.WaitForExit(5000)) { throw 'Child survived supervisor termination' }
  'PASS: child terminated when supervisor closed Job Object'
} finally { if ($p -and -not $p.HasExited) { $p.Kill(); $p.WaitForExit() } }
