$ErrorActionPreference = 'Stop'
Add-Type -LiteralPath (Join-Path $PSScriptRoot '..\native\SupervisedTransport.cs')
$fixture = Join-Path $env:TEMP ('corespine-pipe-' + [Guid]::NewGuid().ToString('N') + '.js')
[IO.File]::WriteAllText($fixture, "process.stdin.on('data', b => { process.stdout.write(b); process.stderr.write('diagnostic\n'); }); setInterval(() => {}, 1000);")
$t = $null
try {
  $t = [SupervisedTransport]::StartPrototype((Get-Command node.exe).Source, $fixture)
  $child = [Diagnostics.Process]::GetProcessById($t.ProcessId)
  $writer = [IO.StreamWriter]::new($t.Input); $writer.AutoFlush = $true
  $out = [IO.StreamReader]::new($t.Output); $err = [IO.StreamReader]::new($t.Error)
  $writer.WriteLine('synthetic')
  $outTask = $out.ReadLineAsync(); $errTask = $err.ReadLineAsync()
  if (-not $outTask.Wait(10000) -or $outTask.Result -ne 'synthetic') { throw 'stdout pipe failed' }
  if (-not $errTask.Wait(10000) -or $errTask.Result -ne 'diagnostic') { throw 'stderr pipe failed' }
  $t.Dispose(); $t = $null
  if (-not $child.WaitForExit(5000)) { throw 'child survived job disposal' }
  'PASS: synthetic stdio pipes and job disposal'
} finally { if ($t) { $t.Dispose() }; if (Test-Path -LiteralPath $fixture) { [IO.File]::Delete($fixture) } }
$treeFixture = Join-Path $env:TEMP ('corespine-tree-' + [Guid]::NewGuid().ToString('N') + '.js')
[IO.File]::WriteAllText($treeFixture, "const c=require('node:child_process').spawn(process.execPath,['-e','setInterval(()=>{},1000)'],{stdio:'ignore'}); console.log(c.pid); setInterval(()=>{},1000);")
$tree = $null
try {
  $tree = [SupervisedTransport]::StartPrototype((Get-Command node.exe).Source, $treeFixture)
  $direct = [Diagnostics.Process]::GetProcessById($tree.ProcessId)
  $reader = [IO.StreamReader]::new($tree.Output)
  $pidTask = $reader.ReadLineAsync()
  if (-not $pidTask.Wait(10000) -or -not $pidTask.Result) { throw 'grandchild PID not returned' }
  $descendant = [Diagnostics.Process]::GetProcessById([int]$pidTask.Result)
  $tree.Dispose(); $tree = $null
  if (-not $direct.WaitForExit(5000) -or -not $descendant.WaitForExit(5000)) { throw 'process tree survived job disposal' }
  'PASS: direct child and descendant terminated on job disposal'
} finally { if ($tree) { $tree.Dispose() }; if (Test-Path -LiteralPath $treeFixture) { [IO.File]::Delete($treeFixture) } }
$pressureFixture = Join-Path $env:TEMP ('corespine-pressure-' + [Guid]::NewGuid().ToString('N') + '.js')
[IO.File]::WriteAllText($pressureFixture, "process.stdin.pipe(process.stdout); setInterval(()=>{},1000);")
$pressure = $null
try {
  $pressure = [SupervisedTransport]::StartPrototype((Get-Command node.exe).Source, $pressureFixture)
  $bytes = [byte[]]::new(1048576)
  [Security.Cryptography.RandomNumberGenerator]::Fill($bytes)
  $writeTask = $pressure.Input.WriteAsync($bytes, 0, $bytes.Length)
  $received = [byte[]]::new($bytes.Length); $offset = 0
  while ($offset -lt $received.Length) {
    $readTask = $pressure.Output.ReadAsync($received, $offset, $received.Length - $offset)
    if (-not $readTask.Wait(10000) -or $readTask.Result -eq 0) { throw 'backpressure read failed or timed out' }
    $offset += $readTask.Result
  }
  if (-not $writeTask.Wait(10000)) { throw 'backpressure write timed out' }
  if (-not [Linq.Enumerable]::SequenceEqual([byte[]]$bytes, [byte[]]$received)) { throw 'backpressure data mismatch' }
  'PASS: simultaneous 1 MiB pipe transfer under backpressure'
} finally { if ($pressure) { $pressure.Dispose() }; if (Test-Path -LiteralPath $pressureFixture) { [IO.File]::Delete($pressureFixture) } }
