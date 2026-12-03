$ErrorActionPreference = 'Stop'
try {
  $request = [Console]::In.ReadToEnd() | ConvertFrom-Json
  $source = Join-Path (Split-Path $PSScriptRoot -Parent) 'native\StateStore.cs'
  Add-Type -Path $source
  $candidate = [Convert]::FromBase64String($request.candidate)
  $result = [ProtectedStateStore]::GetOrCreate($request.stateDir, $request.fixtureDir, $candidate)
  [Console]::Out.Write([Convert]::ToBase64String($result))
} catch {
  [Console]::Error.Write('Protected state operation failed')
  exit 1
}
