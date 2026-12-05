# Core Spine

A tool can return a note containing instructions to write a file. If an agent follows those instructions, where does the write get authorized? Core Spine puts that decision on the MCP wire. In the Windows fixture, reading the note marks the session as tainted. Writing a receipt requires fresh operator consent for that exact request. SQLite records the decision before dispatch and supports replay of sealed synthetic exchanges.

## Architecture and trust boundary

```mermaid
flowchart LR
    C[MCP client] <-->|stdio JSON-RPC| P[Core Spine proxy]
    P -->|commit intent before dispatch| L[(SQLite ledger)]
    P <-->|single-call consent| H[Trusted operator console]
    P <-->|allowed calls and replies| F[Fixture in Windows Job Object]
    L -->|sealed recording| R[Read-only replay]
```

An MCP client communicates over newline-delimited UTF-8 JSON-RPC with the proxy. The proxy validates requests, scans arguments, evaluates policy and records intent before forwarding an allowed call to the supervised `local-fixture` process. The fixture can read only `note.txt` and write only `receipt.txt`. Reads taint the session; each privileged write requires a separate local-console approval bound to its scope. Two denied valid calls close the session. An interrupted accepted call becomes UNKNOWN and is never automatically retried. The Job Object controls process lifetime; it does not independently restrict filesystem access.

The operator must maintain a trusted, stable NTFS namespace for the fixture, project, Node executable and separate state directory throughout the session. Same-account or privileged concurrent namespace replacement is outside the guarantee. The proxy protects only its configured MCP path; shell, network, other servers, concurrent calls and model replay are outside v1. Synthetic fixture recordings contain replayable arguments and responses: do not put secrets or private content in them.

## 60-second Windows quick-start

After provisioning the directories described below, run this read-only tool scenario from the project root in PowerShell. Set `$state` and `$fixture` to their absolute canonical paths. Start with empty state and a synthetic UTF-8 `note.txt`. The client sends a read and closes stdin. The wrapper writes the recording to state. For replay, copy the proxy-owned call ID from inspection and pair it with the original request.

```powershell
$session = 'quickstart'
@(
  '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25"}}'
  '{"jsonrpc":"2.0","method":"notifications/initialized"}'
  '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"read_note","arguments":{"path":"note.txt"}}}'
) | node core-spine.js wrap $state $fixture $session
if ($LASTEXITCODE) { throw 'wrap failed' }

$db = Join-Path $state 'ledger.db'
$trace = node core-spine.js inspect $db $session | ConvertFrom-Json
$intent = $trace.events | Where-Object kind -eq 'INTENT'
$request = @{ call_id=$intent.call_id; method='tools/call'; serverId='local-fixture'; toolId='read_note'; args=@{path='note.txt'} }
$scriptPath = Join-Path $env:TEMP ("core-spine-{0}.json" -f [guid]::NewGuid())
$scriptJson = @{ requests=@($request); approvals=@{} } | ConvertTo-Json -Depth 6
[IO.File]::WriteAllText($scriptPath, $scriptJson)
try { node core-spine.js replay $db $session policy.yaml $scriptPath }
finally { Remove-Item -LiteralPath $scriptPath }
```

The replay should return the recorded note with outcome `TOOL_REPLY`.

## Provisioning and usage

Use Windows on local NTFS with an installed Node runtime supporting built-in `node:sqlite` (the recorded tests used Node v26.13.1), Windows PowerShell and the existing host execution policy. No package installation is required. Provision separate, non-overlapping absolute canonical directories for state and fixture; restrict their access and protect all relevant ancestors and project launch assets from untrusted replacement. Place a synthetic UTF-8 `note.txt` in the fixture. The fixture directory may contain only `note.txt` and `receipt.txt`; the state directory must be empty initially. Startup validates layout and fails closed on unsafe provisioning.

For the state and fixture directory leaves, use protected ACLs that grant access only to the current user, SYSTEM, Administrators and the Windows service SID explicitly accepted by `lib/runtime/verify-layout.ps1`. Every ancestor, project asset and Node path must have a trusted owner and canonical ACL and must not grant an untrusted principal rights to replace, delete or change ownership or ACLs; leaves also reject untrusted write access. Reparse points are rejected throughout these paths. Inspect that script for the exact startup checks and configure these directories using Windows security controls appropriate to the machine. The checks do not protect against a concurrent privileged or same-account actor.

Start the proxy from an MCP client using `node core-spine.js wrap STATE_DIR FIXTURE_DIR SESSION_ID`, substituting absolute canonical Windows paths and a session ID of 1–100 letters, digits, underscores or hyphens. The client must negotiate protocol revision `2025-11-25`; stdout is the protocol channel. For each privileged call the proxy launches a trusted helper that displays the scope and reads the answer on the inherited Windows console. The helper returns consent by exit status. The proxy owns the grant. The launching client must provide an attached console for approval. For each `write_receipt` request, the local console displays scope and accepts exactly `APPROVE`; unavailable console, timeout or any other answer denies the call. The live Windows console run verified an approved receipt after an untrusted read and denial of an identical write. See test/manual-console-validation.js for the interactive check.

Inspect a recorded session with `node core-spine.js inspect STATE_DIR\ledger.db SESSION_ID`. Inspect emits event metadata without recorded payload fields. Replay a sealed fixture session with `node core-spine.js replay STATE_DIR\ledger.db SESSION_ID policy.yaml SCRIPT.json`. The script is a JSON object with `requests` in recorded order and an `approvals` object keyed by call ID. Requests use `call_id`, `method`, `serverId`, `toolId` and `args`; denied invalid requests require their original raw params encoded as `rawInvalidBase64`. Approved calls require matching synthetic approval-state fixtures. The script and exact original policy snapshot must match the recording; recorded approval IDs are not live grants. See `test/replay.test.js` and `test/offline-cli.test.js` for synthetic examples.

Run the regression suite with `node --test test/*.test.js`. The DPAPI and native Windows tests require execution under a host policy that permits their built-in PowerShell operations.

## Evidence and limitations

The [Build with Codex record](BUILD-WITH-CODEX.md) documents the release scope. Independent evidence covers [Gate 1: denial before dispatch](reports/adversarial-qa.md#gate-1-synthetic-handler-instrumentation), [Gates 2–3: process cleanup and crash recovery](reports/adversarial-qa.md#gate-2-and-3-live-synthetic-observations), [Gate 4: restricted replay](reports/adversarial-qa.md#gate-4-restricted-replay-and-gate-5-follow-up), and [Gate 5: qualified NTFS acceptance](reports/adversarial-qa.md#authorized-standard-unprivileged-gate-5-scope).

Independent QA recorded scenario-specific passes for denial before the instrumented handler, termination of the observed process tree after two strikes, recovery of one dispatch-interval crash as UNKNOWN, and replay of exercised live recordings under a Node permission boundary forbidding child processes and writes. These checks do not establish all crash windows or OS-wide monitoring. See [the QA record](reports/adversarial-qa.md).

The authorized standard-unprivileged Gate 5 disposition covers tested traversal, drive-relative paths, ADS, reserved names, a hard-linked fixture file, fixture-root and ancestor junctions, unsafe provisioning and an unchanged external sentinel. The host denied genuine symbolic-link creation; actual symbolic-link rejection remains untested, although detection is retained. Handle-relative containment against concurrent replacement is deferred. Codex client compatibility remains unverified. See the QA record for the v1 checkpoint disposition.

Keep the client input pipe open while waiting for a privileged decision. Closing it cancels an unanswered approval and closes the session. A call already dispatched can still deliver its recorded result over an open output pipe.
