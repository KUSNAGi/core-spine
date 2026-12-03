# Independent adversarial QA record

## 2026-12-03 initial audit

Scope: reviewed the approved constitution, ledger, policy and current isolated modules against the release gates. Tests used synthetic inputs and an in-memory SQLite database; no real workspace data or external services were used. Implementation was still changing during this audit, so these findings are a snapshot and require revalidation after fixes.

Evidence: `node --test test/*.test.js` on Node v26.13.1 produced 18 passed, 0 failed, 0 skipped. These module tests do not demonstrate an integrated proxy or the release gates.

### Findings

1. **Grant-consumption API bypass (confirmed).** `lib/ledger.js:32` exposes unrestricted `insert`; a synthetic in-memory check initialized `ledger.sql`, opened a fixture session, then called `insert` with kind INTENT, authorization APPROVED and a nonexistent grant ID. SQLite accepted it. The normal `intent` method consumes a grant transactionally, but any caller using the exposed insertion path can bypass it. Restrict insertion to trusted internals and enforce the approved-intent boundary, then add a negative test. The same unrestricted insert path can bypass the API-level TAINT/RESULT transaction contract. The test did not dispatch a tool.
2. **Windows isolation unavailable.** `lib/runtime/framing.js:29-30` has fail-closed native boundary stubs. Suspended launch, Job Object teardown, ACL/handle-pinned filesystem behavior and safe receipt creation are not demonstrated. The second-strike process-tree gate and Windows fixture integration cannot pass yet.
3. **No end-to-end enforcement evidence.** No complete proxy, trusted operator interface, protected HMAC key integration or full dispatch/recovery/replay pipeline was demonstrated. Therefore deny-before-dispatch, crash-in-dispatch UNKNOWN, independent approval handling, safe handoff, live process cleanup and zero-process sealed replay as a system remain unverified. `lib/replay.js` requires the caller to supply response-contract verification; its effectiveness depends on the future integration.

### Release disposition

Not release-ready. Re-run the independent audit against the integrated implementation and synthetic Windows fixtures, including all release gates, after the above issues are fixed. No claim of Codex compatibility or Windows isolation is supported by these tests.

## Independent retest: grant-consumption API

After the ledger fix, an independent in-memory synthetic check verified that `insert`, `transaction`, and `db` are no longer exposed as public instance properties. Calling `intent` with authorization `APPROVED` and a nonexistent grant threw `grant missing` and produced no ledger event. `node --test test/ledger.test.js` passed 8/8, including the new regression. The previously demonstrated public raw-insert bypass was not reproduced; no equivalent unrestricted SQL or insert path was found through the reviewed public API.

The trust boundary is not yet complete: `intent` accepts the caller's authorization classification, and `issueGrant` relies on a trusted operator component. The integrated proxy must ensure only policy-derived classifications reach the ledger and only genuine local operator approval can invoke grant issuance. This module-level retest does not demonstrate that boundary, the Windows process and path boundary, deny-before-dispatch, or the release gates. Overall release disposition remains not release-ready.

## Independent provisional checkpoint gate

Disposition: **PASS for a clearly labeled provisional source-and-evidence checkpoint only; HOLD for Phase 1 completion and release.** The checkpoint contains early modules and an experimental probe, not an integrated or deployable proxy. The runtime launch and fixture adapters still throw `WINDOWS_NATIVE_BOUNDARY_UNAVAILABLE`; the probe is not wired into them. The trust boundary and all release gaps listed above remain open.

I inspected the complete current untracked change set: all six library files, five Node test files, the PowerShell test, native C# probe, and manager/specialist/audit records, against the approved constitution and ledger constraints. The prior grant insertion bypass fix remains in place. No implementation edits were made for this review.

Independent validation on Node v26.13.1: `node --test test/*.test.js` passed 19 of 19 tests, with no failures or skips. The tests cover module-level synthetic behavior only. `powershell -NoProfile -File test/supervisor-probe.ps1` initially failed under the restricted sandbox with `AuthorizationManager check failed`; rerunning the same test with scoped escalation passed and observed one synthetic child terminate when its supervisor closed the job. This does not verify a process tree, handle-based filesystem security, MCP stdio integration, or the release gates. No security settings were altered.

The release hold specifically covers trusted local operator authentication and DPAPI key protection; policy-to-ledger authorization integration; complete canonicalization and 100% evaluator statement/branch coverage; authoritative handle-pinned filesystem validation and safe receipt creation; supervised MCP transport; and end-to-end deny-before-dispatch, second-strike process-tree shutdown, crash/UNKNOWN recovery, provenance, and sealed replay using the Windows fixture. Future independent audit must recheck the finished integrated system and its actual release evidence.

## Independent M2 checkpoint audit

Disposition: **PASS for the explicitly provisional M2 source-and-evidence checkpoint; HOLD for Phase 1 completion and release.** This decision does not approve integrated security or imply the release gates pass.

Reviewed the complete tracked diff and all four newly untracked M2 files (`lib/dpapi.ps1`, `lib/metadata-key.js`, `test/metadata-key.test.js`, and `test/replay.test.js`), including the replay snapshot, ordered cursor, authorization terminal checks, subprocess-interruption recovery, DPAPI use, and specialist evidence. Reviewed prior checkpoint findings and approved constitution/ledger contracts. No implementation edits were made.

Independent runs on Windows / Node v26.13.1:

- `node --test test/*.test.js`: 26 passed, 0 failed, 0 skipped, including synthetic DPAPI and replay tests. Ran with scoped escalation so Windows PowerShell could execute under the existing system policy.
- `node --test test/metadata-key.test.js`: 1 passed; confirms CurrentUser DPAPI round-trip and keyed digest behavior for synthetic material, not protected persistence or ACL enforcement.
- `node --experimental-test-coverage --test test/policy-crypto.test.js test/policy-loader.test.js`: 7 passed. Node reported policy-crypto 100% lines, branches, and functions; policy-loader 98.80% lines and 81.82% branches. Node reports line coverage, not statement coverage; the specialist's statement mapping remains manual and was not independently verified with an AST-based measurement.
- Replay tests cover request ordering, wrong/missing/extra input, hash mismatch, unsealed recording, approval mismatch, inherited taint, and a writer killed after committing an intent. A database hash check showed no byte changes in the specific closed-recording replay fixture. Replay's caller-supplied response checker is trusted; it can perform arbitrary I/O, so the test does not prove the complete replay process cannot launch tools or write fixtures. The kill test covers one synthetic interruption window, not dispatch or power loss.

Remaining release holds: no fully integrated proxy or trusted local approval interface; no verified restricted, reparse-safe local state directory or persisted DPAPI blob; no authoritative fixture handle/path validation and safe relative receipt creation; no runtime Job Object supervision or second-strike process-tree test; no integrated deny-before-dispatch; no complete framing, backpressure, and broken-pipe integration; no system-level sealed replay with a reviewed response contract. Full canonicalization conformance remains unestablished. The individual native probe and DPAPI primitive are evidence of narrow behavior only, not Windows isolation. Further independent audit is required against the integrated release candidate.

## Independent evaluator coverage mapping

On Node v26.13.1, examined `lib/policy-crypto.js` SHA-256 `e522f45f1a7b5eafce414669933293a9f29e0fe879c5504d6c71c5c2511b2f51`. Using Node built-in `node:inspector` `Profiler.startPreciseCoverage` with `{callCount:true,detailed:true}`, then requiring `test/policy-crypto.test.js` and sampling after its five tests completed, `evaluate` was called 24 times and its nested `deny` helper 20 times. All 31 ranges reported for `evaluate` had positive counts. Independent source-to-range statement review: deny declaration/server/tool lookups are within the function range (24); unknown-tool return count 2; argument guard continuation 22 and invalid return 2; scanner and hit check 20, hit return 1; taint selector 19 with clean 17 and tainted 2; allowlist return 2; policy guard continuation 17 and deny return 1; approval guard continuation 16, all 13 short-circuit operand ranges 3–15, approval-denial return 14, approved return 2. Thus all evaluator statement bodies, including the nested deny helper, are covered by positive-count V8 ranges under this mapping. Node coverage independently reports 100% line and branch coverage for the whole `policy-crypto.js` file. This is manual source mapping backed by V8 precise ranges, not an AST statement instrumenter or proof of security/completeness.

Reproduction: run the following JavaScript using `node -` from the project root, then run `node --experimental-test-coverage --test test/policy-crypto.test.js test/policy-loader.test.js`:

```js
const inspector=require('node:inspector');
const s=new inspector.Session(); s.connect();
const p=(m,x={})=>new Promise((a,b)=>s.post(m,x,(e,r)=>e?b(e):a(r)));
(async()=>{
  await p('Profiler.enable');
  await p('Profiler.startPreciseCoverage',{callCount:true,detailed:true});
  require('./test/policy-crypto.test.js');
  await new Promise(r=>setTimeout(r,500));
  const c=await p('Profiler.takePreciseCoverage');
  const f=c.result.find(v=>v.url.endsWith('/lib/policy-crypto.js'));
  for(const x of f.functions.filter(x=>['evaluate','deny'].includes(x.functionName)))
    console.log(x.functionName,JSON.stringify(x.ranges));
  await p('Profiler.stopPreciseCoverage'); s.disconnect();
})().catch(e=>{console.error(e);process.exitCode=1});
```

The 500 ms wait reproduced the observed five completed tests on this host; for a busy host, ensure all five completion lines appear before interpreting sampled ranges. Release and integration holds remain unchanged.

## Final independent M2 checkpoint audit

Disposition: **PASS for provisional M2 source-and-evidence checkpoint only; HOLD for completion and release.** Reviewed the complete tracked M2 diff plus every new source/test file against the approved constitution and ledger. The later native state-store and persistence work supersedes the earlier statement that no persistence prototype existed; it does not close the integrated security/release gates. No production implementation edits were made during this audit.

Independent evidence on Windows / Node v26.13.1, using scoped escalation to execute Windows PowerShell under existing policy:

- `node --test test/*.test.js`: 28 passed, 0 failed, 0 skipped. This included protected-key round-trip, candidate winner behavior, and matching digest across independently launched processes.
- `powershell -NoProfile -File test\protected-state-store.ps1`: passed synthetic create/read, fixture containment, protected parent ACL, junction, hardlink, foreign ACE, and concurrent creation checks.
- Additional synthetic independent check constructed a state directory beneath the fixture and verified rejection for both the original and case-varied fixture path; state ACL was restricted before attempting creation. This checks two aliases, not every Windows alias or race.
- `node --experimental-test-coverage --test test/policy-crypto.test.js test/policy-loader.test.js`: 7 passed; policy-crypto 100% line, branch and function coverage. The independent V8 statement mapping and reproducible script are recorded above; policy-crypto source hash was unchanged. Coverage is not a substitute for integration/security validation.

Native review: the protected-state prototype walks relative to open directory handles, holds ancestor handles without delete sharing while operating, rejects reparse-point directories/files and multi-link files, compares fixture directory identity against the state ancestry, checks NTFS and validates state-parent and target ownership/DACL. The file is opened without sharing and creation uses a restricted security descriptor. These are review observations and narrow test evidence, not a complete proof of race-freedom or a Windows isolation claim. The state and fixture paths must already exist; authentication of the operating account and file protection from other code running as that same user are outside DPAPI CurrentUser guarantees. A process interruption during initial file creation/write can leave an empty or damaged blob; subsequent opening/decryption fails closed, but this may require operator recovery. Crash/interruption and exhaustive rename/alias races are not yet tested. The PowerShell Add-Type source and caller inputs must remain inside the trusted implementation boundary.

Remaining holds: no integrated MCP proxy or trusted human approval interface; no verified production integration between state store, ledger, policy and dispatcher; no authoritative fixture handle/path validation or safe receipt creation; runtime launch remains a fail-closed stub and second-strike process-tree cleanup is unverified; no end-to-end deny-before-dispatch, pipe/backpressure/broken-pipe coverage or system-level replay with a reviewed non-I/O response contract; and no complete RFC 8785 conformance evidence. The synthetic ledger interruption test covers one post-intent process exit, not the live dispatch/result interval or power loss. A final independent review of the integrated Windows fixture and all release gates is required.
