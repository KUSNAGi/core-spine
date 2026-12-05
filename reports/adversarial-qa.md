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

## M3 independent wiring audit

Disposition: **HOLD M3 integration and all release claims.** Read the uncommitted proxy, session coordinator, local operator, native fixture, native transport and tests, plus the modified native state-store change and work records. The production entry point intentionally refuses startup; the native supervised transport is not connected to the Node proxy or bound to the fixture. No blocked executable was run, no blocked code was rerouted through an interpreter or in-memory compilation, and no exploit tests or production edits were performed.

Static finding: in `lib/policy-session.js`, both dispatch exception and malformed response paths mark the session closed before `ledger.recover` and call `terminate` only afterward. If recovery throws, the outer error handler observes the closed flag and skips termination. Therefore a ledger failure during UNKNOWN recovery can leave the supervised process alive. Use unconditional cleanup even if recovery fails and cover this with a synthetic fault-injected component test. This is a code-path finding; no exploit was attempted.

Independent safe checks: `node --test test/policy-session.test.js test/stdio-proxy.test.js test/policy-crypto.test.js test/policy-loader.test.js test/runtime-framing.test.js test/runtime-fixture-name.test.js` passed 21 tests, 0 failures or skips. The tests exercise in-memory synthetic sessions, mock dispatch/termination, framing, and policy; they do not exercise a supervised Windows fixture. Specialist records report native prototype and pipe experiments, but these were not rerun under the present restriction and do not establish actual fixture integration.

Release-gate disposition: (1) deny before dispatch is demonstrated only for synthetic in-process dispatch; HOLD system gate. (2) second-strike closure/termination is tested with a mock; HOLD Windows process-tree gate. (3) dispatch-interval crash UNKNOWN is not demonstrated with a real supervised fixture, and the recovery-failure cleanup finding applies; HOLD. (4) sealed replay has earlier synthetic ledger evidence, but no integrated fixture and independently verified zero-process/zero-write replay workflow; HOLD. (5) taint handoff, approvals, unsafe paths/junctions, malformed framing/broken pipes, and recovery have partial component evidence; HOLD full Windows integrated gate. Independent integrated re-audit required after the static finding and missing bridge are resolved.

### M3 cleanup fix retest and gate disposition

Independently inspected the fix: both dispatch exceptions and malformed dispatch responses now use `#unknownOutcome()`, which calls termination in `finally` even when ledger recovery throws. `node --test test/policy-session.test.js test/stdio-proxy.test.js` passed 10/10, including a synthetic recovery-failure regression asserting termination. The regression covers the dispatch-exception path with a mock termination; the shared helper also covers malformed responses by inspection. This does not prove an OS process tree was terminated. The earlier static defect is addressed at the coordinator component level.

Final gate disposition remains **HOLD for each of the five integrated release gates**: deny-before-dispatch, second-strike process-tree cleanup, dispatch-window crash/UNKNOWN, sealed replay with zero tool processes and no fixture writes, and full Windows integration covering provenance, approvals, paths and pipe failure. Component-level evidence is recorded above; the production entry point still refuses startup, the bridge is unconnected, and actual Windows fixture execution was not verified. No blocked code was rerouted and no exploit tests were performed.

## Offline CLI independent review

Inspected `core-spine.js`, `lib/replay.js`, and the offline CLI tests. The concrete trusted write-response contract accepts only one text item exactly equal to `Receipt saved.` for the trusted write; synthetic read responses have exact object shape and a bounded UTF-8 value. Inspection emits event metadata, not recorded payload fields; replay opens SQLite read-only/query-only, verifies the sealed fixture and policy snapshot and reproduces policy decisions. The CLI does not itself import or call child-process APIs. `wrap` deliberately exits unavailable.

Independent command `node --test test/offline-cli.test.js test/ledger.test.js test/replay.test.js` passed 17/17. The CLI test guards against child-process module loading and compares the database bytes before and after replay; it also checks mismatched inputs, malformed responses, metadata output, and exact receipt text. This is narrow synthetic evidence and not OS-wide process or filesystem monitoring. No blocked executable was rerouted.

Release gates: (1) deny-before-dispatch HOLD for the actual fixture bridge; (2) second-strike Windows process-tree termination HOLD; (3) live dispatch-window crash and UNKNOWN HOLD; (4) offline sealed synthetic replay component PASS for the exercised read fixture, with integrated live-recording and independent process/fixture-write monitoring HOLD; (5) complete Windows integration and adversarial release checks HOLD. In particular, CLI `wrap` is unavailable and no full Phase 1 or release claim follows from offline replay passing.

## Synthetic wrap and downstream review

Inspected `lib/wrap.js`, `lib/runtime/downstream-client.js`, the synthetic tests, the `Ledger.getSession` addition, and the production CLI. The seam checks session policy hash, revision and fixture capture before launching the injected transport, recovers an interrupted intent before launch, owns cleanup, and accepts only trusted injected streams and operator dependencies. Downstream checks endpoint IDs, protocol revision, bounded frames and diagnostics, and terminates on protocol/stream failure. The live policy coordinator now requires the exact trusted receipt success payload; its regression rejects extra response fields as UNKNOWN. These are in-process, synthetic capabilities, not a trusted native fixture binding.

Independent `node --test test/wrap.test.js test/downstream-client.test.js test/policy-session.test.js test/stdio-proxy.test.js` passed 20/20. `node core-spine.js wrap` exited 1 with `supervised Windows fixture bridge unavailable`. No blocked executable was launched or routed through an alternate mechanism. No full Windows fixture, Job Object strike cleanup, live crash interval or actual operator-console approval was exercised.

Gate disposition unchanged: gates 1, 2, 3 and 5 HOLD pending integrated Windows evidence; gate 4 PASS only for the previously exercised offline synthetic replay component, with integrated live recording and independent process/fixture-write monitoring HOLD. Phase 1 and release remain on hold.

## 2026-12-05 independent live CLI audit

A fresh copy of the current sources, separate state and synthetic fixture were staged under a new current-user-restricted LocalAppData root. The live CLI negotiated MCP, read `synthetic audit note`, and returned it. Inspection showed INTENT, TAINT, RESULT and SESSION_CLOSED seal. Two invalid path calls in another session returned INVALID_ARGUMENTS, with terminal false then true; inspection showed two DENIED intents and results followed by a STRIKE_LIMIT seal. These are real CLI/fixture observations, but the audit did not instrument the downstream handler or independently monitor the process tree: gates 1 and 2 remain HOLD.

Replaying the sealed live read through the offline CLI returned the recorded synthetic note. SHA-256 of the SQLite database and note file remained unchanged. This is a PASS for the exercised live-recording replay/decision case; no OS-wide process monitor was used, so the full zero-tool-process claim and gate 4 remain HOLD pending independent process observation. Gate 3 remains HOLD: no forced crash was injected into the dispatch/result interval.

For gate 5, a genuine Windows symbolic-link creation was attempted inside a separate disposable synthetic fixture. Windows returned `Administrator privilege required for this operation`; the symlink and rejection behavior were therefore not tested. Junction tests are not a substitute. Gate 5 remains HOLD, including the complete object matrix and external sentinel checks. No security setting was changed. The LocalAppData audit root is retained as disposable evidence; no production data was used.

Disposition: all five full release gates remain HOLD with the partial evidence above. No milestone commit. Independent instrumentation of the downstream handler, process tree and dispatch/result crash, plus actual symlink and complete provisioning tests, is still required.

### Gate 1 synthetic handler instrumentation

In the disposable staged fixture only, added a marker write at the tool handler entry. Two invalid-path requests through the production wrapper produced two denials and no marker. A separate allowed read control returned the synthetic note and created a `read_note` marker, demonstrating that the instrumentation was active. The policy and dispatcher were unchanged. Gate 1 PASS for this controlled invalid-path scenario; this is not exhaustive coverage of every denial category.

### Gate 2 and 3 live synthetic observations

Gate 2 PASS for the observed strike scenario. After initialization of the real wrapper and instrumented disposable fixture, a Windows CIM parent/descendant snapshot observed five descendant PIDs. Two invalid calls produced a terminal denial; the wrapper exited 0 and none of those observed PIDs remained. The snapshot was not continuous, so the evidence covers the observed tree rather than all possible transient processes.

Gate 3 PASS for one controlled dispatch/result crash. The staged synthetic handler wrote a marker upon entry and waited before replying. After the marker appeared, the wrapper was forcibly terminated. Restart rejected the session, and ledger inspection showed INTENT, UNKNOWN with OUTCOME_UNCONFIRMED, then SEAL OUTCOME_UNKNOWN. No automatic retry occurred. This does not test power loss or all live-effect scenarios. Only the disposable fixture was instrumented; no host security setting was changed.

### Gate 4 restricted replay and Gate 5 follow-up

The live-recorded allowed read and both recorded denials replayed successfully under Node `--permission --allow-fs-read=<disposable-audit-root>`, with no child-process, worker, addon, FFI, or filesystem-write grants. In a separate negative control under identical flags, `process.permission.has` returned false for child, worker, addons and FFI and an attempted child spawn failed with `ERR_ACCESS_DENIED`. Earlier database and fixture hashes were unchanged. Gate 4 PASS for these exercised recordings under this Node API permission boundary; it is not an OS-wide process monitor or a proof of every possible replay recording.

Reopening the two-strike session failed closed with `session closed`, exit 1. Gate 2's restart latch is verified for this scenario.

Gate 5 additional actual CLI checks: traversal `../escape.txt`, drive-relative `C:note.txt`, ADS `note.txt:stream`, and reserved name `NUL` each returned INVALID_ARGUMENTS. Pre-existing hard-linked fixture note, fixture-root junction, and an ancestor junction each prevented startup; a synthetic external sentinel hash remained unchanged. All checks were performed in the disposable restricted root. Actual symbolic-link creation still failed with `Administrator privilege required`, so actual symlink rejection remains untested and the complete Gate 5 remains HOLD. No security settings were modified.

### Authorized standard-unprivileged Gate 5 scope

NKiaX authorized a qualified disposition for the standard-unprivileged Windows/NTFS setup on 2026-12-05. The exercised object types and outcomes are exactly those in the preceding paragraph. Symbolic-link detection remains in the implementation, but the host denied creation of a genuine symbolic link and actual symbolic-link rejection remains untested. No numeric Windows error code was established. This does not satisfy the original full symlink test matrix or prove containment under concurrent namespace replacement. Historical HOLD entries describe the earlier, broader acceptance criterion; the qualified disposition does not erase those limitations.

### Independent M3 checkpoint decision

PASS for a scoped M3 source-and-evidence checkpoint commit, not full release sign-off. Independent QA inspected the production paths, complete new source and test/harness files, tracked source changes, specialist reports and authorized scope wording. The regression suite passed 52/52 with scoped host access; inside the restricted sandbox three DPAPI tests failed (49/52). The prior live gate observations remain limited to the scenarios described above. Actual human-console approval and privileged write integration have not been independently exercised; full release readiness remains HOLD pending that validation and remaining release coverage.

### Release follow-up in progress

Independent QA reproduced a closed stdout pipe hanging under backpressure and an asynchronous output error escaping without session cleanup. Subsequent working-tree changes were reviewed and tested for active and idle output failure, approval pending at closure, and a synthetic observed untrusted response after dispatch and closure. The latter records RESULT and TAINT before cleanup; it does not establish rollback or immediate cancellation of in-flight work. Independent regression: 58/58 passed with scoped host access. Preliminary disposition: PASS for scoped hardening and tests, subject to final staged-diff and documentation inspection. The interactive harness was inspected but no human-console approval or live privileged write was performed. Full release remains HOLD pending that validation and final independent review. Gate 5 remains qualified as described above.

### Final human-console scenario

The operator reported completing the live approval and decline in live_console_03. Read-only ledger inspection confirmed read intent 1, taint 2, read result 3, approved write 4 bound to taint 2 and exact receipt reply 5. The repeated request at 6 had no grant, result 7 was DENIED, and event 8 sealed the session normally. One grant was consumed. The synthetic receipt matched the approved arguments. The release suite separately checks attempted reuse of a consumed grant.

Final decision: HOLD. Independent QA verified the state03 ledger, matched all 49 live project files to checkout bytes, and passed 58/58 tests. Gates 1–4 retain their recorded scenario passes and Gate 5 its authorized qualification. The operator UI currently runs in a separate trusted Node child and communicates consent by exit status. The constitution prohibits passing approval controls through a child process without an explicit exception. Release requires an in-process UI or an explicit scope clarification and review of helper lifecycle.

### Operator helper lifecycle review

NKiaX authorized the single-call trusted operator UI exception. The Windows console lifecycle harness observes the spawned helper PID during each prompt, supplies no console input and checks process exit after timeout, explicit abort and forced parent termination. Timeout and abort return false. Run node test/manual-operator-lifecycle.js from an attached Windows console.

Independent QA repeated all three PID checks successfully. A live wrap disconnect check then closed both MCP pipes during the displayed prompt. The wrapper was still running five seconds later and the harness terminated it. Prompt cancellation on client disconnect remains unverified. Final disposition: HOLD.

### Retest after the approved stdin EOF rule

The live harness closes stdin while a privileged prompt is open, keeps stdout open for the denial and checks the ledger and observed Windows process tree. A separate controlled post-dispatch regression verifies reply delivery on writable stdout and INTENT, TAINT, RESULT and SEAL ordering. The state03 operator approval scenario remains the evidence for the successful write on the earlier candidate.

Final independent decision: PASS for the scoped v1 Windows/NTFS release checkpoint under the authorized helper and Gate 5 amendments. All 60 host regression tests passed. Independent stdin-only EOF validation observed the wrapper, helper and sampled descendants exit, a denied intent and result, a seal and zero grants. The Windows production files matched the reviewed checkout. Process sampling was point-in-time. Gates 1 through 4 retain their recorded scenario limits, and genuine symbolic-link rejection remains untested.
