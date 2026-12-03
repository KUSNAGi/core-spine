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
