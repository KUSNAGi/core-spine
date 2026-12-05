# Manager work record

## 2026-12-03: baseline and Phase 1 authorization

- NKiaX approved AGENTS.md, ledger.sql, and policy.yaml and authorized Phase 1, isolated specialist implementation, and independent adversarial audit.
- The project is an individual entry. Scope remains mediated MCP traffic and synthetic defensive fixtures. Publication and submission are not authorized.
- The three specifications were copied from the review folder without intentional changes. Baseline commit: 3e54c13, containing the three specs and BUILD-WITH-CODEX.md. Repository is separate from ShopLedger; the ShopLedger checkout was not altered.
- Approved resolutions: RAW_INVALID domain-tagged canonical UTF-8 raw params framing for invalid denied requests; ACL-restricted external state and DPAPI-protected HMAC key; BEGIN IMMEDIATE transaction for intent/grant consumption and taint/result; Windows native helper using built-in C# or PowerShell P/Invoke for suspended Job Object supervision and handle-pinned NTFS validation, including safe receipt creation.
- Parallel work assigned to Policy & Crypto, Ledger & Replay, and Windows Runtime & MCP. Their individual reports will document actions, checks, evidence and limitations. An independent Adversarial QA & Security Audit follows implementation.
- Environment observed: Node v26.13.1 and Git 2.56.1.windows.1. ShopLedger status before work showed existing untracked AGENTS.md, SHOPLEDGER-SCOPE.md and docs/; these were preserved.

## 2026-12-03: implementation and audit snapshot

- Policy, ledger/replay, and Windows/MCP specialists implemented isolated provisional modules and recorded individual reports. A separate adversarial auditor reviewed their work.
- Manager ran `node --test test/*.test.js`: 19 passed, 0 failed, on Node v26.13.1. These module tests do not establish the release gates.
- Independent audit reproduced a raw ledger insert approval bypass. The ledger specialist made insertion/transaction/database internals private and added regression coverage; independent retest rejected a forged approved intent and found no equivalent public raw insertion API.
- Windows synthetic Job Object probe demonstrated supervisor termination closing one synthetic child using PowerShell Add-Type. It is not connected to MCP; compiled EXE execution was blocked by Windows Application Control. Handle-relative NTFS fixture validation, restricted ACL verification and safe receipt creation remain unimplemented; runtime adapters fail closed.
- Remaining work includes integrated proxy, trusted operator UI and protected HMAC key, end-to-end grant enforcement, complete canonicalization and evaluator coverage, full replay and provenance integration, Windows boundary and all release gate tests. Policy coverage and exact details are recorded by specialists. Current audit is a snapshot; independent re-audit is required after integration.
- Phase 1 is incomplete. No deployment, publication, submission, or additional chat was performed. Only baseline files were committed; implementation and reports remain uncommitted for review.
Continuous Inspection Gate: each milestone requires independent QA inspection of its full diff against AGENTS.md and ledger.sql and an independent test run before commit or completion. M1 passed for the provisional checkpoint only: 19/19 tests and single-child native probe.
M2 independent gate passed for the policy and ledger checkpoint. QA verified 28 tests, coverage mapping, persistent DPAPI key, ACL and reparse denials. Interrupted initial key creation can require operator recovery.
M3 inspection: CLI exits unavailable; native fixture and transport are separate prototypes. QA found recovery errors could skip termination. Manager fixed both failure paths with finally; independent QA reran 10 session/stdio tests. All five integrated gates on HOLD. A policy-approved fixture launch is required. No M3 commit.
M3 follow-up: exact trusted receipt enforced before result recording; 7 session tests passed. Offline inspect and replay implemented; independent QA passed 17 CLI/ledger/replay tests. Gate 4 passed for synthetic offline case only. Wrap and integrated gates remain held pending a host-authorized fixture target and supervised bridge. No milestone commit.
Windows Runtime implemented downstream MCP negotiation and response correlation. Session composition uses injected supervised streams and ledger. Independent QA passed 20 focused tests; production wrap exits 1. Live gates 1, 2, 3 and 5 held, gate 4 verified offline only. No M3 commit.
2026-12-04: Option B specification-only commit 54e90a3 defers handle-relative containment under concurrent path replacement. Reviewed diff confirmed no policy, ledger schema, or Gates 1–4 changes. Live release acceptance remains pending.

## 2026-12-05 production wrap verification
The manager connected the fixed pure Node target to the suspended-create Job Object supervisor and wired the production CLI to a restricted NTFS layout, SQLite exclusive wrapper lock and pre-spawn session recovery. A synthetic release copy under LocalAppData accepted initialization and returned the note. Missing arguments and a wrong path produced successive nonterminal and terminal denials. Reopening that session refused startup. Offline replay of this live recording reproduced the reply and both denials. A test-only parent preload killed the wrapper on receipt of TOOL_REPLY before Ledger.result; subsequent startup recorded exactly INTENT, UNKNOWN, SEAL with OUTCOME_UNKNOWN. No production test hooks were enabled. The full Node test suite passed 52/52. Independent release sign-off is separately required.

## Independent live release decision
Confirmed removal of the named interrupted LocalAppData staging root. Fresh regression run: 52 passed, zero failures or skips. Independent QA passed Gates 1–4 for the exercised cases: observed handler entry control and denied-call exclusion; observed descendant shutdown and persisted strike latch; interrupted accepted dispatch recovering exactly one UNKNOWN and OUTCOME_UNKNOWN seal without retry; replay of allowed and denied live calls under Node child-process prohibition with a failing spawn control. Gate 5 rejected traversal, drive-relative paths, ADS, reserved names, hard links, root and ancestor junctions with unchanged external sentinel. Actual symbolic-link fixture creation was denied by Windows. Gate 5 and the Milestone 3 commit are held until independent QA verifies a real pre-existing synthetic symbolic link. The fresh QA staging directory is separate from the removed interrupted run.

## 2026-12-05 authorized Gate 5 disposition

NKiaX authorized a qualified standard-unprivileged Windows/NTFS disposition, superseding the preceding hold on actual symbolic-link creation. The architect reviewed this scope: retain symbolic-link detection, and identify actual symbolic-link rejection as untested. The host denied creation of a genuine link; no numeric error code is claimed. The preceding scenario evidence and limitations remain in the QA record. Concurrent namespace replacement remains outside the containment guarantee. The original full symbolic-link test requirement is not represented as fulfilled. Independent QA sign-off on the complete milestone remains required before commit.

Independent QA subsequently passed the scoped M3 source-and-evidence checkpoint after full diff inspection and a 52/52 host regression run. Full release remains on hold: real human-console approval and privileged write integration have not been independently exercised, and remaining release coverage must be completed. This checkpoint does not imply full release sign-off.

## 2026-12-05 release follow-up (in progress)

QA reproduced stdout closure and asynchronous broken-pipe defects. The working tree contains fixes for active and idle output failure and cancellation before dispatch when an approval is pending. A synthetic post-dispatch closure test records the observed reply and taint rather than assuming rollback. Independent QA ran 58/58 regression tests and gave a preliminary pass for the scoped hardening, subject to final staged-diff and documentation review. A restricted disposable live fixture and project copy passed the production layout verifier. The human-console approval and denial test has not been run; full release remains on hold. Gate 5's authorized qualified disposition and its untested actual symbolic-link case remain unchanged.

## V1 checkpoint evidence

Read-only verification of live_console_03 found eight events, one consumed grant, the exact Receipt saved. response, a denied repeat and a SESSION_CLOSED seal. The receipt contained the expected synthetic text. The live runtime assets and interactive harness matched the checkout by SHA-256.

QA withheld final sign-off because the console helper communicates consent through a child process. The live validation passed. The implementation boundary still requires resolution before the release commit.

NKiaX clarified the console helper exception in AGENTS.md. On Windows the lifecycle test observed the actual helper PID exit after timeout, explicit cancellation and forced parent termination. The first two cases returned denial.

The real wrapper disconnect check exposed a remaining lifecycle defect. Closing both client pipes during a prompt did not stop the wrapper within five seconds. The harness terminated it. QA withheld release sign-off.

## V1 release candidate after stdin EOF correction

The proxy observes client input independently of the pending prompt and bounds its input queue. EOF during approval cancels the helper and records a denial before sealing. A Windows stdin-only check observed the wrapper, helper and sampled descendants exit. A separate regression closes stdin after dispatch and verifies that the recorded reply reaches the still-open output pipe. Local database and temporary state paths are excluded from the release index.

Independent QA signed off the scoped v1 checkpoint after 60/60 tests and the live Windows EOF retest. The release uses the authorized stable NTFS namespace and qualified Gate 5 acceptance.
