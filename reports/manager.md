# Manager work record

## 2026-12-03: baseline and Phase 1 authorization

- Nagi approved AGENTS.md, ledger.sql, and policy.yaml and authorized Phase 1, isolated specialist implementation, and independent adversarial audit.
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
