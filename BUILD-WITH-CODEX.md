# Build with Codex

Core Spine is NKiaX's individual challenge entry. The approved baseline specifications are AGENTS.md, ledger.sql and policy.yaml. Work is restricted to mediated MCP traffic and synthetic defensive fixtures. NKiaX approved these specifications and the Phase 1 resolutions on 2026-12-03.

Evidence and implementation work records are maintained in the repository. Claims must be supported by reproducible checks; publication and submission require separate authorization.
V1 demonstrates deterministic policy enforcement and sealed replay for mediated MCP traffic in an operator-provisioned synthetic workspace. Filesystem safety depends on a stable, access-controlled namespace. Release evidence identifies the Windows/Node environment, provisioning checks, live gate results, and limitations. The strict handle-relative design remains the path for deployments with untrusted local writers.

On 2026-12-05 NKiaX authorized a standard-unprivileged Windows/NTFS disposition for Gate 5. The exercised cases are traversal, drive-relative paths, ADS, reserved names, a multiply linked fixture file, fixture-root and ancestor junctions, unsafe provisioning, and an unchanged external sentinel. Symbolic-link detection remains required in the implementation; creation of a genuine symbolic link was denied by the host, so rejection of an actual symbolic link remains untested. This qualified disposition does not demonstrate handle-relative containment against concurrent namespace replacement. See reports/adversarial-qa.md for scenario-level evidence and limitations.

The scripted live operator check used a separate Windows console. Session live_console_03 recorded the taint, one approved receipt, one denied repeat and a normal seal. See reports/adversarial-qa.md for the release decision.

NKiaX authorized one trusted console helper per privileged request. Its exit status carries consent to the proxy, which owns all grants. The helper reads from the operator console and receives no downstream tool output.
