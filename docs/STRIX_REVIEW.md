# Strix Review and Adaptation Decision

Reviewed: `usestrix/strix` at `bf29ac9fc6412231e287415f1125f190b2b44d0c` on 2026-07-12.

## Keep

- Root/child specialist coordination and explicit agent graph states.
- Resumable per-agent sessions.
- Markdown security skill packs.
- Scanner backend and extra-tool extension points.
- Quick/standard/deep modes, budgets, cancellation, event projection, structured CWE/CVE/CVSS findings, and SARIF.

## Replace or contain

- Target authorization is self-attested CLI input and prompt guidance, not an enforcing policy service.
- The default container uses passwordless sudo, `NET_ADMIN`, `NET_RAW`, a host gateway, unrestricted egress, and no documented CPU/memory/PID/network limits.
- Rolling/unpinned images and tools are unsuitable for a security appliance.
- Secrets, conversations, evidence, and history are local plaintext; telemetry defaults on.
- There is no HTTP API, web UI, RBAC, scheduler, node trust, Hapa Cards, Avatar memory, or Bank settlement.
- Finding text and LLM dedupe do not justify payouts.

## Verification at the reviewed commit

- 180 tests passed.
- Bandit passed.
- Ruff had 4 failures; mypy 71; pyright 907.
- The checked-in workflow builds tag releases but does not run PR test gates.
- `main` and the v1.0.4 tag have divergent histories even though `main` still declares 1.0.4.

Decision: keep Strix behind a pinned `ScannerAdapter`. The lovable local release uses only original deterministic adapters and records Strix as `scaffold_pinned_review_only`.
