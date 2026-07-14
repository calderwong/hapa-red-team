# Security policy

Hapa Red Team is security-sensitive software. The app itself is in scope for its release tests.

## Supported boundary

The current release supports loopback observation and deterministic Training Range simulation. It does not authorize testing public systems, third-party systems, LAN peers, or remote Hapa nodes.

## Reporting

Keep sensitive reports local. Do not paste credentials, raw tokens, private traffic, exploit payloads, or personal data into GitHub issues, Cards, Avatar memories, board events, or public chat. Use a sanitized summary and a content hash/pointer to the private evidence vault.

## Runtime rules

- Bind to `127.0.0.1` by default.
- Protect `/capabilities` and `/v1/*` with a local bearer or same-origin session.
- Treat that bearer/session as transport authority, not Avatar identity. A
  lifecycle mutation additionally needs a one-use, exact-resource,
  Avatar-bound signed control action. The only unsigned exception is the
  explicitly enabled built-in Training Range compatibility lane.
- Store the local token with mode `0600` outside Git.
- Default telemetry and external network access to off.
- Apply request timeouts, response size limits, rate budgets, and an explicit kill state.
- Do not mount the home directory, Docker socket, Hapa Keys, Hapa Bank, or other node stores into a scanner runtime.
- Do not promote target-derived prose into memory or Cards before sanitization and review.
- Production Watch work requires a native signed delegation bound to the exact
  plan generation, target, Card digest, Scope Grant authority, budgets,
  cadence, missed-run policy, and UTC windows. Revoked, expired, future,
  tampered, or superseded authority is quarantined rather than retried.

## Reward integrity

Finding creation is not proof. Independent verification and a passing retest are required before a reward proposal. Hapa Bank settlement requires an immutable Bank receipt; the current read-only prototype cannot settle funds.
