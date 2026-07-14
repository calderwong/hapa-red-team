# Persistent Watchtower Service

Hapa Red Team can run its bounded local supervisor as an explicitly consented macOS per-user LaunchAgent. Nothing is installed or activated by bootstrap, the API server, the browser, a Watch Plan, or ordinary supervisor start/resume actions.

## Operator lifecycle

```bash
python3 -m hapa_red_team watch-service-install --interval 60 --max-jobs 10 --consent
python3 -m hapa_red_team watch-service-status
python3 -m hapa_red_team watch-service-enable --consent
python3 -m hapa_red_team watch-service-receipts
python3 -m hapa_red_team watch-service-disable --consent
python3 -m hapa_red_team watch-service-uninstall --consent
```

Install writes the reviewed contract but persists a disabled `launchctl` override. Enable is a separate consented command. Disable writes the disabled override and durable supervisor stop intent before unloading. Uninstall removes only the LaunchAgent and service config; the append-only state and private logs remain so install/start/stop/uninstall evidence is not destroyed.

The LaunchAgent uses `RunAtLoad` and `KeepAlive`. It survives browser closure and process failure, and its enabled configuration persists across logout or reboot so it resumes at the next user login. As a per-user agent it does not claim to run while that user's login domain does not exist.

## Exact execution contract

The generated plist has one fixed label and a literal argument vector:

```text
<resolved-python> -m hapa_red_team --state-root <resolved-state-root> [--training-range-compatibility] watch --interval <bounded-seconds> --max-jobs <1..100> --service-mode launchagent
```

The current Python executable, repository working directory, state root, interval, and maximum jobs per cycle are persisted in `watch-service.json` and verified before every lifecycle action. A changed plist, executable, working directory, state root, argument vector, permission mode, or log path fails closed. Reconfiguration requires disable/uninstall followed by a new reviewed install.

No `EnvironmentVariables` dictionary is generated. No bearer, cookie, token, password, Hapa Keys handle, target credential, or connector secret is placed in the plist, config, logs, job payload, or receipt. Runtime credentials remain owner-resolved after authorization.

The optional Training flag is persisted only when the operator installed the
service from that explicit mode, and a later mode mismatch fails closed. It
enables only the built-in fixture and creates no production identity claim.
Production plans instead carry a public native Watch delegation. After a
restart, a production watcher must rehydrate the corresponding current public
verifier from Hapa Keys/Crypto before supervisor start; this release does not
persist or infer that trust registry from a bearer, label, private key, or
LaunchAgent field. Without that provider the production persistent path is
intentionally unavailable and jobs quarantine rather than retry.

## Private paths

The default locations are:

- state root: `~/Library/Application Support/HapaRedTeam`, directory mode `0700`;
- service config: `<state-root>/watch-service.json`, mode `0600`;
- stdout/stderr: `<state-root>/logs/sentinel.*.log`, files mode `0600`, directory mode `0700`;
- LaunchAgent: `~/Library/LaunchAgents/com.hapa.red-team.sentinel.plist`, mode `0600`;
- event and campaign databases: mode `0600`.

A directory cannot use mode `0600` because traversal requires its execute bit; private directories therefore use `0700`, while every config, log, plist, and database file uses `0600`.

Persistent mode suppresses routine cycle JSON on stdout. Operational facts, failures, backoff, circuit state, leader heartbeats, recovery, and security outcomes remain in the bounded event/telemetry contracts rather than an ever-growing success log.

## Receipts and recovery

Successful install, start, stop, and uninstall actions append `ops.watch_service.*` receipts to the canonical event chain. Start/stop also link the durable supervisor-control receipt when invoked through the CLI. Failed activation persists a failed-closed receipt and restores the disabled override.

On restart, the `watch` process records a new supervisor restart epoch,
reconciles expired leases, reuses committed outputs, and deterministically
resumes or quarantines partial Watch Runs. Before claiming persistent
leadership it verifies `launchctl print`, matches the live launchd PID to its
own PID, binds the owner to the persisted installation epoch, and rejects a
stale or forged process. The PID check and owner binding are recorded together
as an append-only, owner-indexed attestation; status requires that exact binding
and its linked lifecycle receipt, not merely a launchagent-shaped owner label.
A dedicated lease keeper heartbeats during long jobs
and the default 60-second wait, while a bounded control-generation poll wakes
drain, stop, or resume promptly. Process exit releases only that process's
lease; it does not write a global stop intent.

Status distinguishes `persistent_launchagent`, `foreground`,
`unverified_launchagent`, and no leader. The UI/API may claim the persistent
scheduler is running only when its installation-bound runtime attestation and
live lease both verify; an unrelated foreground contender can never satisfy
that claim.

If status reports `invalid`, do not edit the plist or config in place. Disable or boot out the agent, preserve the state root, inspect receipts, and perform a consented uninstall/reinstall. If it reports `enabled_not_loaded`, inspect the private stderr log and `watch-service-receipts`; no API/UI control should be used as a substitute for service repair.

## Portable fallback

Other platforms retain the explicit foreground contract:

```bash
python3 -m hapa_red_team --state-root /absolute/private/path watch --interval 60 --max-jobs 10
```

An external user-service manager may wrap that exact non-shell argument vector, but it must reproduce the same private-file, explicit-consent, restart, prevention, and receipt expectations. This repository does not install a system-wide/root service or claim parity for an unverified platform adapter.
