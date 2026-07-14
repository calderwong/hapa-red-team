# CLI

All data and error results print JSON. Runtime state defaults outside Git; pass `--state-root PATH` before the subcommand for an isolated ledger.

## Read and verify

```bash
python3 -m hapa_red_team health
python3 -m hapa_red_team readiness
python3 -m hapa_red_team telemetry --window-seconds 3600
python3 -m hapa_red_team diagnostics
python3 -m hapa_red_team deep-check
python3 -m hapa_red_team ui-session --permission watch.run
python3 -m hapa_red_team capabilities
python3 -m hapa_red_team bootstrap
python3 -m hapa_red_team dashboard
python3 -m hapa_red_team watch-status
python3 -m hapa_red_team watch-plans
python3 -m hapa_red_team watch-plan-receipts
python3 -m hapa_red_team supervisor-status
python3 -m hapa_red_team supervisor-receipts
python3 -m hapa_red_team watch-service-status
python3 -m hapa_red_team watch-service-receipts
python3 -m hapa_red_team targets
python3 -m hapa_red_team scopes
python3 -m hapa_red_team cards
python3 -m hapa_red_team runs
python3 -m hapa_red_team findings
python3 -m hapa_red_team avatars
python3 -m hapa_red_team memories
python3 -m hapa_red_team xp
python3 -m hapa_red_team rewards
python3 -m hapa_red_team card-outbox
python3 -m hapa_red_team bank-status
python3 -m hapa_red_team docs
python3 -m hapa_red_team events
python3 -m hapa_red_team --training-range-compatibility smoke
```

`health` is constant-time liveness. `readiness` and `diagnostics` report bounded recorded state. `deep-check` is the explicit full event-chain audit; it is never hidden inside a frequent health probe.

`ui-session` asks the already-running loopback service for a one-time operator URL. Read permissions are always included; repeat `--permission` only for the narrow actions needed, such as `watch.run`, `watch.manage`, `evidence.write`, `control.kill`, `scope.issue`, `reward.propose`, or `reward.approve`. With no explicit permission flags, the local launcher requests `watch.run` and `watch.manage` for the Watchtower UI. Merely browsing to `/` remains read-only. The URL fragment is an ephemeral credential: use it once within two minutes and do not paste it into logs, Cards, memory, or Git.

## Local targets and bounded runs

The target registrar accepts only the canonical fixture or literal loopback services. Registering a target does not grant permission; a current Scope Grant must still exist. Scope Grants are issued through the protected `POST /v1/scope-grants` API in this release.

```bash
python3 -m hapa_red_team register-target target-local-app "Local App" http://127.0.0.1:9000/ --auth-path /private
python3 -m hapa_red_team --training-range-compatibility run card-header-hygiene-v1 target-training-range --mode observation --avatar avatar-vigil --request-budget 1 --time-budget-seconds 3 --training-range-local
python3 -m hapa_red_team --training-range-compatibility watch-once --training-range-local
python3 -m hapa_red_team --training-range-compatibility watch-plan-set daily-training-watch target-training-range card-header-hygiene-v1 scope-training-range-v1 --interval 300 --quiet-start 22:00 --quiet-end 07:00 --enabled --training-range-local
python3 -m hapa_red_team --training-range-compatibility watch-plan-pause daily-training-watch
python3 -m hapa_red_team --training-range-compatibility watch-plan-resume daily-training-watch
python3 -m hapa_red_team --training-range-compatibility watch-plan-drain daily-training-watch
python3 -m hapa_red_team --training-range-compatibility watch-plan-stop daily-training-watch
python3 -m hapa_red_team --training-range-compatibility supervisor-start
python3 -m hapa_red_team supervisor-heartbeat
python3 -m hapa_red_team supervisor-drain
python3 -m hapa_red_team supervisor-stop
python3 -m hapa_red_team --training-range-compatibility watch --interval 60
```

`watch-plan-set` is create-or-edit. New plans remain paused unless `--enabled` is explicit. The command validates the exact target, Card, Scope Grant, budgets, and UTC windows and returns a persistence receipt. Pause stops future enqueue; drain disables future enqueue while existing work finishes; stop also cancels pending work; resume revalidates authority.

For native production attribution, first call `watch-plan-challenge` with an
inline JSON specification, sign the returned bindings through Hapa
Keys/Crypto, then pass the complete signed envelope with
`watch-plan-set --actor-delegation '<JSON>'`. Lifecycle commands similarly use
`--actor-action '<JSON>'`. These arguments parse inline JSON only; they never
read a path or execute a command. `--training-range-local` and a signed actor
option are mutually exclusive.

`watch` is the opt-in foreground supervisor. It records durable start,
leadership, heartbeat, and owner-specific release receipts, runs bounded
continuous-safe work, and normally remains visibly attached to a terminal.
Process exit releases only its own lease; it does not write a global stop
intent. `watch --cycles 1` is a useful one-cycle smoke run.

On macOS, an operator can explicitly install the same bounded loop as a per-user LaunchAgent:

```bash
python3 -m hapa_red_team --training-range-compatibility watch-service-install --interval 60 --max-jobs 10 --consent
python3 -m hapa_red_team watch-service-status
python3 -m hapa_red_team watch-service-enable --consent
python3 -m hapa_red_team watch-service-receipts
python3 -m hapa_red_team watch-service-disable --consent
python3 -m hapa_red_team watch-service-uninstall --consent
```

Install is disabled by default; enable is a second explicit action. The contract pins the current Python executable, repository working directory, state root, interval, and per-cycle job ceiling. Config, plist, state databases, and logs are private; no bearer, cookie, environment credential, or API token is embedded. `RunAtLoad` plus `KeepAlive` restarts the watcher after process failure and at the next user login after logout or reboot. Disable persists before unload so an interrupted stop cannot turn into an unintended next-login start. Uninstall preserves the append-only state and private logs, including lifecycle receipts.

The API and browser expose status and desired supervisor posture only. They have no install, enable, disable, or uninstall route. See `docs/PERSISTENT_WATCH_SERVICE.md` for the full contract and recovery procedure.

## Finding lifecycle and controls

```bash
python3 -m hapa_red_team --training-range-compatibility verify FINDING_ID --avatar avatar-vera --training-range-local
python3 -m hapa_red_team --training-range-compatibility resolve FINDING_ID "Mitigation summary" --avatar avatar-patch --training-range-local
python3 -m hapa_red_team --training-range-compatibility retest FINDING_ID --avatar avatar-steward --training-range-local
python3 -m hapa_red_team reward FINDING_ID
python3 -m hapa_red_team --training-range-compatibility approve-reward PROPOSAL_ID --avatar avatar-approver --training-range-local
python3 -m hapa_red_team kill on --reason "operator request"
python3 -m hapa_red_team kill off
python3 -m hapa_red_team validate-offer '{"schema":"hapa.red-team.assessment-offer.v1"}'
python3 -m hapa_red_team serve --host 127.0.0.1 --port 8891
```

The abbreviated offer above is illustrative and will fail closed until all signed-envelope fields are present. Policy denials, invalid arguments, and runtime errors return status `2` with a machine-readable `error` object. Help: `python3 -m hapa_red_team --help`.
