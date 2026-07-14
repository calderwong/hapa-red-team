# Quickstart

## First five-minute mission

Use a temporary private state root while learning:

```bash
export HAPA_RED_TEAM_STATE_ROOT="$(mktemp -d)/hapa-red-team"
python3 -m hapa_red_team bootstrap
python3 -m hapa_red_team run card-header-hygiene-v1 target-training-range --mode observation --avatar avatar-vigil
python3 -m hapa_red_team list findings
python3 -m hapa_red_team smoke
```

This mission uses an offline deterministic Training Range and performs no network access. Findings begin unverified and earn no XP.

## Watchtower UI

```bash
python3 -m hapa_red_team serve --host 127.0.0.1 --port 8891
```

Open `http://127.0.0.1:8891/`. The browser receives a bounded same-origin session cookie. Data routes stay protected from unrelated local pages.

## Stop and reset

Stop the process with Control-C. To discard only a temporary Training Range run, remove the temporary directory you created. Never delete the normal runtime state root merely to repair an event; append a correction or use a new isolated test root.
