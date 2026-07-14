# Digest-pinned worker sandbox

Status: implemented as an opt-in worker-runtime backend; not yet wired into the API, UI, CLI, scheduler, or federation harness. Untrusted execution is disabled unless every readiness check passes. The existing spawn runner remains available only for built-in reviewed compatibility actions and is never an untrusted-code fallback.

## Trust and activation contract

`DockerSandboxBackend` accepts either `repository@sha256:<64-lowercase-hex>` or an exact local `sha256:<64-lowercase-hex>` image ID. Tags, tag-plus-digest references, inherited Docker contexts, TCP daemons, automatic pulls, and caller-selected images are rejected. Local image IDs let an offline build enter the content-addressed image store without requiring a registry push merely to manufacture `RepoDigests`. The Docker executable must resolve to a non-group/world-writable executable, and the daemon endpoint must be an explicit absolute local Unix socket.

Every run repeats these checks before creating a container:

1. The local Docker server responds within the bounded probe deadline and reports a Linux server.
2. `docker image inspect` finds the exact local digest; the runtime never invokes `pull` and launches with `--pull never`.
3. For a repository digest, `RepoDigests` contains the exact configured reference. For a local image-ID pin, inspected `Id` equals the configured SHA-256 ID.
4. The image contract is exact:
   - label `org.hapa.red-team.sandbox.contract=hapa.red-team.sandbox-image.v1`;
   - label `org.hapa.red-team.sandbox.actions=passive_detector,sentinel_canary`;
   - a 40- or 64-character lowercase hexadecimal `org.opencontainers.image.revision`;
   - Linux `amd64` or `arm64`;
   - user `65532:65532`;
   - entrypoint `/opt/hapa-red-team/bin/sandbox-canary`, no `Cmd`, and workdir `/tmp`;
   - no declared volumes, exposed ports, or healthcheck;
   - exactly the non-secret environment `HOME=/nonexistent`, `TMPDIR=/tmp`, `PATH=/usr/bin:/bin`, `LANG=C.UTF-8`, and `LC_ALL=C.UTF-8`.

Readiness has no stale success cache. A missing daemon, timeout, changed metadata, absent image, or failed inspection returns a stable reason code and keeps `run_untrusted` closed.

## Enforced launch profile

The caller supplies only a validated JSON payload and request ID. The image is the final argument, so there is no caller-controlled command or argument vector. The launcher uses no shell and passes no host environment, credential file, home directory, device, bind mount, volume, Docker socket, host PID/IPC namespace, host gateway, or network.

The fixed profile applies:

- non-root user `65532:65532`;
- read-only root filesystem and a size-bounded, `noexec,nosuid,nodev` `/tmp` tmpfs;
- `--network none`, no published ports, and no extra host mapping;
- `--cap-drop ALL` and `no-new-privileges:true`;
- private IPC, container init, and a fixed hostname;
- PID, memory, no-swap, CPU-rate, CPU-time, open-file, file-size, wall-time, and combined stdout/stderr limits;
- log driver `none` so result data is not retained in daemon logs;
- a scrubbed Docker-client environment and an empty temporary Docker config;
- a unique container name and cidfile, followed by `container rm --force --volumes` on success, failure, timeout, or output overflow.

The Docker client runs in its own host process group. A deadline kills that group, then force-removes the container so its cgroup descendants are killed too. If removal cannot be verified, the run fails closed and reports a cleanup incident instead of a successful result.

## Deterministic canary wire contract

The host sends one canonical `hapa.red-team.sandbox-canary-request.v1` JSON object on standard input. It contains the fixed `sentinel_canary` action, bounded request ID, validated payload, and payload digest. No raw payload is accepted back as output.

The image must return exactly one bounded `hapa.red-team.sandbox-canary-result.v1` JSON object. The result binds itself to both the canonical request digest and payload digest. It must report literal `true` for all of:

- non-root identity;
- empty effective/bounding capabilities;
- `no_new_privileges` active;
- read-only root filesystem;
- absent/unusable home;
- denied network creation or connection.

Unknown fields, false or missing checks, a mismatched digest/request ID, non-canonical authority input, oversized output, or non-JSON output are rejected. The formal request and result shapes are in `docs/contracts/sandbox-canary-request.schema.json` and `docs/contracts/sandbox-canary-result.schema.json`.

## Networkless passive detector contract

Target I/O must never move into the untrusted Card container. A trusted host fetch proxy first revalidates the current signed grant, literal loopback target and origin, `GET` method, passive effect ceiling, Card digest, active reservation, and kill state. It disables proxies and redirects, sends no credential, reads no body, and bounds status/header handling. It then calls `build_sanitized_observation`, which irreversibly reduces raw response headers to three booleans:

- Content-Security-Policy is present;
- X-Content-Type-Options is exactly `nosniff`;
- Referrer-Policy is present.

The `hapa.red-team.sanitized-observation.v1` model also contains only the numeric status, admitted scanner ID, and scanner-specific resolved check IDs. It contains no URL, host, origin, raw header name/value map, redirect, cookie, body, credential, authority, socket, or file path. The raw header mapping is discarded before `run_untrusted("passive_detector", ...)`.

The no-network container returns at most three canonical detections. The host rechecks scanner-specific check IDs, exact immutable title/severity/summary/remediation templates, resolved-check exclusion, evidence-hash syntax, digest/request binding, output size, and all six live isolation checks. A Card cannot choose text or smuggle raw observations back into findings. The formal contracts are `docs/contracts/sandbox-passive-detector-request.schema.json` and `docs/contracts/sandbox-passive-detector-result.schema.json`.

This module implements the sanitization and isolated detector half. Service authority/fetch routing is a separate activation gate: until `run_card`, Watch Plans, verification, retest, and federation all call the trusted proxy plus `run_untrusted`, those paths remain explicitly legacy/in-process and are not RT-16 compliant.

## What this does not claim

The configured image digest is an operator-approved trust root; this increment does not add registry signature verification, build the image, or prove its SBOM/provenance. The image release pipeline must reproducibly build the fixed entrypoint, scan it, bind its SBOM and provenance to the approved digest, and publish that digest through Hapa's signed release process before activation.

The Docker daemon, host kernel or Docker Desktop VM, Docker executable, and approved image remain trusted. This boundary does not claim resistance to a daemon compromise, kernel/container-runtime escape, malicious administrator, or a vulnerability in the approved image. A production rollout still needs an independent container profile review and a live escape/cancellation drill.

## Local live proof

Docker Desktop 4.55.0 / Engine 29.1.3 became available during the implementation. No image was pulled. The fixture image was built offline with `--pull=false --network=none` from the already-local exact base `node@sha256:16e22a550f3863206a3f701448c45f7912c6896a62de43add43bb9c86130c3e2`. An OCI export used `SOURCE_DATE_EPOCH=0` and timestamp rewriting; two no-cache builds produced byte-identical OCI archives (`sha256:ccffec88caf86dec6fd030ad4c21cc96e61950d8bd0238980706c5a2b5535dd9`) and image ID `sha256:7ddb6d2bafc8bc225ab238bfad5317a21b79f5c29be3cfe542c9f51a94c042ed`.

The runtime probed and ran only that image ID. Both the canary and a sanitized passive-detector request completed with all six checks true and verified force cleanup. The detector received no URL, body, credential, cookie, or raw header. Build inputs, a build-input SBOM, provenance, artifact manifest, ephemeral Ed25519 build-proof signature, public verification key, and live receipts are recorded in `tests/fixtures/sandbox_canary/` and `docs/security/sandbox-live-proof.json`.

This is a local boundary proof, not release approval. The signature explicitly lacks Hapa Keys/Crypto native-owner assurance, the build-input SBOM is not a full OS package vulnerability inventory, and neither service/watch/federation routing nor a signed-authority exact-destination fetch proxy is activated. Remote activation remains false.
