# Receipt-backed delivery center

Status: local durable implementation complete; native owner adapters remain disabled until an operator explicitly enables each one. API, CLI, and UI parity is tracked by RT-22 and must not be advertised before those surfaces are wired and tested.

## Truth boundary

Hapa Red Team owns the local delivery request, its retry state, and its append-only history. It does not own replication, task creation, telemetry registration, Avatar-memory promotion, or settlement truth. A delivery becomes `acknowledged` only when the native owner returns a `hapa.owner-delivery-receipt.v1` receipt binding all of:

- native owner and receipt ID;
- delivery ID and stable idempotency key;
- sanitized envelope hash;
- record kind and record ID;
- owner acknowledgement timestamp.

Missing, mismatched, reused, or future-dated receipts are quarantined and never produce a `delivery.item.acknowledged` event. Operator acknowledgement means “a person saw this item”; it is stored separately and always has `remote_truth=false`.

## Adapter inventory

The closed inventory contains independent, disabled-by-default contracts for Hapa Telemetry, Overwatch, Open Tasks, Overwind, and Second Brain/Avatar memory. Unknown connector IDs are rejected. Hapa Bank is present only as a read-only contract: enabling delivery mutations or enqueueing a Bank delivery is rejected until a separately reviewed native settlement contract exists.

Envelopes are bounded and sanitized. Raw evidence, request/response bodies, private keys, credentials, exploit payloads, and shellcode are not delivery content; they remain in the evidence vault. Each native adapter must use the stable idempotency key so a process loss after the remote commit can safely retrieve the same receipt without duplicating the owner-side effect.

## Lifecycle and failure behavior

The projection uses:

`pending -> delivering -> acknowledged`

Retryable outages move to `retry_wait` with a bounded next-attempt time. A reviewed permanent owner rejection becomes `failed`. Invalid receipts, exhausted retries, or an exhausted lease become `quarantined`. `cancelled` is reserved for explicit local cancellation. Older `dead_letter` rows migrate to `quarantined`; the telemetry `dead_letter` number remains only as a compatibility aggregate of failed and quarantined items.

Every lease increments the attempt count. Connector failure counts open a cooldown circuit and prevent retry storms. Connector health never blocks Watch, scans, findings, evidence, or other local truth. Successful owner acknowledgement resets the connector circuit.

Quarantine replay requires an explicit verified actor and the current envelope hash. Replay preserves the original delivery ID and idempotency key, clears any untrusted receipt, records an immutable action receipt, and still makes no remote-success claim.

## Communication policy

Routine successes and posture summaries are deferred during quiet hours and maintenance windows, then summarized in sanitized daily or weekly briefings. Immediate delivery is limited to these allowlisted reasons:

- critical finding;
- watcher gap;
- integrity gap;
- grant expiry;
- replay detection;
- delivery failure.

Only a severity of `critical` can use the critical-finding reason. Immediate records receive queue priority; all other records remain routine. Quieting delivery never suppresses the alert or its evidence.

## Operator controls

The backend exposes non-destructive preview, local acknowledgement, snooze, escalation, send-now, history, and reviewed replay primitives. Every operator action receives a separate immutable action receipt bound to the envelope hash and verified actor ID. Send-now only removes local deferral; it cannot enable a connector or bypass the native receipt gate.

## Verification

Run:

```text
PYTHONPATH=. python3 -m unittest tests.test_rt22_delivery tests.test_operations_mesh -v
```

The focused suite covers connector consent, Bank read-only behavior, exact receipt tamper rejection, receipt-gated truth, quiet-hour policy, critical bypass, operator action history, failure/quarantine replay, raw-evidence rejection, circuit cooldown, and continued local security truth during owner outage.
