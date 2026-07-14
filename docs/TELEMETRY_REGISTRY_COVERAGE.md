# Telemetry Registry and Coverage Contract

Status: local implementation; execution remains separately authorized.

## Ownership boundary

- `hapa-telemetry-node` owns local node health, capability, relationship, and freshness observations.
- `hapa-agent-registry-node` owns agent identity and business-capability discovery. Registry placement does not grant Card or assessment authority.
- Hapa Red Team consumes those observations into a private `candidate_target` inventory. It owns review state, drift receipts, approved-target drafts, continuous-safe coverage expectations, and budget-bounded scheduling recommendations.
- Hapa Telemetry and Overwatch consume sanitized coverage, drift, and freshness projections. Scope Grants, scanner execution, evidence, and findings remain owned by their existing Red Team trust and execution planes.

The capability route is `hapa://capability/telemetry-registry`. The repository was verified through the Hapa front-door inventory. During the RT-18 implementation pass, `hapa-telemetry-node` responded healthy on loopback and advertised discovery, monitoring, graph, query, registry, Overwatch-bridge, and Janus-bridge operations. `hapa-agent-registry-node` existed in the inventory but was not running; no runtime claim is made for it.

## Candidate contract

Each accepted discovery records:

- exact literal-loopback endpoint and service type;
- owner identifier and contact hint;
- criticality and data class;
- maintenance windows;
- capability, relationship, ownership, and policy fingerprints;
- source node, source observation identifier, and observation time;
- review state and a candidate fingerprint.

The collector ignores credential-shaped inputs. Discovery creates neither a Scope Grant nor work. Approving a candidate creates only `hapa.red-team.scope-draft.v1`: an exact, continuous-safe-only target and grant draft that still requires a scope issuer. The draft binds the observed endpoint, separately registered target, exact observation-safe methods and paths, and bounded request/time/cost limits. Wildcards, mutating methods, and unbounded budgets fail closed. Ignore and quarantine decisions likewise produce review receipts and no authority.

Endpoint, capability, relationship, ownership, or policy changes create append-only drift records, set `review_required`, and invalidate the draft-to-current-fingerprint match. They never mutate the separately registered target or its Scope Grant.

## Coverage contract

An expectation can be created only for a reviewed candidate linked to a separately registered target and a Card explicitly declared continuous-safe. It binds:

- target and Card;
- owner and criticality;
- cadence;
- policy digest;
- request, time, and cost estimates.

Each unique observation is append-only and idempotent. The latest projection cannot be moved backward by an older observation. Coverage reports distinguish fresh, stale, and never-observed pairs and show blind slots over one-hour, one-day, seven-day, and thirty-day windows by default.

The risk planner is advisory. It prioritizes critical, never-observed, and stale pairs while proving request, time, and cost totals remain inside both target-specific limits and the supplied campaign budget. If no narrower target limit is supplied, the campaign ceiling is also the target ceiling. Changed candidates are routed to review instead of work; maintenance windows are deferred. The planner returns `authorization_created: false` and `work_enqueued: false`.

## Evidence and verification

- Implementation: `hapa_red_team/operations.py`
- Acceptance tests: `tests/test_rt18_coverage.py`
- Existing operational regression suite: `tests/test_operations_mesh.py`
- Canonical transitions: the Red Team append-only event store
- Mutable projections: `ops_candidates`, `ops_coverage`, and `ops_coverage_expectations`
- Append-only detail: `ops_candidate_drift` and `ops_coverage_observations`

The source systems remain the owners of discovery facts. Red Team persists source provenance and review decisions; it does not silently promote discovery into authorization.
