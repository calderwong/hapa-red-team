/* Hapa Red Team Watchtower — dependency-free, local-first UI adapter. */
(function () {
  "use strict";

  const API = {
    overview: "/v1/overview",
    targets: "/v1/targets",
    scopeGrants: "/v1/scope-grants",
    cards: "/v1/attack-cards",
    runs: "/v1/runs",
    findings: "/v1/findings",
    avatars: "/v1/avatars",
    memories: "/v1/memories",
    memoryPreviews: "/v1/memory-previews",
    xp: "/v1/xp-events",
    xpReconciliation: "/v1/xp-reconciliation",
    rewards: "/v1/reward-proposals",
    watchStatus: "/v1/watch-status",
    watchOnce: "/v1/watch-once",
    cardOutbox: "/v1/card-outbox",
    bankStatus: "/v1/bank-status",
    events: "/v1/events",
    telemetry: "/v1/telemetry",
    readiness: "/v1/readiness",
    diagnostics: "/v1/diagnostics",
    session: "/v1/session",
    sessionExchange: "/v1/session/exchange",
    watchPlans: "/v1/watch-plans",
    supervisor: "/v1/supervisor",
    supervisorReceipts: "/v1/supervisor/receipts",
    jobs: "/v1/jobs",
    candidates: "/v1/candidates",
    coverage: "/v1/coverage",
    sloResults: "/v1/slo-results",
    alerts: "/v1/alerts",
    inbox: "/v1/inbox",
    cases: "/v1/cases",
    today: "/v1/today",
    deliveries: "/v1/deliveries",
    briefings: "/v1/briefings",
    trust: "/v1/trust",
    rewardDossiers: "/v1/reward-dossiers",
    docs: "/v1/docs",
    smoke: "/v1/smoke",
    kill: "/v1/control/kill"
  };

  const HAPA_AVATAR_NAMES = Object.freeze({
    "avatar-vigil": "Vigil Scout",
    "avatar-vera": "Red Reaper",
    "avatar-patch": "Green Healer",
    "avatar-steward": "BLUE.NULL Warden",
    "avatar-approver": "Aegis Overwatch"
  });

  const fixtures = {
    overview: {
      safe_runs: 18,
      open_findings: 2,
      verified_findings: 3,
      validated_repairs: 2,
      avatar_xp: 560,
      healthy_targets: 2,
      review_targets: 1,
      last_run: "11m ago",
      posture: "watching"
    },
    targets: [
      { id: "target_training_range", name: "Training Range", url: "http://127.0.0.1:8892", kind: "fixture", status: "healthy", last_seen: "2m ago", scope_grant_id: "scope_local_range" },
      { id: "target_red_team_self", name: "Red Team Self-Check", url: "http://127.0.0.1:8891", kind: "node", status: "healthy", last_seen: "11m ago", scope_grant_id: "scope_self_check" },
      { id: "target_avatar_local", name: "Avatar Node (local)", url: "http://127.0.0.1:8789", kind: "node", status: "review", last_seen: "1h ago", scope_grant_id: "scope_avatar_local" }
    ],
    scopeGrants: [
      { id: "scope_local_range", target_id: "target_training_range", modes: ["observation", "simulation", "validation"], expires_at: "2026-12-31T23:59:59Z", methods: ["GET", "HEAD"], max_requests: 25 },
      { id: "scope_self_check", target_id: "target_red_team_self", modes: ["observation", "validation"], expires_at: "2026-12-31T23:59:59Z", methods: ["GET", "HEAD"], max_requests: 12 },
      { id: "scope_avatar_local", target_id: "target_avatar_local", modes: ["observation"], expires_at: "2026-12-31T23:59:59Z", methods: ["GET", "HEAD"], max_requests: 8 }
    ],
    cards: [
      { id: "card_security_headers", name: "Boundary Lantern", type: "protocol", mode: "observation", description: "Checks public security-header presence and response metadata without storing response bodies.", continuous_safe: true, impact: "passive", requests: 2, version: "1.0.0" },
      { id: "card_capability_drift", name: "Capability Drift Watch", type: "skill", mode: "observation", description: "Compares the declared capability surface with a prior sanitized snapshot.", continuous_safe: true, impact: "passive", requests: 4, version: "1.0.0" },
      { id: "card_scope_fixture", name: "Scope Gate Drill", type: "protocol", mode: "simulation", description: "Exercises fail-closed policy decisions against deterministic Training Range fixtures.", continuous_safe: false, impact: "simulated", requests: 8, version: "1.0.0" },
      { id: "card_repair_retest", name: "Repair Retest", type: "skill", mode: "validation", description: "Replays only the sanitized observation that proved a verified finding.", continuous_safe: false, impact: "bounded", requests: 5, version: "1.0.0" }
    ],
    runs: [
      { id: "run_018", name: "Morning perimeter watch", target_id: "target_red_team_self", card_id: "card_security_headers", mode: "observation", status: "completed", started_at: "2026-07-12T09:28:00-07:00", duration_ms: 840, evidence_count: 3, request_count: 2, request_budget: 8, scope_grant_id: "scope_self_check", evidence_hash: "sha256:7e6d…b924" },
      { id: "run_017", name: "Capability drift watch", target_id: "target_avatar_local", card_id: "card_capability_drift", mode: "observation", status: "needs_review", started_at: "2026-07-12T08:42:00-07:00", duration_ms: 1190, evidence_count: 4, request_count: 4, request_budget: 8, scope_grant_id: "scope_avatar_local", evidence_hash: "sha256:a812…0d91" },
      { id: "run_016", name: "Repair retest: missing CSP", target_id: "target_training_range", card_id: "card_repair_retest", mode: "validation", status: "completed", started_at: "2026-07-11T18:06:00-07:00", duration_ms: 930, evidence_count: 2, request_count: 2, request_budget: 5, scope_grant_id: "scope_local_range", evidence_hash: "sha256:42c1…fa37" }
    ],
    findings: [
      { id: "finding_003", title: "Frame embedding policy is not explicit", severity: "medium", status: "repairing", target_id: "target_avatar_local", run_id: "run_017", summary: "The local Avatar Node response did not declare an explicit frame-ancestor policy.", evidence_hash: "sha256:cb67…811a", verified_at: "2026-07-12T09:02:00-07:00", owner: "avatar-vigil", resolution: "Add a narrow Content-Security-Policy frame-ancestors directive.", phases: { observed: true, verified: true, repairing: true, retested: false, resolved: false } },
      { id: "finding_002", title: "Capabilities response lacks cache boundary", severity: "low", status: "verified", target_id: "target_red_team_self", run_id: "run_014", summary: "The capabilities response is correct but does not explicitly prevent shared caching.", evidence_hash: "sha256:91bc…a760", verified_at: "2026-07-11T16:20:00-07:00", owner: "avatar-vera", resolution: "Add Cache-Control: no-store to the protected capabilities response.", phases: { observed: true, verified: true, repairing: false, retested: false, resolved: false } },
      { id: "finding_001", title: "Training fixture omitted content type", severity: "low", status: "resolved", target_id: "target_training_range", run_id: "run_008", summary: "A deterministic fixture returned a body without an explicit content type.", evidence_hash: "sha256:1d92…22e4", verified_at: "2026-07-10T13:01:00-07:00", owner: "avatar-vigil", resolution: "Fixture now returns application/json and the bounded retest passed.", phases: { observed: true, verified: true, repairing: true, retested: true, resolved: true } }
    ],
    avatars: [
      { id: "avatar-vigil", name: "Vigil Scout", role: "Recon steward", level: 4, xp: 340, next_level_xp: 500, sigil: "V", state: "ready" },
      { id: "avatar-vera", name: "Red Reaper", role: "Independent verifier", level: 3, xp: 150, next_level_xp: 300, sigil: "R", state: "ready" },
      { id: "avatar-patch", name: "Green Healer", role: "Repair keeper", level: 3, xp: 120, next_level_xp: 300, sigil: "G", state: "ready" },
      { id: "avatar-steward", name: "BLUE.NULL Warden", role: "Retest steward", level: 2, xp: 80, next_level_xp: 200, sigil: "B", state: "ready" },
      { id: "avatar-approver", name: "Aegis Overwatch", role: "Reward approver", level: 2, xp: 0, next_level_xp: 200, sigil: "A", state: "ready" }
    ],
    memories: [
      { id: "memory_008", avatar_id: "avatar-vigil", title: "Frame boundary repair underway", summary: "Recorded the observation and handed it to an independent verifier.", status: "local_recorded", created_at: "2026-07-12T09:05:00-07:00", receipt: "local:memory_008" },
      { id: "memory_007", avatar_id: "avatar-patch", title: "Cache boundary lesson proposed", summary: "Prepared a sanitized lesson; promotion still needs the memory owner's receipt.", status: "promotion_proposed", created_at: "2026-07-11T16:25:00-07:00", receipt: null },
      { id: "memory_006", avatar_id: "avatar-steward", title: "Fixture repair retest passed", summary: "The same bounded observation no longer reproduced the issue.", status: "promoted", created_at: "2026-07-10T14:14:00-07:00", receipt: "lore-receipt:2c91" }
    ],
    xp: [
      { id: "xp_011", avatar_id: "avatar-vera", category: "validation", amount: 80, reason: "Independent verification receipt", created_at: "2026-07-12T09:04:00-07:00", receipt: "xp-receipt:11" },
      { id: "xp_010", avatar_id: "avatar-patch", category: "repair", amount: 40, reason: "Repair plan accepted", created_at: "2026-07-11T16:27:00-07:00", receipt: "xp-receipt:10" },
      { id: "xp_009", avatar_id: "avatar-steward", category: "stewardship", amount: 100, reason: "Passing bounded retest", created_at: "2026-07-10T14:13:00-07:00", receipt: "xp-receipt:09" }
    ],
    rewards: [
      { id: "reward_003", finding_id: "finding_003", avatar_id: "avatar-vigil", amount: 120, currency: "HAPA", status: "awaiting_approval", bank_receipt: null },
      { id: "reward_002", finding_id: "finding_002", avatar_id: "avatar-vera", amount: 60, currency: "HAPA", status: "approved_awaiting_settlement", bank_receipt: null },
      { id: "reward_001", finding_id: "finding_001", avatar_id: "avatar-vigil", amount: 80, currency: "HAPA", status: "settlement_unavailable", bank_receipt: null }
    ],
    watchStatus: { status: "manual_ready", watch_once_available: true, background_scheduler_available: true, background_process_installed: false, background_scheduler_running: false, persistent_service: { installed: false, desired_enabled: false, auto_installed: false, mutation_interface: "explicit_cli_only" }, foreground_cli_scheduler_available: true, control: "POST /v1/watch-once", last_cycle: null },
    cardOutbox: { items: [], acknowledgement_state: "local_unacknowledged" },
    bankStatus: { configured: false, reachable: false, mutation_supported: false, settlement_state: "unavailable", bank_receipt_contract: false, status: "not_configured" },
    events: { items: [] },
    docs: { version: "local", available: true },
    smoke: { ok: true, checks: 12, failed: 0 }
    ,session: { authenticated: true, permissions: ["health.read", "watch.read", "scope.read", "evidence.read"], write_authority: false, bootstrap_required_for_writes: true }
  };

  const state = {
    data: {},
    failures: [],
    optionalFailures: [],
    route: "watchtower",
    selectedRun: null,
    selectedFinding: null,
    selectedAvatar: null,
    selectedDelivery: null,
    coverageWindow: 3600,
    mode: "observation",
    loading: true,
    readOnlyDemo: true,
    loadGeneration: 0,
    trainingStep: Number(sessionStorage.getItem("hapa-red-team-training-step") || 0),
    lastWatchReceipt: null
    ,permissions: new Set()
  };

  const el = (id) => document.getElementById(id);
  const esc = (value) => String(value == null ? "" : value).replace(/[&<>'"]/g, (char) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", "'": "&#39;", '"': "&quot;" }[char]));
  const attr = (value) => esc(value).replace(/`/g, "&#96;");
  const listFrom = (payload, key) => {
    if (Array.isArray(payload)) return payload;
    if (payload && Array.isArray(payload[key])) return payload[key];
    if (payload && Array.isArray(payload.items)) return payload.items;
    return [];
  };
  const first = (...values) => values.find((value) => value !== undefined && value !== null);
  const byId = (items, id) => (items || []).find((item) => String(item.id) === String(id));
  const nameFor = (items, id, fallback) => (byId(items, id) || {}).name || fallback || id || "Unknown";
  const grantForTarget = (target) => target && (byId(state.data.scopeGrants, target.scope_grant_id) || state.data.scopeGrants.find((grant) => grant.target_id === target.id));
  const avatarXp = (avatar) => Number(typeof avatar.xp === "object" ? avatar.xp.total : avatar.xp || 0);
  const avatarDisplayName = (avatar) => avatar && (HAPA_AVATAR_NAMES[avatar.id] || avatar.name) || "Unknown Avatar";
  const avatarNameFor = (id, fallback) => {
    const avatar = byId(state.data.avatars, id);
    return avatar ? avatarDisplayName(avatar) : fallback || id || "Unknown Avatar";
  };
  const fmtDate = (value) => {
    if (!value) return "Not recorded";
    const date = new Date(value);
    return Number.isNaN(date.valueOf()) ? String(value) : date.toLocaleString([], { month: "short", day: "numeric", hour: "numeric", minute: "2-digit" });
  };
  const fmtDuration = (value) => {
    const ms = Number(value || 0);
    return ms >= 1000 ? `${(ms / 1000).toFixed(1)}s` : `${ms}ms`;
  };
  const money = (value, currency) => `${Number(value || 0).toLocaleString()} ${currency || "HAPA"}`;
  const stateLabel = (value) => String(value || "unknown").replace(/_/g, " ");
  const shortHash = (value) => {
    const text = String(value || "not returned");
    return text.length > 24 ? `${text.slice(0, 12)}…${text.slice(-8)}` : text;
  };
  const SUCCESS_OPERATION_STATUSES = new Set(["completed", "success", "succeeded", "ok"]);
  const ERROR_OPERATION_STATUSES = new Set(["operational_error", "failed", "error"]);
  const WARNING_OPERATION_STATUSES = new Set(["cancelled", "partial", "partial_success", "completed_with_errors", "needs_review"]);
  const operationOutcome = (value) => {
    const status = String(value || "unknown").toLowerCase();
    if (SUCCESS_OPERATION_STATUSES.has(status)) return "success";
    if (ERROR_OPERATION_STATUSES.has(status)) return "error";
    if (WARNING_OPERATION_STATUSES.has(status)) return "warning";
    return "pending";
  };
  const intentFor = (value) => {
    const status = String(value || "").toLowerCase();
    if (["healthy", "completed", "resolved", "paid", "promoted", "ready", "passed"].includes(status)) return "success";
    if (["blocked", "failed", "error", "invalid"].some((term) => status.includes(term))) return "danger";
    if (["review", "proposed", "repair", "awaiting", "unavailable", "cancelled", "partial"].some((term) => status.includes(term))) return "warning";
    return "info";
  };
  const badge = (status, icon) => `<span class="hapa-badge" data-intent="${intentFor(status)}"><span aria-hidden="true">${esc(icon || "•")}</span>${esc(stateLabel(status).toUpperCase())}</span>`;

  async function getJSON(url) {
    const response = await fetch(url, { method: "GET", credentials: "same-origin", headers: { Accept: "application/json" } });
    if (!response.ok) throw new Error(`${response.status} ${response.statusText}`);
    return response.json();
  }

  async function postJSON(url, payload) {
    const response = await fetch(url, {
      method: "POST",
      credentials: "same-origin",
      headers: { Accept: "application/json", "Content-Type": "application/json" },
      body: JSON.stringify(payload)
    });
    const data = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(data.detail || data.message || data.error || `${response.status} ${response.statusText}`);
    return data;
  }

  function payloadMatchesRoute(key, payload) {
    if (!payload || typeof payload !== "object") return false;
    if (["overview", "smoke", "watchStatus", "bankStatus", "session"].includes(key)) return !Array.isArray(payload);
    const listKeys = {
      targets: "targets", scopeGrants: "scope_grants", cards: "attack_cards", runs: "runs",
      findings: "findings", avatars: "avatars", memories: "memories", xp: "xp_events",
      rewards: "reward_proposals", docs: "docs", cardOutbox: "items", events: "items"
    };
    if (Array.isArray(payload)) return true;
    if (Array.isArray(payload.items)) return true;
    if (Array.isArray(payload[listKeys[key]])) return true;
    if (key === "xp" && Array.isArray(payload.events)) return true;
    return ["telemetry", "readiness", "diagnostics", "watchPlans", "supervisor", "supervisorReceipts", "jobs", "candidates", "coverage", "sloResults", "alerts", "inbox", "cases", "today", "deliveries", "briefings", "trust", "memoryPreviews", "xpReconciliation", "rewardDossiers"].includes(key);
  }

  async function loadOne(key, url) {
    try {
      const value = await getJSON(url);
      if (!payloadMatchesRoute(key, value)) throw new Error("response shape did not match the route contract");
      return { key, ok: true, value };
    } catch (error) {
      return { key, ok: false, error: error.message };
    }
  }

  async function loadAll() {
    const generation = ++state.loadGeneration;
    state.loading = true;
    state.readOnlyDemo = true;
    setMutationAvailability(false);
    setGlobalState("loading");
    const keys = ["overview", "targets", "scopeGrants", "cards", "runs", "findings", "avatars", "memories", "xp", "rewards", "watchStatus", "cardOutbox", "bankStatus", "events", "docs", "smoke", "session"];
    const optionalKeys = ["telemetry", "readiness", "diagnostics", "watchPlans", "supervisor", "supervisorReceipts", "jobs", "candidates", "coverage", "sloResults", "alerts", "inbox", "cases", "today", "deliveries", "briefings", "trust", "memoryPreviews", "xpReconciliation", "rewardDossiers"];
    const [results, optionalResults] = await Promise.all([
      Promise.all(keys.map((key) => loadOne(key, API[key]))),
      Promise.all(optionalKeys.map((key) => loadOne(key, API[key])))
    ]);
    if (generation !== state.loadGeneration) return;
    state.failures = results.filter((result) => !result.ok).map((result) => ({ key: result.key, error: result.error }));
    state.optionalFailures = optionalResults.filter((result) => !result.ok).map((result) => ({ key: result.key, error: result.error }));
    state.readOnlyDemo = state.failures.length > 0;
    state.data = {};
    keys.forEach((key) => {
      const result = results.find((item) => item.key === key);
      state.data[key] = state.readOnlyDemo ? fixtures[key] : result.value;
    });
    optionalKeys.forEach((key) => {
      const result = optionalResults.find((item) => item.key === key);
      state.data[key] = result && result.ok ? result.value : null;
    });
    normalizeData();
    state.permissions = new Set(Array.isArray(state.data.session && state.data.session.permissions) ? state.data.session.permissions : []);
    state.loading = false;
    renderAll();
    setGlobalState(state.failures.length ? "demo" : "live");
    setMutationAvailability(!state.readOnlyDemo);
  }

  function normalizeData() {
    state.data.overview = state.data.overview && (state.data.overview.overview || state.data.overview.data || state.data.overview);
    state.data.targets = listFrom(state.data.targets, "targets");
    state.data.scopeGrants = listFrom(state.data.scopeGrants, "scope_grants");
    state.data.cards = listFrom(state.data.cards, "attack_cards");
    state.data.runs = listFrom(state.data.runs, "runs");
    state.data.findings = listFrom(state.data.findings, "findings");
    state.data.avatars = listFrom(state.data.avatars, "avatars");
    state.data.memories = listFrom(state.data.memories, "memories");
    state.data.xp = listFrom(state.data.xp, "xp_events").length ? listFrom(state.data.xp, "xp_events") : listFrom(state.data.xp, "events");
    state.data.rewards = listFrom(state.data.rewards, "reward_proposals");
    state.data.watchStatus = state.data.watchStatus && (state.data.watchStatus.watch || state.data.watchStatus);
    state.data.cardOutbox = listFrom(state.data.cardOutbox, "items");
    state.data.bankStatus = state.data.bankStatus || {};
    state.data.events = listFrom(state.data.events, "items");
    state.data.session = state.data.session || { permissions: [], write_authority: false };
    state.selectedRun = state.selectedRun && byId(state.data.runs, state.selectedRun.id) || state.data.runs[0] || null;
    state.selectedFinding = state.selectedFinding && byId(state.data.findings, state.selectedFinding.id) || state.data.findings[0] || null;
    state.selectedAvatar = state.selectedAvatar && byId(state.data.avatars, state.selectedAvatar.id) || state.data.avatars[0] || null;
    const deliveries = optionalItems("deliveries");
    state.selectedDelivery = state.selectedDelivery && deliveries.find((item) => String(item.delivery_id || item.id) === String(state.selectedDelivery.delivery_id || state.selectedDelivery.id)) || deliveries[0] || null;
  }

  function setGlobalState(kind) {
    const panel = el("global-state");
    const badgeEl = el("connection-badge");
    if (kind === "loading") {
      panel.hidden = false;
      panel.dataset.intent = "warning";
      panel.innerHTML = `<span class="spinner" aria-hidden="true"></span><div><strong>Opening the local Watchtower…</strong><span>Loading registered targets and defensive records.</span></div>`;
      badgeEl.dataset.intent = "warning";
      badgeEl.innerHTML = `<span aria-hidden="true">◌</span> CONNECTING`;
      return;
    }
    if (kind === "live") {
      panel.hidden = true;
      const writable = Boolean(state.data.session && state.data.session.write_authority);
      badgeEl.dataset.intent = writable ? "success" : "info";
      badgeEl.innerHTML = writable
        ? `<span aria-hidden="true">●</span> LOCAL OPERATOR SESSION`
        : `<span aria-hidden="true">◉</span> LOCAL SERVICE · READ ONLY`;
      return;
    }
    panel.hidden = false;
    panel.dataset.intent = "warning";
    panel.innerHTML = `<span aria-hidden="true">△</span><div><strong>Read-only demo snapshot in view.</strong><span>${state.failures.length} required data route${state.failures.length === 1 ? "" : "s"} failed. Every room now uses one coherent demo snapshot; all mutations and run prevention controls are disabled.</span></div><button class="hapa-btn" data-intent="ghost" id="retry-api">Retry all required routes</button>`;
    el("retry-api").addEventListener("click", loadAll);
    badgeEl.dataset.intent = "warning";
    badgeEl.innerHTML = `<span aria-hidden="true">△</span> DEMO DATA · OFFLINE`;
  }

  function setMutationAvailability(available) {
    if (available) {
      document.querySelectorAll("[data-mutation]").forEach((control) => { control.disabled = true; });
      const enable = (selector, permission) => document.querySelectorAll(selector).forEach((control) => { control.disabled = !state.permissions.has(permission); });
      enable("#run-safe-watch, #automation-run-once, #launch-mission", "watch.run");
      enable("#plan-save-paused, #plan-save-resumed, [data-plan-action], [data-supervisor-action]", "watch.manage");
      document.querySelectorAll("[data-inbox-action]").forEach((control) => {
        control.disabled = !state.permissions.has("inbox.manage") || control.dataset.writeSupported !== "true";
      });
      document.querySelectorAll("[data-delivery-action]").forEach((control) => {
        control.disabled = !state.permissions.has("delivery.manage") || control.dataset.writeSupported !== "true";
      });
      enable("#kill-button", "control.kill");
      document.querySelectorAll("[data-finding-action]").forEach((control) => {
        control.disabled = !state.permissions.has(control.dataset.findingAction === "reward" ? "reward.propose" : "evidence.write");
      });
      enable("[data-reward-approve]", "reward.approve");
      renderCardOptions();
      const overview = state.data.overview || {};
      setKillState(overview.watch_state === "killed" || overview.kill_state === true ? "engaged" : "ready");
      if (!state.permissions.has("control.kill")) el("kill-button").disabled = true;
      return;
    }
    document.querySelectorAll("[data-mutation]").forEach((control) => { control.disabled = true; });
    el("war-room").dataset.killState = "demo";
    el("kill-state-label").textContent = state.loading ? "Checking prevention state…" : "Demo mode · prevention unavailable";
    el("kill-button").innerHTML = `<span aria-hidden="true">◇</span><span>READ-ONLY DEMO</span>`;
    el("kill-button").disabled = true;
  }

  function blockDemoMutation() {
    if (!state.readOnlyDemo) return false;
    toast("Read-only demo", "A required route is unavailable, so the complete demo snapshot is locked against all mutations. Retry the required routes first.", "danger", true);
    return true;
  }

  function requirePermission(permission, label) {
    if (state.permissions.has(permission)) return true;
    toast("Operator session required", `${label} needs the scoped ${permission} permission. Reopen the launcher-provided one-time operator URL; merely opening the UI grants read access only.`, "warning", true);
    return false;
  }

  function renderAll() {
    renderOverview();
    renderInbox();
    renderTargets();
    renderRuns();
    renderMissionOptions();
    renderFindings();
    renderAutomation();
    renderTelemetry();
    renderAvatars();
    renderRewards();
    renderIntegrations();
    renderTraining();
    renderCards();
    renderDocs("start");
  }

  function optionalItems(key) {
    const value = state.data[key];
    if (!value) return [];
    if (Array.isArray(value)) return value;
    for (const name of ["items", key, "alerts", "inbox", "plans", "jobs", "candidates", "deliveries", "cases", "dossiers", "results", "slos"]) {
      if (Array.isArray(value[name])) return value[name];
    }
    return [];
  }

  function optionalFailure(key) {
    return state.optionalFailures.find((item) => item.key === key) || null;
  }

  function optionalStatus(key, itemCount) {
    const failure = optionalFailure(key);
    if (failure) return { state: "unavailable", title: "Contract unavailable", detail: `${failure.error}. No ${stateLabel(key)} truth is inferred.` };
    if (state.data[key] === null || state.data[key] === undefined) return { state: "unavailable", title: "Contract unavailable", detail: `The optional ${stateLabel(key)} route returned no usable contract.` };
    if (Number(itemCount || 0) === 0) return { state: "empty", title: "No records returned", detail: `The ${stateLabel(key)} route responded successfully with an empty collection.` };
    return { state: "ready", title: "Contract available", detail: `${Number(itemCount).toLocaleString()} record${Number(itemCount) === 1 ? "" : "s"} returned.` };
  }

  function surfaceState(key, itemCount, emptyDetail) {
    const status = optionalStatus(key, itemCount);
    const icon = status.state === "ready" ? "✓" : status.state === "empty" ? "○" : "!";
    const detail = status.state === "empty" && emptyDetail ? emptyDetail : status.detail;
    return `<div class="surface-state" data-state="${status.state}"><span aria-hidden="true">${icon}</span><div><strong>${esc(status.title)}</strong><p>${esc(detail)}</p></div>${status.state === "unavailable" ? `<button class="hapa-btn" type="button" data-retry-optional="${attr(key)}" data-intent="ghost">Retry</button>` : ""}</div>`;
  }

  function bindOptionalRetry(container) {
    if (!container) return;
    container.querySelectorAll("[data-retry-optional]").forEach((button) => button.addEventListener("click", loadAll));
  }

  function visibleActionItems() {
    const apiItems = optionalItems("inbox");
    if (state.data.inbox !== null) return apiItems.map((item) => ({
      ...item,
      id: item.id || item.item_id,
      kind: item.kind || item.source_kind || "action",
      detail: item.detail || item.summary,
      finding_id: item.finding_id || (["finding", "case"].includes(item.source_kind) ? item.source_id : null),
      source: item.source || "Action Inbox projection"
    }));
    const items = [];
    const watch = state.data.watchStatus || {};
    const cycle = watch.last_cycle;
    const cycleOutcome = operationOutcome(cycle && cycle.status);
    if (cycle && cycleOutcome !== "success") {
      items.push({ id: `watch-${cycle.id || "latest"}`, kind: "watch", priority: cycleOutcome === "error" ? "high" : "medium", title: "Latest safe watch needs review", detail: `The latest cycle is ${stateLabel(cycle.status)}. No complete-success claim is made.`, source_id: cycle.id, mutation_supported: false });
    }
    state.data.targets.filter((target) => target.status && target.status !== "healthy").forEach((target) => {
      items.push({ id: `target-${target.id}`, kind: "watch", priority: "medium", title: `${target.name} needs review`, detail: `Target state is ${stateLabel(target.status)}; open its latest visible Run Card before retrying.`, target_id: target.id, mutation_supported: false });
    });
    state.data.findings.filter((finding) => finding.status !== "resolved").forEach((finding) => {
      items.push({ id: `case-${finding.id}`, kind: "case", priority: ["critical", "high"].includes(String(finding.severity).toLowerCase()) ? "high" : "medium", title: finding.title, detail: `${stateLabel(finding.severity)} severity · ${stateLabel(finding.status)} · next action is recorded in the Case.`, finding_id: finding.id, mutation_supported: false });
    });
    if (state.data.cardOutbox.length) {
      const unacknowledged = state.data.cardOutbox.filter((item) => !item.acknowledgement_receipt && !item.receipt && !["acknowledged", "delivered"].includes(item.acknowledgement_state)).length;
      if (unacknowledged) items.push({ id: "delivery-card-outbox", kind: "delivery", priority: "low", title: `${unacknowledged} Card outbox record${unacknowledged === 1 ? "" : "s"} lack acknowledgement`, detail: "Local authoring is visible, but Overwind delivery is not claimed without a receipt.", mutation_supported: false });
    }
    const rank = { critical: 0, high: 1, medium: 2, low: 3 };
    return items.sort((a, b) => (rank[a.priority] ?? 4) - (rank[b.priority] ?? 4));
  }

  function renderTodayActions(items) {
    const target = el("today-action-list");
    if (!target) return;
    target.innerHTML = items.length ? items.slice(0, 3).map((item) => `<article class="brief-item" data-priority="${attr(item.priority || "medium")}"><span class="state-icon" aria-hidden="true">${item.kind === "case" ? "◇" : item.kind === "delivery" ? "⬢" : "⌁"}</span><div><strong>${esc(item.title)}</strong><small>${esc(item.detail || "Open the source record for the authoritative state.")}</small></div>${item.finding_id ? `<button class="hapa-btn" type="button" data-open-case="${attr(item.finding_id)}" data-intent="ghost">Open case</button>` : `<a class="hapa-btn" href="#${item.kind === "delivery" ? "integrations" : "automation"}" data-intent="ghost">Review</a>`}</article>`).join("") : `<div class="all-clear"><span aria-hidden="true">✓</span><div><strong>No visible action items</strong><p>The current returned records show no open case, reviewed target, failed watch cycle, or unacknowledged Card outbox item. This does not replace a historical alerting service.</p></div></div>`;
    bindCaseLinks(target);
  }

  function renderInbox() {
    const items = visibleActionItems();
    renderTodayActions(items);
    const filter = el("inbox-filter") ? el("inbox-filter").value : "all";
    const visible = filter === "all" ? items : filter === "critical" ? items.filter((item) => ["critical", "high"].includes(item.priority)) : items.filter((item) => item.kind === filter);
    el("inbox-count").innerHTML = `<span aria-hidden="true">▣</span> ${items.length} ITEM${items.length === 1 ? "" : "S"}`;
    const inboxState = optionalStatus("inbox", optionalItems("inbox").length);
    const inboxContract = el("inbox-contract-state");
    inboxContract.dataset.intent = inboxState.state === "ready" ? "success" : inboxState.state === "empty" ? "info" : "warning";
    inboxContract.innerHTML = `<span class="truth-icon" aria-hidden="true">${inboxState.state === "ready" ? "✓" : inboxState.state === "empty" ? "○" : "!"}</span><div><strong>${inboxState.state === "ready" ? "Receipt-backed Action Inbox available." : inboxState.state === "empty" ? "Action Inbox is available and empty." : "Action Inbox write contract unavailable."}</strong><p>${inboxState.state === "ready" ? `${optionalItems("inbox").length} source-linked item(s) returned. Mutations still require item capability, inbox.manage permission, and an immutable action receipt.` : inboxState.state === "empty" ? "No active Inbox items were returned. This does not mean monitoring or delivery is healthy." : "This room is showing a clearly labelled fallback derived from visible local records. Acknowledge, Assign, and Snooze remain unavailable."}</p></div>${inboxState.state === "unavailable" ? `<button class="hapa-btn" type="button" data-retry-optional="inbox" data-intent="ghost">Retry</button>` : ""}`;
    bindOptionalRetry(inboxContract);
    const ownerOptions = (item) => state.data.avatars.map((avatar) => `<option value="${attr(avatar.id)}" ${String(item.owner_id || "") === String(avatar.id) ? "selected" : ""}>${esc(avatarDisplayName(avatar))}</option>`).join("");
    el("inbox-list").innerHTML = visible.length ? visible.map((item) => {
      const id = item.id || item.item_id || "";
      const canWrite = item.mutation_supported === true && state.permissions.has("inbox.manage") && !state.readOnlyDemo;
      const actionDisabled = canWrite ? "" : "disabled aria-disabled=\"true\"";
      return `<article class="inbox-item" data-priority="${attr(item.priority || "medium")}" data-item-state="${attr(item.state || "open")}"><div class="inbox-copy"><span class="record-kicker">${esc((item.kind || "action").toUpperCase())} · ${esc((item.priority || "medium").toUpperCase())} · ${esc(stateLabel(item.state || "open"))}</span><h2>${esc(item.title)}</h2><p>${esc(item.detail || item.summary || "Open the source record for the authoritative state.")}</p><div class="inbox-facts"><span>Next: ${esc(item.next_action || "Review source")}</span><span>Owner: ${esc(avatarNameFor(item.owner_id, item.owner_id || "unassigned"))}</span><span>Seen: ${esc(item.occurrence_count || 1)}×</span><span>Due: ${esc(item.due_at ? fmtDate(item.due_at) : "not set")}</span></div><small>Source: ${esc(item.source_kind || item.source || "derived visible records")} · ${esc(item.source_id || id || "no source id")} · Source receipt ${esc(item.source_event_id || "not returned")}</small></div><div class="inbox-actions">${item.finding_id ? `<button class="hapa-btn" type="button" data-open-case="${attr(item.finding_id)}" data-intent="primary">Open case</button>` : `<a class="hapa-btn" href="#${item.kind === "delivery" ? "integrations" : "automation"}" data-intent="primary">Open source</a>`}<label class="inline-owner"><span>Assign to</span><select class="hapa-select" data-inbox-owner="${attr(id)}" ${canWrite ? "" : "disabled"}>${ownerOptions(item)}</select></label><button class="hapa-btn" type="button" data-mutation data-inbox-action="acknowledge" data-item-id="${attr(id)}" data-write-supported="${canWrite}" ${actionDisabled}>Acknowledge</button><button class="hapa-btn" type="button" data-mutation data-inbox-action="assign" data-item-id="${attr(id)}" data-write-supported="${canWrite}" ${actionDisabled}>Assign</button><button class="hapa-btn" type="button" data-mutation data-inbox-action="snooze" data-item-id="${attr(id)}" data-write-supported="${canWrite}" ${actionDisabled}>Snooze 1 hour</button><span class="receipt-gate">${item.mutation_supported ? state.permissions.has("inbox.manage") ? `Receipt required · last ${esc(item.last_action_receipt_id || "none")}` : "Operator permission unavailable" : "Write contract unavailable"}</span></div></article>`;
    }).join("") : empty("No items in this view", state.data.inbox === null ? "The Action Inbox contract is unavailable; fallback records may be filtered out." : "The Action Inbox returned no matching records. Change the filter or refresh data.");
    bindCaseLinks(el("inbox-list"));
    el("inbox-list").querySelectorAll("[data-inbox-action]").forEach((button) => button.addEventListener("click", () => performInboxAction(button)));
  }

  function bindCaseLinks(container) {
    container.querySelectorAll("[data-open-case]").forEach((button) => button.addEventListener("click", () => {
      state.selectedFinding = byId(state.data.findings, button.dataset.openCase) || state.selectedFinding;
      location.hash = "#findings";
      renderFindings();
      window.setTimeout(() => revealInspector(el("finding-inspector")), 0);
    }));
  }

  async function performInboxAction(button) {
    const item = visibleActionItems().find((candidate) => String(candidate.id) === String(button.dataset.itemId));
    if (!item || !item.mutation_supported) {
      toast("Workflow action unavailable", "No backend write capability was advertised, so no acknowledgement, assignment, or snooze was recorded.", "warning", true);
      return;
    }
    if (!requirePermission("inbox.manage", "Action Inbox updates")) return;
    const action = button.dataset.inboxAction;
    const owner = button.closest(".inbox-item") && button.closest(".inbox-item").querySelector("[data-inbox-owner]");
    const payload = action === "assign"
      ? { action, owner_id: owner && owner.value }
      : action === "snooze"
        ? { action, until: new Date(Date.now() + 60 * 60 * 1000).toISOString() }
        : { action: "acknowledge" };
    if (action === "assign" && !payload.owner_id) {
      toast("Choose an owner", "Assignment was not sent because no Hapa Avatar owner was selected.", "warning", true);
      return;
    }
    button.disabled = true;
    button.dataset.state = "channeling";
    try {
      const result = await postJSON(`${API.inbox}/${encodeURIComponent(item.id)}/actions`, payload);
      const receipt = result.action_receipt && result.action_receipt.receipt_id || result.receipt || result.receipt_id || result.event_id;
      if (!receipt) throw new Error("the service returned no persistence receipt");
      toast(`${stateLabel(action)} recorded`, `Receipt ${receipt} confirms the workflow update.`, "success");
      await loadAll();
    } catch (error) {
      toast("Workflow action not recorded", `${error.message}. The Inbox item remains unchanged.`, "danger", true);
      button.disabled = false;
      delete button.dataset.state;
    }
  }

  function renderOverview() {
    const o = state.data.overview || {};
    const runs = state.data.runs || [];
    const findings = state.data.findings || [];
    const xp = state.data.xp || [];
    const targetHealthy = state.data.targets.filter((item) => item.status === "healthy").length;
    const targetReview = state.data.targets.filter((item) => item.status !== "healthy").length;
    const completedRuns = runs.filter((run) => operationOutcome(run.status) === "success");
    const safeRuns = state.readOnlyDemo ? first(o.safe_runs, o.run_count, completedRuns.length, 0) : completedRuns.length;
    const lastCompletedRun = completedRuns[0];
    const open = first(o.open_findings, findings.filter((item) => item.status !== "resolved").length, 0);
    el("header-safe-runs").textContent = safeRuns;
    el("header-open-findings").textContent = open;
    el("posture-healthy").textContent = first(o.healthy_targets, targetHealthy, 0);
    el("posture-review").textContent = first(o.review_targets, targetReview, 0);
    el("posture-last-run").textContent = lastCompletedRun ? fmtDate(lastCompletedRun.completed_at || lastCompletedRun.started_at) : "none";
    el("metric-runs").textContent = safeRuns;
    el("metric-findings").textContent = first(o.verified_findings, findings.filter((item) => ["verified", "repairing", "resolved"].includes(item.status)).length, 0);
    el("metric-repairs").textContent = first(o.validated_repairs, findings.filter((item) => item.status === "resolved").length, 0);
    el("metric-xp").textContent = first(o.avatar_xp, xp.reduce((sum, item) => sum + Number(item.amount || 0), 0), 0);
    renderWatchPosture(o, runs);
    renderTodayProjection();
    const overviewIsLive = !state.readOnlyDemo;
    if (overviewIsLive && (o.watch_state || o.kill_state !== undefined)) {
      const killed = o.watch_state === "killed" || o.kill_state === true;
      if (killed) localStorage.setItem("hapa-red-team-kill-state", "engaged");
      else localStorage.removeItem("hapa-red-team-kill-state");
      setKillState(killed ? "engaged" : "ready");
    }
  }

  function renderWatchPosture(overview, runs) {
    const band = document.querySelector(".posture-band");
    const orb = document.querySelector(".posture-orb");
    const cycle = overview.last_watch_cycle || overview.watch_cycle || overview.watch && overview.watch.last_cycle;
    const cycleStatus = String(cycle && cycle.status || "").toLowerCase();
    const linkedRuns = cycle && Array.isArray(cycle.runs) ? cycle.runs.map((id) => byId(runs, id)).filter(Boolean) : [];
    const linkedOperationalErrors = linkedRuns.filter((run) => operationOutcome(run.status) === "error");
    const skippedCount = cycle && Array.isArray(cycle.skipped) ? cycle.skipped.length : 0;
    const isCycleError = ERROR_OPERATION_STATUSES.has(cycleStatus);
    const isCyclePartial = WARNING_OPERATION_STATUSES.has(cycleStatus) || skippedCount > 0 || linkedOperationalErrors.length > 0;
    band.removeAttribute("data-intent");
    if (isCycleError) {
      band.dataset.intent = "danger";
      orb.dataset.state = "error";
      el("posture-title").textContent = "Manual watch hit an operational error";
      el("posture-detail").textContent = "No completed watch is claimed. Review local availability and retry the same bounded watch when safe.";
      return;
    }
    if (["cancelled", "killed"].includes(cycleStatus) || overview.watch_state === "killed") {
      band.dataset.intent = "warning";
      orb.dataset.state = "cancelled";
      el("posture-title").textContent = "Manual watch is prevented or cancelled";
      el("posture-detail").textContent = "No completed watch is claimed while run prevention is engaged.";
      return;
    }
    if (isCyclePartial) {
      band.dataset.intent = "warning";
      orb.dataset.state = "warning";
      el("posture-title").textContent = "Manual watch completed only partially";
      el("posture-detail").textContent = `${linkedOperationalErrors.length} operational error${linkedOperationalErrors.length === 1 ? "" : "s"} and ${skippedCount} skipped check${skippedCount === 1 ? "" : "s"} are recorded. No full-cycle success is claimed.`;
      return;
    }
    if (cycleStatus && operationOutcome(cycleStatus) === "success") {
      orb.dataset.state = "completed";
      el("posture-title").textContent = "Last manual watch completed";
      el("posture-detail").textContent = `${Array.isArray(cycle.runs) ? cycle.runs.length : 0} bounded run${cycle.runs && cycle.runs.length === 1 ? "" : "s"} completed with no skipped checks recorded.`;
      return;
    }
    orb.dataset.state = "ready";
    el("posture-title").textContent = "Ready for a manual local watch";
    el("posture-detail").textContent = "No background watcher is claimed. Runs begin only through an explicit Mission or watch-once command.";
  }

  function renderTodayProjection() {
    const host = el("today-command-summary");
    const today = state.data.today && (state.data.today.today || state.data.today.snapshot || state.data.today);
    if (!today) {
      el("today-command-state").textContent = "SNAPSHOT FALLBACK · SOURCE UNKNOWN";
      host.innerHTML = `${surfaceState("today", 0, "The Command Center responded with no records.")}<div class="command-facts"><article><span>Freshness</span><strong>Unknown</strong><small>The Today source did not respond.</small></article><article><span>Changes</span><strong>${visibleActionItems().length}</strong><small>Derived from visible records only.</small></article><article><span>Coverage gaps</span><strong>Unknown</strong><small>No verified matrix projection.</small></article><article><span>SLO state</span><strong>Unknown</strong><small>No objective projection.</small></article></div>`;
      bindOptionalRetry(host);
      return;
    }
    const missing = Array.isArray(today.missing_sources) ? today.missing_sources : [];
    const freshness = today.freshness && today.freshness.state || "unknown";
    const changes = today.changes || {};
    const nextWatch = today.next_watch || {};
    const slo = today.slo || {};
    const heartbeat = today.heartbeat || {};
    const sourceDrill = today.source_drill || {};
    const verifiedSources = ["telemetry", "coverage", "slo"].filter((key) => sourceDrill[key] && sourceDrill[key].status === "verified");
    const truthState = missing.length || freshness === "unknown" || ["unknown", "stale"].includes(today.state) ? "unknown" : today.state || "unknown";
    el("today-command-state").textContent = `${stateLabel(truthState).toUpperCase()} · ${verifiedSources.length}/3 SOURCE CHAINS`;
    host.innerHTML = `<div class="command-facts">
      <article data-state="${attr(freshness)}"><span>Telemetry freshness</span><strong>${esc(stateLabel(freshness))}</strong><small>${esc(today.freshness && today.freshness.reason || "Reason not returned")}</small></article>
      <article><span>Changes since ${esc(changes.window_source || "declared window")}</span><strong>${esc(first(changes.event_count, "unknown"))}</strong><small>${esc(changes.since ? `Since ${fmtDate(changes.since)}` : "Window start not returned")}</small></article>
      <article><span>Next watch</span><strong>${esc(nextWatch.plan_id || stateLabel(nextWatch.state || "unknown"))}</strong><small>${esc(nextWatch.next_due_at ? fmtDate(nextWatch.next_due_at) : "No due time returned")}</small></article>
      <article><span>Coverage gaps</span><strong>${esc(first(today.coverage_gaps, "unknown"))}</strong><small>Stale plus never-observed approved pairs.</small></article>
      <article><span>SLOs</span><strong>${esc(first(slo.breached, "unknown"))} breached</strong><small>${esc(first(slo.unknown, "unknown"))} unknown.</small></article>
      <article data-state="${attr(heartbeat.state || "unknown")}"><span>Heartbeat</span><strong>${esc(stateLabel(heartbeat.state || "unknown"))}</strong><small>${esc(heartbeat.observed_at ? fmtDate(heartbeat.observed_at) : "No timestamp returned")}</small></article>
    </div><p class="truth-foot">Source truth: ${verifiedSources.length}/3 verified · Missing: ${esc(missing.length ? missing.join(", ") : "none declared")} · Generated in ${esc(first(today.generated_in_ms, "unknown"))} ms. Clear posture is never inferred when a source or receipt is missing.</p>`;
  }

  function renderTargets() {
    const targets = state.data.targets;
    el("target-count").textContent = `${targets.length} TARGET${targets.length === 1 ? "" : "S"}`;
    el("target-list").innerHTML = targets.length ? targets.map((target) => `
      <article class="target-row">
        <span class="target-sigil" aria-hidden="true">${target.kind === "fixture" ? "◇" : "⬡"}</span>
        <div><strong>${esc(target.name)}</strong><small>${esc(target.url || target.endpoint || "local fixture")} · ${esc(target.last_seen || "not yet observed")}</small></div>
        ${badge(target.status || "registered", target.status === "healthy" ? "✓" : "!")}
      </article>`).join("") : empty("No registered targets", "Register a loopback target before composing a mission.");
  }

  const grantTargetIds = (grant) => Array.isArray(grant.target_ids) ? grant.target_ids.map(String) : grant.target_id ? [String(grant.target_id)] : [];

  function renderPlanScopeOptions(preferred) {
    const targetId = el("plan-target").value;
    const grants = state.data.scopeGrants.filter((grant) => grantTargetIds(grant).includes(String(targetId)));
    el("plan-scope").innerHTML = grants.map((grant) => `<option value="${attr(grant.id || grant.grant_id)}">${esc(grant.name || grant.id || grant.grant_id)} · ${esc(stateLabel(grant.status || "active"))}</option>`).join("");
    if (preferred && grants.some((grant) => String(grant.id || grant.grant_id) === String(preferred))) el("plan-scope").value = preferred;
  }

  function renderAutomation() {
    const watch = state.data.watchStatus || {};
    const supervisor = state.data.supervisor || watch.supervisor || {};
    const persistent = watch.persistent_service || supervisor.persistent_service || {};
    const watchOnceAvailable = watch.watch_once_available !== false;
    const foregroundRunning = supervisor.foreground_supervisor_running === true || watch.foreground_supervisor_running === true;
    const backgroundRunning = supervisor.background_scheduler_running === true || watch.background_scheduler_running === true;
    const serviceInstalled = persistent.installed === true || watch.background_process_installed === true;
    const serviceEnabled = persistent.desired_enabled === true;
    const effective = supervisor.effective_state || "unknown";
    const killed = watch.status === "killed" || (state.data.overview || {}).watch_state === "killed";
    const lastCycle = watch.last_cycle;
    const plans = optionalItems("watchPlans");
    const jobs = optionalItems("jobs");
    const optionalWatchPlansAvailable = state.data.watchPlans !== null;
    el("automation-status").dataset.intent = killed ? "warning" : backgroundRunning || foregroundRunning ? "success" : serviceEnabled ? "warning" : "info";
    const watchHeading = killed ? "Run prevention is engaged" : backgroundRunning ? "Persistent Watchtower heartbeat is current" : foregroundRunning ? "Foreground supervisor heartbeat is current" : serviceEnabled ? "Persistent service is enabled but no fresh leader is visible" : "Watch Plans are ready for an explicit supervisor";
    const backgroundLabel = backgroundRunning ? "running" : serviceEnabled ? "enabled · waiting" : serviceInstalled ? "installed · disabled" : "not installed";
    el("automation-status").innerHTML = `<div class="status-orb" data-state="${killed ? "blocked" : backgroundRunning || foregroundRunning ? "active" : serviceEnabled ? "warning" : "idle"}" aria-hidden="true"></div><div><span class="record-kicker">AUTHORITATIVE WATCH STATUS</span><h2>${watchHeading}</h2><p>No hidden daemon is ever installed. The optional per-user service requires explicit CLI consent; this API and UI cannot install or enable it. ${plans.length} persisted Plan${plans.length === 1 ? " is" : "s are"} visible and ${jobs.length} job record${jobs.length === 1 ? " is" : "s are"} returned.</p></div><dl class="status-facts"><div><dt>Watch once</dt><dd>${watchOnceAvailable ? "available" : "unavailable"}</dd></div><div><dt>Foreground</dt><dd>${foregroundRunning && !backgroundRunning ? "heartbeating" : stateLabel(effective)}</dd></div><div><dt>Persistent</dt><dd>${backgroundLabel}</dd></div><div><dt>Last cycle</dt><dd>${lastCycle ? `${stateLabel(lastCycle.status)} · ${fmtDate(lastCycle.completed_at)}` : "none returned"}</dd></div></dl>`;
    const canRun = !state.readOnlyDemo && !killed && watchOnceAvailable && state.permissions.has("watch.run");
    el("run-safe-watch").disabled = !canRun;
    el("automation-run-once").disabled = !canRun;
    el("plan-contract-state").textContent = optionalWatchPlansAvailable ? `${plans.length} PLAN${plans.length === 1 ? "" : "S"} · RECEIPT-BACKED` : "CONTRACT UNAVAILABLE";
    el("plan-fields").disabled = !optionalWatchPlansAvailable;
    const selectedTarget = el("plan-target").value;
    el("plan-target").innerHTML = state.data.targets.map((target) => `<option value="${attr(target.id)}">${esc(target.name)}</option>`).join("");
    if (selectedTarget && byId(state.data.targets, selectedTarget)) el("plan-target").value = selectedTarget;
    const selectedCard = el("plan-card").value;
    const safeCards = state.data.cards.filter((card) => card.continuous_safe === true && card.mode === "observation");
    el("plan-card").innerHTML = safeCards.map((card) => `<option value="${attr(card.id)}">${esc(card.name)}</option>`).join("");
    if (selectedCard && byId(safeCards, selectedCard)) el("plan-card").value = selectedCard;
    renderPlanScopeOptions(el("plan-scope").value);
    el("watch-plan-list").innerHTML = plans.length ? plans.map((plan) => `<article class="coverage-row"><span class="target-sigil" aria-hidden="true">⟳</span><div><strong>${esc(plan.id || plan.plan_id)}</strong><small>${esc(nameFor(state.data.targets, plan.target_id, plan.target_id))} · ${esc(nameFor(state.data.cards, plan.card_id, plan.card_id))}</small><small>${Number(plan.interval_seconds || 0).toLocaleString()}s cadence · ${esc(stateLabel(plan.status || (plan.enabled ? "enabled" : "paused")))} · receipt ${esc(plan.latest_receipt_id || "not returned")}</small></div><div class="mini-actions"><button class="hapa-btn" type="button" data-plan-edit="${attr(plan.id || plan.plan_id)}">Edit</button><button class="hapa-btn" type="button" data-plan-action="${plan.enabled ? "pause" : "resume"}" data-plan-id="${attr(plan.id || plan.plan_id)}" data-mutation>${plan.enabled ? "Pause" : "Resume"}</button><button class="hapa-btn" type="button" data-plan-action="drain" data-plan-id="${attr(plan.id || plan.plan_id)}" data-mutation>Drain</button><button class="hapa-btn" type="button" data-plan-action="stop" data-plan-id="${attr(plan.id || plan.plan_id)}" data-mutation>Stop</button></div></article>`).join("") : empty("No Watch Plans yet", "Choose one exact target, safe Card, and Scope Grant; new Plans remain paused unless you explicitly resume them.");
    el("watch-plan-list").querySelectorAll("[data-plan-edit]").forEach((button) => button.addEventListener("click", () => editWatchPlan(button.dataset.planEdit)));
    el("watch-plan-list").querySelectorAll("[data-plan-action]").forEach((button) => button.addEventListener("click", () => controlWatchPlan(button.dataset.planId, button.dataset.planAction)));
    el("automation-target-count").textContent = `${state.data.targets.length} TARGET${state.data.targets.length === 1 ? "" : "S"}`;
    const planByTarget = new Map(plans.map((plan) => [String(plan.target_id), plan]));
    el("automation-targets").innerHTML = state.data.targets.length ? state.data.targets.map((target) => {
      const plan = planByTarget.get(String(target.id));
      const latest = state.data.runs.find((run) => String(run.target_id) === String(target.id));
      return `<article class="coverage-row"><span class="target-sigil" aria-hidden="true">${target.kind === "training_fixture" || target.kind === "fixture" ? "◇" : "⬡"}</span><div><strong>${esc(target.name)}</strong><small>${plan ? `Plan ${plan.id || "returned"} · ${stateLabel(plan.status || "unknown")}` : "No persisted Watch Plan returned"}</small><small>Last visible run: ${latest ? `${fmtDate(latest.completed_at || latest.started_at)} · ${stateLabel(latest.status)}` : "none"}</small></div>${badge(plan ? plan.status || "plan returned" : "unscheduled", plan ? "⟳" : "○")}</article>`;
    }).join("") : empty("No registered targets", "Register a bounded loopback target before planning coverage.");
    el("supervisor-state").textContent = stateLabel(effective).toUpperCase();
    const receipts = optionalItems("supervisorReceipts").length ? optionalItems("supervisorReceipts") : Array.isArray(supervisor.receipts) ? supervisor.receipts : [];
    el("supervisor-receipts").innerHTML = receipts.length ? receipts.slice(0, 8).map((receipt) => `<article class="coverage-row"><span class="target-sigil" aria-hidden="true">▱</span><div><strong>${esc(stateLabel(receipt.action || "receipt"))} · ${esc(stateLabel(receipt.status || "recorded"))}</strong><small>${esc(fmtDate(receipt.observed_at))} · ${esc(receipt.receipt_id || "no receipt id")}</small></div></article>`).join("") : empty("No supervisor receipts", "Start, drain, stop, and heartbeat actions appear here only after the service returns an immutable receipt.");
  }

  function renderTelemetry() {
    const runs = state.data.runs;
    const findings = state.data.findings;
    const telemetry = state.data.telemetry || {};
    const successful = runs.filter((run) => operationOutcome(run.status) === "success").length;
    const errors = runs.filter((run) => operationOutcome(run.status) === "error").length;
    const partial = runs.filter((run) => operationOutcome(run.status) === "warning").length;
    const resolved = findings.filter((finding) => finding.status === "resolved").length;
    const xpTotal = state.data.xp.reduce((sum, event) => sum + Number(event.amount || event.delta || 0), 0);
    const telemetryFreshness = telemetry.freshness && telemetry.freshness.state || "unknown";
    const telemetryCustom = telemetry.metrics && telemetry.metrics.custom || {};
    const snapshotMetrics = [
      ["Visible runs", runs.length, "Ledger rows currently returned", "protocol"],
      ["Completed", successful, "Explicit completed/success outcomes", "skill"],
      ["Operational errors", errors, "Never counted as findings or success", "danger"],
      ["Telemetry freshness", telemetryFreshness, telemetry.freshness ? telemetry.freshness.reason : "Optional telemetry unavailable", telemetryFreshness === "fresh" ? "skill" : "resource"],
      ["Active alerts", first(telemetryCustom.active_alerts, "unknown"), state.data.telemetry ? "Telemetry projection" : "No historical projection", "danger"],
      ["Receipt XP", xpTotal, `${resolved} resolved case(s) · ${partial} partial/review run(s)`, "avatar"]
    ];
    el("telemetry-summary").innerHTML = snapshotMetrics.map((metric) => `<article class="metric hapa-panel"><span class="metric-icon ${metric[3]}" aria-hidden="true">⌁</span><span class="eyebrow">${esc(metric[0])}</span><strong>${esc(metric[1])}</strong><small>${esc(metric[2])}</small></article>`).join("");
    renderCoverageCenter();
    renderMonitoringCenter();
  }

  function windowLabel(seconds) {
    return ({ 3600: "1h", 86400: "24h", 604800: "7d", 2592000: "30d" })[Number(seconds)] || `${Number(seconds).toLocaleString()}s`;
  }

  function humanDuration(seconds) {
    const value = Number(seconds);
    if (!Number.isFinite(value)) return "unknown";
    if (value < 60) return `${Math.round(value)}s`;
    if (value < 3600) return `${Math.round(value / 60)}m`;
    if (value < 86400) return `${(value / 3600).toFixed(value < 7200 ? 1 : 0)}h`;
    return `${(value / 86400).toFixed(value < 172800 ? 1 : 0)}d`;
  }

  function renderCoverageCenter() {
    const payload = state.data.coverage || {};
    const matrixItems = optionalItems("coverage");
    const status = optionalStatus("coverage", matrixItems.length);
    const contract = el("coverage-contract-state");
    contract.innerHTML = surfaceState("coverage", matrixItems.length, "The coverage contract responded with no approved target-and-continuous-safe-Card expectations. No work or authorization is inferred.");
    bindOptionalRetry(contract);
    const counts = payload.counts || {
      fresh: matrixItems.filter((item) => item.freshness === "fresh").length,
      stale: matrixItems.filter((item) => item.freshness === "stale").length,
      never: matrixItems.filter((item) => item.freshness === "never").length
    };
    const unknown = status.state === "unavailable" ? "—" : Math.max(0, matrixItems.length - Number(counts.fresh || 0) - Number(counts.stale || 0) - Number(counts.never || 0));
    el("coverage-readouts").innerHTML = [
      ["Fresh", status.state === "unavailable" ? "—" : counts.fresh || 0, "success"],
      ["Stale", status.state === "unavailable" ? "—" : counts.stale || 0, "warning"],
      ["Never observed", status.state === "unavailable" ? "—" : counts.never || 0, "danger"],
      ["Unknown", unknown, "warning"]
    ].map((item) => `<article class="hapa-readout" data-intent="${item[2]}"><b>${esc(item[1])}</b><span>${esc(item[0])}</span></article>`).join("");
    const selectedWindow = Number(state.coverageWindow);
    el("coverage-window-heading").textContent = `${windowLabel(selectedWindow)} window`;
    document.querySelectorAll("[data-coverage-window]").forEach((button) => {
      const selected = Number(button.dataset.coverageWindow) === selectedWindow;
      button.setAttribute("aria-checked", String(selected));
      button.tabIndex = selected ? 0 : -1;
    });
    if (matrixItems.length) {
      el("coverage-table").innerHTML = matrixItems.map((item) => {
        const range = Array.isArray(item.ranges) ? item.ranges.find((entry) => Number(entry.window_seconds) === selectedWindow) : null;
        const target = nameFor(state.data.targets, item.target_id, item.target_id);
        const card = nameFor(state.data.cards, item.card_id, item.card_id);
        const freshness = item.freshness || "unknown";
        const blind = item.blind_spot_seconds === null || item.blind_spot_seconds === undefined ? freshness === "never" ? "Never observed" : "Unknown" : humanDuration(item.blind_spot_seconds);
        const rangeTruth = range ? `${stateLabel(range.status)} · ${range.successes}/${range.expected_slots} slots · ${range.blind_slots} blind` : "Window sample unavailable";
        return `<tr data-state="${attr(freshness)}"><td><strong>${esc(target)}</strong><small>${esc(card)} · continuous-safe ${item.continuous_safe === true ? "verified" : "not confirmed"}</small></td><td>${badge(freshness, freshness === "fresh" ? "✓" : freshness === "never" ? "○" : "!")}</td><td>${esc(item.last_success_at ? fmtDate(item.last_success_at) : "Not recorded")}</td><td>${esc(blind)}</td><td>${esc(rangeTruth)}</td><td>${esc(avatarNameFor(item.owner_id, item.owner_id || "unassigned"))}<small>${esc(item.criticality || "unknown")} · policy ${esc(shortHash(item.policy_digest))}</small></td></tr>`;
      }).join("");
    } else if (status.state === "unavailable") {
      el("coverage-table").innerHTML = `<tr><td colspan="6"><strong>Coverage contract unavailable.</strong> Latest-run rows are intentionally not treated as a target × Card freshness matrix.</td></tr>`;
    } else {
      el("coverage-table").innerHTML = `<tr><td colspan="6">No approved target-and-continuous-safe-Card expectations were returned. Coverage is empty, not healthy.</td></tr>`;
    }

    const directCandidates = optionalItems("candidates");
    const directCandidatesAvailable = state.data.candidates !== null;
    const embeddedCandidatesAvailable = Array.isArray(payload.candidates);
    const candidateFallback = !directCandidatesAvailable && embeddedCandidatesAvailable;
    const candidates = directCandidatesAvailable ? directCandidates : embeddedCandidatesAvailable ? payload.candidates : [];
    const candidatesAvailable = directCandidatesAvailable || embeddedCandidatesAvailable;
    el("candidate-count").textContent = candidatesAvailable ? `${candidates.length} CANDIDATE${candidates.length === 1 ? "" : "S"}${candidateFallback ? " · COVERAGE FALLBACK" : ""}` : "CONTRACT UNAVAILABLE";
    const candidateNotice = candidateFallback ? `<div class="surface-state" data-state="unavailable"><span aria-hidden="true">!</span><div><strong>Candidate route unavailable · coverage fallback in use</strong><p>These candidates came from the Coverage projection. Retry the dedicated inventory without discarding this labelled fallback.</p></div><button class="hapa-btn" type="button" data-retry-optional="candidates" data-intent="ghost">Retry</button></div>` : "";
    const candidateRows = candidates.length ? candidates.map((item) => {
      const review = item.review_required === true;
      const draftCurrent = item.draft_matches_current_fingerprint === true;
      return `<article class="coverage-row" data-state="${review ? "warning" : attr(item.state || "unknown")}"><span class="target-sigil" aria-hidden="true">${review ? "!" : "◇"}</span><div><strong>${esc(item.display_name || item.name || item.node_id || "Candidate")}</strong><small>${esc(item.endpoint || "Endpoint not returned")} · ${esc(item.owner_id || "owner unknown")} · ${esc(item.criticality || "criticality unknown")}</small><small>Discovery state ${esc(stateLabel(item.state))} · ${review ? "drift review required" : draftCurrent ? "scope draft matches observed fingerprint" : "draft currency unverified"} · authority created: no</small></div>${badge(review ? "review required" : item.state || "unknown", review ? "!" : "○")}</article>`;
    }).join("") : candidatesAvailable ? empty("No discovery candidates", `${candidateFallback ? "The Coverage fallback" : "The candidate route"} returned an empty inventory. Discovery absence is not a coverage claim.`) : surfaceState("candidates", 0);
    el("candidate-list").innerHTML = candidateNotice + candidateRows;
    bindOptionalRetry(el("candidate-list"));

    const plan = payload.plan || payload.prioritized_schedule || (Array.isArray(payload.planned) ? payload : null);
    if (!plan) {
      el("coverage-plan").innerHTML = status.state === "unavailable" ? surfaceState("coverage", 0) : empty("No advisory plan returned", "The coverage matrix is readable, but no budgeted recommendation was included. No work has been queued.");
      bindOptionalRetry(el("coverage-plan"));
      return;
    }
    const planned = Array.isArray(plan.planned) ? plan.planned : [];
    const reviews = Array.isArray(plan.review_items) ? plan.review_items : [];
    const deferred = Array.isArray(plan.deferred) ? plan.deferred : [];
    const budget = plan.budget || {};
    const used = budget.used || {};
    const limit = budget.limit || {};
    const rows = planned.slice(0, 5).map((item) => `<article class="coverage-row"><span class="target-sigil" aria-hidden="true">◇</span><div><strong>${esc(nameFor(state.data.targets, item.target_id, item.target_id))} × ${esc(nameFor(state.data.cards, item.card_id, item.card_id))}</strong><small>${esc(stateLabel(item.freshness))} · ${esc(item.criticality || "unknown")} · advisory rank ${esc(item.score)}</small><small>Eligible for a separately authorized Watch Plan. Nothing was queued.</small></div>${badge("recommended", "○")}</article>`);
    rows.push(...reviews.slice(0, 3).map((item) => `<article class="coverage-row" data-state="warning"><span class="target-sigil" aria-hidden="true">!</span><div><strong>${esc(nameFor(state.data.targets, item.target_id, item.target_id))} requires review</strong><small>${esc(stateLabel(item.reason))} · changed discovery cannot become work</small></div>${badge("review required", "!")}</article>`));
    el("coverage-plan").innerHTML = `<div class="planner-truth"><strong>${planned.length} recommended · ${reviews.length} review · ${deferred.length} deferred</strong><small>Budget used ${esc(first(used.requests, 0))}/${esc(first(limit.requests, "—"))} requests · ${esc(first(used.seconds, 0))}/${esc(first(limit.seconds, "—"))} seconds · ${esc(first(used.cost_units, 0))}/${esc(first(limit.cost_units, "—"))} cost units</small><span>authorization_created: ${plan.authorization_created === false ? "false" : "not verified"} · work_enqueued: ${plan.work_enqueued === false ? "false" : "not verified"}</span></div>${rows.length ? rows.join("") : empty("No recommendation fits the current budget", "Review items and deferred rows remain visible in the returned plan. No authority or work was created.")}`;
  }

  function sloItems() {
    const direct = optionalItems("sloResults");
    if (state.data.sloResults !== null) return direct;
    const telemetry = state.data.telemetry || {};
    if (Array.isArray(telemetry.slo_results)) return telemetry.slo_results;
    if (telemetry.slo && Array.isArray(telemetry.slo.items)) return telemetry.slo.items;
    return [];
  }

  function renderMonitoringCenter() {
    const slos = sloItems();
    const alerts = optionalItems("alerts");
    const directSloAvailable = state.data.sloResults !== null;
    const telemetrySloFallback = !directSloAvailable && slos.length > 0;
    const sloRouteAvailable = directSloAvailable || telemetrySloFallback;
    el("slo-count").textContent = sloRouteAvailable ? `${slos.length} OBJECTIVE${slos.length === 1 ? "" : "S"}${telemetrySloFallback ? " · TELEMETRY FALLBACK" : ""}` : "CONTRACT UNAVAILABLE";
    if (slos.length) {
      const sourceNotice = telemetrySloFallback ? `<div class="surface-state" data-state="unavailable"><span aria-hidden="true">!</span><div><strong>SLO route unavailable · telemetry fallback in use</strong><p>Objective results are returned inside the Telemetry projection. Retry the dedicated SLO route; no source substitution is hidden.</p></div><button class="hapa-btn" type="button" data-retry-optional="sloResults" data-intent="ghost">Retry</button></div>` : "";
      el("slo-list").innerHTML = sourceNotice + slos.map((item) => {
        const status = item.status || "unknown";
        const achieved = item.achieved === undefined ? "No measured sample" : `${(Number(item.achieved) * 100).toFixed(2)}% achieved`;
        const objective = `${(Number(item.objective || 0) * 100).toFixed(2)}% objective`;
        const budget = item.error_budget_remaining_ratio === undefined ? "Budget unknown" : `${(Number(item.error_budget_remaining_ratio) * 100).toFixed(1)}% budget left`;
        const excluded = item.excluded_by_class && Object.entries(item.excluded_by_class).filter((entry) => Number(entry[1]) > 0).map((entry) => `${stateLabel(entry[0])} ${entry[1]}`).join(", ");
        return `<article class="slo-card" data-state="${attr(status)}"><header><span class="state-light" aria-hidden="true"></span><div><span class="record-kicker">${esc(item.slo_id || "service objective")}</span><strong>${esc(stateLabel(status))}</strong></div>${badge(status, status === "healthy" ? "✓" : status === "breached" ? "!" : "?")}</header><div class="slo-facts"><span>${esc(achieved)}</span><span>${esc(objective)}</span><span>${esc(budget)}</span><span>${esc(windowLabel(item.window_seconds))} window</span></div><p>${esc(item.indicator || "Indicator not returned")} · definition ${esc(item.definition_version || "unknown")}</p><small>${esc(item.total || 0)} measured sample(s)${excluded ? ` · Excluded by policy: ${esc(excluded)}` : ""} · observed ${esc(fmtDate(item.observed_at))}</small></article>`;
      }).join("");
      bindOptionalRetry(el("slo-list"));
    } else {
      el("slo-list").innerHTML = sloRouteAvailable ? empty("No objective results returned", "An empty result is not evidence that every objective is healthy.") : surfaceState("sloResults", 0);
      bindOptionalRetry(el("slo-list"));
    }
    const alertAvailable = state.data.alerts !== null;
    el("alert-count").textContent = alertAvailable ? `${alerts.length} ALERT${alerts.length === 1 ? "" : "S"}` : "CONTRACT UNAVAILABLE";
    if (alerts.length) {
      el("alert-list").innerHTML = alerts.map((item) => {
        const details = item.details || {};
        const suppression = item.delivery_state === "suppressed" ? `${stateLabel(item.delivery_suppression_reason)} until ${fmtDate(item.deliver_after)}` : item.delivery_state || "delivery state not returned";
        return `<article class="alert-card" data-severity="${attr(item.severity || "unknown")}" data-state="${attr(item.state || "unknown")}"><span class="state-light" aria-hidden="true"></span><div class="alert-copy"><span class="record-kicker">${esc((item.severity || "unknown").toUpperCase())} · ${esc(stateLabel(item.state || "unknown"))} · EPOCH ${esc(item.epoch || 0)}</span><h3>${esc(item.title || item.rule_id || "Alert")}</h3><p>${esc(item.summary || "No alert summary returned.")}</p><div class="alert-facts"><span>Owner: ${esc(item.owner_id || "unassigned")}</span><span>First: ${esc(fmtDate(item.first_seen_at))}</span><span>Latest: ${esc(fmtDate(item.last_seen_at))}</span><span>Occurrences: ${esc(item.occurrence_count || 1)}</span><span>Next: ${esc(details.next_action || "Open runbook and source evidence")}</span></div><small>Runbook ${esc(item.runbook_ref || "not returned")} · Evidence ${esc(Array.isArray(item.evidence_refs) ? item.evidence_refs.length : 0)} pointer(s) · Delivery ${esc(suppression)}</small></div>${badge(item.delivery_state || "unknown delivery", item.delivery_state === "suppressed" ? "◌" : "⬢")}</article>`;
      }).join("");
    } else {
      el("alert-list").innerHTML = alertAvailable ? empty("No alerts returned", "The alert route is available and empty. This is not a guarantee that every SLO, delivery, or source is healthy.") : surfaceState("alerts", 0);
      bindOptionalRetry(el("alert-list"));
    }
    const breached = slos.filter((item) => item.status === "breached").length;
    const unknown = slos.filter((item) => !["healthy", "breached"].includes(item.status)).length;
    const activeAlerts = alerts.filter((item) => item.state !== "resolved").length;
    const overall = el("monitoring-overall-state");
    if (!sloRouteAvailable || !alertAvailable || unknown) {
      overall.dataset.intent = "warning";
      overall.innerHTML = `<span aria-hidden="true">?</span> MONITORING TRUTH INCOMPLETE`;
    } else if (breached || activeAlerts) {
      overall.dataset.intent = "danger";
      overall.innerHTML = `<span aria-hidden="true">!</span> ${breached} BREACH · ${activeAlerts} ACTIVE ALERT${activeAlerts === 1 ? "" : "S"}`;
    } else {
      overall.dataset.intent = "info";
      overall.innerHTML = `<span aria-hidden="true">○</span> 0 RETURNED · NOT A HEALTH CLAIM`;
    }
  }

  function renderIntegrations() {
    const bank = state.data.bankStatus || {};
    const cards = state.data.cardOutbox;
    const deliveries = optionalItems("deliveries");
    const deliveryPayload = state.data.deliveries || {};
    const deliveryStats = deliveryPayload.stats || {};
    const cardReceipts = cards.filter((item) => Boolean(item.acknowledgement_receipt || item.receipt) || ["acknowledged", "delivered"].includes(item.acknowledgement_state)).length;
    const promotedMemory = state.data.memories.filter((item) => item.status === "promoted" && item.receipt).length;
    const queuedMemory = state.data.memories.length - promotedMemory;
    const watcher = state.data.watchStatus || {};
    const integrations = [
      { name: "Overwind Cards", type: "node", status: cards.length && cardReceipts === cards.length ? "acknowledged" : cards.length ? "local unacknowledged" : "no outbox records", detail: `${cards.length} local record${cards.length === 1 ? "" : "s"}; ${cardReceipts} acknowledgement receipt${cardReceipts === 1 ? "" : "s"}.`, proof: cardReceipts ? "Receipt fields visible" : "No delivery receipt claimed" },
      { name: "Avatar Memory", type: "avatar", status: queuedMemory ? "promotion pending" : promotedMemory ? "promoted" : "no memory records", detail: `${promotedMemory} promoted with receipt; ${queuedMemory} local or awaiting promotion.`, proof: queuedMemory ? "Second Brain writer not assumed" : "Visible promotion receipts only" },
      { name: "Hapa Bank", type: "resource", status: bank.settlement_state || bank.status || "unavailable", detail: bank.reachable ? "Loopback Bank health responded." : bank.configured ? "Configured Bank is not reachable." : "No Bank mutation endpoint is configured.", proof: bank.bank_receipt_contract ? "Receipt contract advertised" : "No settlement receipt contract" },
      { name: "Watch Scheduler", type: "protocol", status: watcher.background_scheduler_running ? "running" : watcher.background_process_installed ? "installed" : "manual ready", detail: watcher.background_process_installed ? "Explicitly consented per-user service contract returned." : "Persistent service is available only through explicit CLI consent.", proof: watcher.last_cycle ? `Last receipt ${watcher.last_cycle.id || "returned"}` : "No cycle receipt returned" },
      { name: "Alert Delivery", type: "danger", status: state.data.deliveries ? "delivery records returned" : "contract unavailable", detail: state.data.deliveries ? `${deliveries.length} delivery record${deliveries.length === 1 ? "" : "s"}; ${first(deliveryStats.pending, deliveries.filter((item) => ["pending", "retry_wait"].includes(item.state)).length)} pending.` : "No delivery read or write capability responded.", proof: `${deliveries.filter(verifiedDeliveryReceipt).length} exact owner receipt${deliveries.filter(verifiedDeliveryReceipt).length === 1 ? "" : "s"} verified by returned fields` },
      { name: "Telemetry Projection", type: "node", status: state.data.telemetry ? "projection returned" : "snapshot only", detail: state.data.telemetry ? "The optional telemetry route responded." : "This UI computes visible counts from current ledger rows only.", proof: state.data.telemetry ? "GET /v1/telemetry" : "No historical-series claim" }
    ];
    el("integration-grid").innerHTML = integrations.map((item) => `<article class="hapa-card integration-card" data-card-type="${attr(item.type)}" data-granularity="mini" data-state="${intentFor(item.status) === "danger" ? "error" : "idle"}"><span class="hc-state-light" aria-hidden="true"></span><span class="record-kicker">${esc(item.name.toUpperCase())}</span><h2>${esc(stateLabel(item.status))}</h2><p>${esc(item.detail)}</p><footer class="hc-provenance">${esc(item.proof)}</footer></article>`).join("");
    renderDeliveryCenter();
  }

  function deliveryId(item) {
    return item && (item.delivery_id || item.id) || "";
  }

  function verifiedDeliveryReceipt(item) {
    const receipt = item && item.receipt;
    if (!item || item.state !== "acknowledged" || !receipt) return false;
    return receipt.schema === "hapa.owner-delivery-receipt.v1"
      && Boolean(receipt.receipt_id && receipt.owner && receipt.acknowledged_at)
      && String(receipt.delivery_id) === String(deliveryId(item))
      && String(receipt.idempotency_key) === String(item.idempotency_key)
      && String(receipt.envelope_hash) === String(item.envelope_hash)
      && String(receipt.record_kind) === String(item.record_kind)
      && String(receipt.record_id) === String(item.record_id)
      && (!item.receipt_id || String(item.receipt_id) === String(receipt.receipt_id))
      && (!item.receipt_owner || String(item.receipt_owner) === String(receipt.owner));
  }

  function deliveryWriteAdvertised(item) {
    const payload = state.data.deliveries || {};
    return Boolean((item && item.mutation_supported === true) || payload.mutation_supported === true);
  }

  function renderDeliveryCenter() {
    const deliveries = optionalItems("deliveries");
    const payload = state.data.deliveries || {};
    const status = optionalStatus("deliveries", deliveries.length);
    const contract = el("delivery-contract-state");
    contract.innerHTML = status.state === "unavailable"
      ? `<div class="surface-state" data-state="unavailable"><span aria-hidden="true">!</span><div><strong>No delivery write contract is exposed.</strong><p>The optional Delivery Center route is unavailable. Local source records remain durable, but acknowledgement, retry, routing, and remote delivery are not inferred.</p></div><button class="hapa-btn" type="button" data-retry-optional="deliveries" data-intent="ghost">Retry</button></div>`
      : surfaceState("deliveries", deliveries.length, "The Delivery Center is available and returned no queue records. An empty queue is not proof that every connector is healthy.");
    bindOptionalRetry(contract);
    el("delivery-count").textContent = status.state === "unavailable" ? "CONTRACT UNAVAILABLE" : `${deliveries.length} DELIVERY RECORD${deliveries.length === 1 ? "" : "S"}`;
    if (state.selectedDelivery) state.selectedDelivery = deliveries.find((item) => String(deliveryId(item)) === String(deliveryId(state.selectedDelivery))) || deliveries[0] || null;
    else state.selectedDelivery = deliveries[0] || null;
    el("delivery-list").innerHTML = deliveries.length ? deliveries.map((item) => {
      const id = deliveryId(item);
      const selected = state.selectedDelivery && String(deliveryId(state.selectedDelivery)) === String(id);
      const ownerProof = verifiedDeliveryReceipt(item);
      const displayState = item.state === "acknowledged" && !ownerProof ? "receipt invalid or missing" : item.state || "unknown";
      return `<button class="record-option delivery-option" type="button" role="option" data-delivery-id="${attr(id)}" data-state="${attr(item.state || "unknown")}" aria-selected="${selected}" tabindex="${selected ? "0" : "-1"}"><span class="record-kicker">${esc((item.connector_id || "connector unknown").toUpperCase())} · ${esc(item.delivery_class || "routine")}</span><strong>${esc(item.record_kind || "record")} · ${esc(item.record_id || id)}</strong><small>${esc(stateLabel(displayState))} · attempt ${esc(item.attempt_count || 0)}/${esc(item.max_attempts || "—")} · ${ownerProof ? "owner receipt verified" : "remote truth not proven"}</small></button>`;
    }).join("") : empty(status.state === "unavailable" ? "Delivery Center unavailable" : "No delivery records", status.state === "unavailable" ? "Retry the optional route. No external delivery or queue state is inferred." : "The route responded with an empty queue. Connector health remains a separate truth.");
    el("delivery-list").querySelectorAll("[data-delivery-id]").forEach((button) => button.addEventListener("click", () => selectDelivery(button.dataset.deliveryId)));
    renderDeliveryInspector();
    const connectors = Array.isArray(payload.connectors) ? payload.connectors : Array.isArray(payload.connector_contracts) ? payload.connector_contracts : [];
    el("delivery-connectors").innerHTML = connectors.length ? connectors.map((connector) => {
      const contractInfo = connector.contract || connector;
      const readOnly = connector.read_only === true || contractInfo.read_only === true;
      const enabled = connector.enabled === true;
      return `<article class="connector-card" data-state="${enabled ? "enabled" : "disabled"}"><span class="state-light" aria-hidden="true"></span><div><span class="record-kicker">${esc(connector.connector_id || contractInfo.connector_id || "connector")}</span><strong>${enabled ? "Opted in" : "Disabled by default"}${readOnly ? " · read only" : ""}</strong><p>${esc(contractInfo.purpose || "Purpose not returned")}</p><small>Truth owner: ${esc(contractInfo.owner_id || "unknown")} · Capability: ${esc(contractInfo.write_capability || "none")} · Owner receipt ${contractInfo.receipt_required ? "required" : "not a write contract"}</small></div></article>`;
    }).join("") : empty(state.data.deliveries === null ? "Connector inventory unavailable" : "No connector contracts returned", "No connector is assumed enabled. Hapa Bank remains read-only until a separately reviewed settlement contract exists.");
  }

  function selectDelivery(id) {
    state.selectedDelivery = optionalItems("deliveries").find((item) => String(deliveryId(item)) === String(id)) || null;
    renderDeliveryCenter();
    const selected = el("delivery-list").querySelector(`[data-delivery-id="${CSS.escape(String(id))}"]`);
    if (selected) selected.focus({ preventScroll: true });
    revealInspector(el("delivery-inspector"));
  }

  function renderDeliveryInspector() {
    const item = state.selectedDelivery;
    const inspector = el("delivery-inspector");
    inspector.scrollTop = 0;
    if (!item) {
      inspector.innerHTML = empty("Choose a delivery", "Preview, local actions, owner receipt proof, and append-only history appear here.");
      return;
    }
    const id = deliveryId(item);
    const ownerProof = verifiedDeliveryReceipt(item);
    const advertised = deliveryWriteAdvertised(item);
    const canWrite = advertised && state.permissions.has("delivery.manage") && !state.readOnlyDemo;
    const pending = ["pending", "retry_wait"].includes(item.state);
    const replayable = ["failed", "quarantined"].includes(item.state);
    const actionButton = (action, label, allowed, intent) => `<button class="hapa-btn" type="button" data-mutation data-delivery-action="${action}" data-delivery-id="${attr(id)}" data-write-supported="${canWrite && allowed}" data-intent="${intent || "ghost"}" ${canWrite && allowed ? "" : "disabled aria-disabled=\"true\""}>${label}</button>`;
    const payload = state.data.deliveries || {};
    const histories = payload.histories && payload.histories[id] || item.history || {};
    const operatorActions = Array.isArray(item.operator_actions) ? item.operator_actions : Array.isArray(histories.operator_actions) ? histories.operator_actions : [];
    inspector.innerHTML = `<div class="inspector-head"><div><span class="record-kicker">SELECTED DELIVERY · ${esc(id)}</span><h3>${esc(item.record_kind || "record")} · ${esc(item.record_id || "unknown")}</h3></div>${badge(item.state || "unknown", ownerProof ? "✓" : "⬢")}</div>
      <div class="delivery-truth" data-state="${ownerProof ? "verified" : item.state === "acknowledged" ? "invalid" : "local"}"><span aria-hidden="true">${ownerProof ? "✓" : item.state === "acknowledged" ? "!" : "○"}</span><div><strong>${ownerProof ? "Remote owner acknowledgement verified" : item.state === "acknowledged" ? "Acknowledged state lacks complete owner proof" : "Local delivery state only"}</strong><p>${ownerProof ? `Owner ${esc(item.receipt.owner)} returned receipt ${esc(item.receipt.receipt_id)} bound to this exact envelope.` : "No remote delivery is claimed. Operator acknowledgement, snooze, escalation, send-now, and replay all keep remote_truth=false."}</p></div></div>
      <div class="detail-grid">${detailCell("Connector", item.connector_id || "not returned")}${detailCell("Class", `${item.delivery_class || "routine"}${item.immediate_reason ? ` · ${item.immediate_reason}` : ""}`)}${detailCell("Available", fmtDate(item.available_at))}${detailCell("Attempts", `${item.attempt_count || 0} / ${item.max_attempts || "—"}`)}${detailCell("Envelope", shortHash(item.envelope_hash))}${detailCell("Idempotency", shortHash(item.idempotency_key))}${detailCell("Local acknowledgement", item.local_acknowledged_at ? `${avatarNameFor(item.local_acknowledged_by, item.local_acknowledged_by)} · ${fmtDate(item.local_acknowledged_at)}` : "not acknowledged")}${detailCell("Last error", item.last_error_code ? `${item.last_error_code} · ${item.last_error_summary || "no summary"}` : "none returned")}</div>
      <div class="delivery-actions"><span class="record-kicker">LOCAL OPERATOR ACTIONS · IMMUTABLE RECEIPT REQUIRED</span><div class="button-row">${actionButton("acknowledge", "Acknowledge locally", true)}${actionButton("snooze", "Snooze 1 hour", pending)}${actionButton("escalate", "Escalate to Overwatch", true, "warning")}${actionButton("send_now", "Remove deferral", pending, "warning")}${actionButton("replay", "Replay reviewed envelope", replayable, "danger")}</div><small>${advertised ? state.permissions.has("delivery.manage") ? "Every action must return an action receipt with remote_truth=false." : "The route advertises actions, but this operator session lacks delivery.manage." : "The read route did not advertise operator mutations; controls remain unavailable."}</small></div>
      <section class="receipt-proof"><span class="record-kicker">NATIVE OWNER RECEIPT</span><strong>${ownerProof ? esc(item.receipt.receipt_id) : "Not verified"}</strong><p>${ownerProof ? `Owner ${esc(item.receipt.owner)} · ledger acknowledgement ${esc(fmtDate(item.receipt.acknowledged_at))} · hash ${esc(shortHash(item.receipt.envelope_hash))}` : "Required fields: native owner, delivery and idempotency IDs, envelope hash, record kind/ID, and acknowledgement time."}</p></section>
      <section class="delivery-history"><span class="record-kicker">LOCAL ACTION HISTORY</span>${operatorActions.length ? `<ol>${operatorActions.map((event) => `<li><strong>${esc(stateLabel(event.action))}</strong><small>${esc(fmtDate(event.occurred_at))} · ${esc(event.actor_id || "actor not returned")} · receipt ${esc(event.action_receipt_id || event.receipt_id || "not returned")} · remote truth ${event.remote_truth === false ? "false" : "unverified"}</small></li>`).join("")}</ol>` : `<p>No operator action history was returned. No local action receipt is inferred.</p>`}</section>`;
    inspector.querySelectorAll("[data-delivery-action]").forEach((button) => button.addEventListener("click", () => performDeliveryAction(button)));
  }

  async function performDeliveryAction(button) {
    const item = optionalItems("deliveries").find((candidate) => String(deliveryId(candidate)) === String(button.dataset.deliveryId));
    if (!item || !deliveryWriteAdvertised(item)) {
      toast("Delivery action unavailable", "No backend write capability was advertised. The local record and remote delivery truth remain unchanged.", "warning", true);
      return;
    }
    if (!requirePermission("delivery.manage", "Delivery Center actions")) return;
    const action = button.dataset.deliveryAction;
    if (["send_now", "replay"].includes(action) && !window.confirm(action === "send_now" ? "Remove this local deferral now? Connector opt-in and native owner receipt gates still apply." : "Replay this exact reviewed envelope? The delivery ID and idempotency key remain unchanged, and no remote success is claimed.")) return;
    const payload = action === "snooze"
      ? { action, until: new Date(Date.now() + 60 * 60 * 1000).toISOString() }
      : action === "escalate"
        ? { action, to: "overwatch", level: 1 }
        : action === "replay"
          ? { action, expected_envelope_hash: item.envelope_hash }
          : { action };
    button.disabled = true;
    button.dataset.state = "channeling";
    try {
      const result = await postJSON(`${API.deliveries}/${encodeURIComponent(deliveryId(item))}/actions`, payload);
      const actionReceipt = result.action_receipt || {};
      const receipt = actionReceipt.action_receipt_id || result.action_receipt_id || result.receipt_id;
      if (!receipt) throw new Error("the service returned no immutable delivery action receipt");
      if (actionReceipt.remote_truth !== false) throw new Error("the action receipt did not explicitly preserve remote_truth=false");
      toast("Local delivery action recorded", `Receipt ${receipt} records ${stateLabel(action)}. Remote delivery remains unproven until the native owner receipt is verified.`, "success");
      await loadAll();
    } catch (error) {
      toast("Delivery action not recorded", `${error.message}. The item and remote truth remain unchanged.`, "danger", true);
      button.disabled = false;
      delete button.dataset.state;
    }
  }

  function renderTraining() {
    const trainingTarget = state.data.targets.find((target) => String(target.id).includes("training") || String(target.kind).includes("training"));
    const trainingGrant = trainingTarget && grantForTarget(trainingTarget);
    const safeCard = state.data.cards.find((card) => card.continuous_safe === true && card.mode === "observation");
    const trainingRuns = trainingTarget ? state.data.runs.filter((run) => String(run.target_id) === String(trainingTarget.id)) : [];
    const steps = [
      ["Confirm local readiness", Boolean(trainingTarget && trainingGrant && safeCard), "Training Range, exact Scope Grant, and continuous-safe observation Card are visible."],
      ["Compose the bounded mission", state.trainingStep >= 2, "The guide prepares selections, but the operator must review and confirm the guardrail."],
      ["Receive a Run Card", trainingRuns.length > 0, "Only a service-returned Run Card advances security truth."],
      ["Read the resulting Case story", state.trainingStep >= 4, "Follow evidence through repair, retest, memory, XP, and reward boundaries."]
    ];
    const complete = steps.filter((step) => step[1]).length;
    el("training-progress").textContent = `${complete} / ${steps.length}`;
    el("training-steps").innerHTML = steps.map((step, index) => `<li data-complete="${step[1]}"><span>${step[1] ? "✓" : index + 1}</span><div><strong>${esc(step[0])}</strong><p>${esc(step[2])}</p></div></li>`).join("");
    const activeStep = Math.min(state.trainingStep, 3);
    const coach = [
      ["Confirm the local range", trainingTarget && trainingGrant && safeCard ? "Readiness is visible. Continue to prepare a bounded Training Range mission." : "The required Training Range, Scope Grant, or safe Card is missing. Bootstrap the local node before continuing.", "Check readiness"],
      ["Prepare, then inspect", "The guide will select the Training Range and a safe observation Card. It will not start a run or check the confirmation box for you.", "Prepare mission"],
      ["Complete the operator confirmation", "Review Allowed, Never allowed, Hard limits, and Recorded as. Start only when the exact local scope is correct.", "Open Mission Composer"],
      ["Read the Case, not just the alert", "Open the newest Training Range finding and identify its evidence hash, owner, next action, XP boundary, and Bank boundary.", "Open newest case"]
    ][activeStep];
    el("training-coach-title").textContent = coach[0];
    el("training-coach-detail").textContent = coach[1];
    el("training-next").textContent = coach[2];
    el("training-next").disabled = activeStep === 0 && !(trainingTarget && trainingGrant && safeCard);
  }

  function renderRuns() {
    const runs = state.data.runs;
    el("run-count").textContent = `${runs.length} RUN${runs.length === 1 ? "" : "S"}`;
    el("run-list").innerHTML = runs.length ? runs.map((run, index) => `
      <button class="record-option" type="button" role="option" data-run-id="${attr(run.id)}" aria-selected="${state.selectedRun && state.selectedRun.id === run.id}" tabindex="${state.selectedRun && state.selectedRun.id === run.id ? "0" : "-1"}">
        <span class="record-kicker">${esc(String(run.mode || "observation").toUpperCase())} · ${esc(fmtDate(run.started_at))}</span>
        <strong>${esc(run.name || run.id || `Run ${index + 1}`)}</strong>
        <small>${esc(nameFor(state.data.targets, run.target_id, "Registered target"))} · ${esc(stateLabel(run.status))}</small>
      </button>`).join("") : empty("No runs recorded", "Compose a safe local mission to begin the ledger.");
    el("run-list").querySelectorAll("[data-run-id]").forEach((button) => button.addEventListener("click", () => selectRun(button.dataset.runId)));
    renderRunInspector();
  }

  function selectRun(id) {
    state.selectedRun = byId(state.data.runs, id);
    renderRuns();
    const selected = el("run-list").querySelector(`[data-run-id="${CSS.escape(String(id))}"]`);
    if (selected) selected.focus({ preventScroll: true });
    revealInspector(el("run-inspector"));
  }

  function renderRunInspector() {
    const run = state.selectedRun;
    const inspector = el("run-inspector");
    inspector.scrollTop = 0;
    if (!run) { inspector.innerHTML = empty("Choose a run", "The evidence summary will appear here."); return; }
    const card = byId(state.data.cards, run.card_id) || {};
    const target = byId(state.data.targets, run.target_id) || {};
    const actor = run.actor_attribution || {};
    const actorTrust = actor.native_owner_verified === true
      ? "native actor verified"
      : actor.principal_verified === true
        ? "local signed actor"
        : actor.verification_mode === "training-range-local-compatibility"
          ? "Training compatibility"
          : "actor not verified";
    inspector.innerHTML = `
      <div class="inspector-head"><div><span class="record-kicker">SELECTED RUN · ${esc(run.id)}</span><h3>${esc(run.name || run.id)}</h3></div>${badge(run.status, run.status === "completed" ? "✓" : "!")}</div>
      <p>${esc(card.description || "Sanitized local observation record.")}</p>
      <div class="inspector-meta">${badge(run.mode || "observation", "⌁")} ${badge(target.kind || "local", "⌂")} ${badge(actorTrust, actor.native_owner_verified === true ? "✓" : "◇")}</div>
      <div class="detail-grid">
        ${detailCell("Target", target.name || run.target_id)}
        ${detailCell("Attack Card", card.name || run.card_id)}
        ${detailCell("Budget used", `${run.request_count || 0} / ${run.request_budget || "—"} requests`)}
        ${detailCell("Duration", fmtDuration(run.duration_ms))}
        ${detailCell("Evidence records", run.evidence_count || 0)}
        ${detailCell("Scope Grant", run.scope_grant_id || "Not shown")}
        ${detailCell("Actor principal", actor.principal_id || "Training-only · unverified")}
        ${detailCell("Actor receipt", actor.receipt_id || "Not returned")}
      </div>
      <p class="provenance">Evidence: ${esc(run.evidence_hash || "No shareable evidence hash")}<br>Owner: Hapa Red Team event store · Started: ${esc(fmtDate(run.started_at))}</p>`;
  }

  function renderMissionOptions() {
    const targetSelect = el("mission-target");
    const selectedTarget = targetSelect.value;
    targetSelect.innerHTML = state.data.targets.map((target) => `<option value="${attr(target.id)}">${esc(target.name)} · ${esc(target.url || "local fixture")}</option>`).join("");
    if (selectedTarget && byId(state.data.targets, selectedTarget)) targetSelect.value = selectedTarget;
    renderCardOptions();
    updateGuardrail();
  }

  function renderCardOptions() {
    const cardSelect = el("mission-card");
    const selectedCard = cardSelect.value;
    let cards = state.data.cards.filter((card) => (card.mode || "observation") === state.mode);
    const target = byId(state.data.targets, el("mission-target").value);
    const grant = grantForTarget(target);
    if (grant && Array.isArray(grant.modes) && !grant.modes.includes(state.mode)) cards = [];
    cardSelect.innerHTML = cards.length ? cards.map((card) => `<option value="${attr(card.id)}">${esc(card.name)} · ${esc(card.impact || "bounded")}</option>`).join("") : `<option value="">No Cards authorized for this mode</option>`;
    if (selectedCard && byId(cards, selectedCard)) cardSelect.value = selectedCard;
    const card = byId(cards, cardSelect.value);
    const requiredBudget = Math.max(1, Number(card && card.requests || 1));
    const requestLimit = Math.max(requiredBudget, Number(grant && grant.budgets && grant.budgets.requests || requiredBudget));
    const currentBudget = Number(el("mission-budget").value);
    el("mission-budget").min = requiredBudget;
    el("mission-budget").max = requestLimit;
    if (!Number.isInteger(currentBudget) || currentBudget < requiredBudget || currentBudget > requestLimit) el("mission-budget").value = requiredBudget;
    el("mission-budget-help").textContent = `Card requires ${requiredBudget}; Scope Grant permits up to ${requestLimit}. The service rejects values outside this range.`;
    const timeLimit = Math.max(.1, Number(grant && grant.budgets && grant.budgets.time_seconds || 3));
    const currentTime = Number(el("mission-time").value);
    el("mission-time").max = timeLimit;
    if (!Number.isFinite(currentTime) || currentTime < .1 || currentTime > timeLimit) el("mission-time").value = Math.min(3, timeLimit);
    el("mission-time-help").textContent = `Scope Grant permits 0.1–${timeLimit} seconds. The returned Run Card must confirm the submitted limit.`;
    const watchKilled = (state.data.overview || {}).watch_state === "killed" || (state.data.overview || {}).kill_state === true;
    const browserActorReady = target && target.kind === "training_fixture";
    el("launch-mission").disabled = state.readOnlyDemo || watchKilled || !cards.length || !browserActorReady;
    if (!browserActorReady) el("mission-time-help").textContent += " Browser launch is unavailable: this target requires an Avatar-bound native actor action through API or CLI.";
  }

  function updateGuardrail() {
    const target = byId(state.data.targets, el("mission-target").value) || {};
    const card = byId(state.data.cards, el("mission-card").value) || {};
    const budget = Math.max(1, Number(el("mission-budget").value || 1));
    const seconds = Math.max(.1, Number(el("mission-time").value || .1));
    el("guardrail-summary").textContent = `This mission will ${state.mode === "observation" ? "observe" : state.mode === "simulation" ? "exercise a deterministic fixture on" : "retest a recorded repair on"} ${target.name || "one registered local target"}.`;
    el("guardrail-allowed").textContent = card.description || "Choose an authorized Card to see the exact allowed behavior.";
    el("guardrail-limits").textContent = `${budget} request${budget === 1 ? "" : "s"} · ${seconds} seconds · loopback only · ${state.mode} mode. The returned Run Card must confirm both limits.`;
    el("guardrail-target").textContent = `${target.name || "No target selected"} · ${target.url || "registered local fixture"}`;
  }

  function caseProjections() {
    return optionalItems("cases").map((item) => item.case && typeof item.case === "object" ? item : { case: item });
  }

  function caseProjectionForFinding(finding) {
    return caseProjections().find((projection) => String((projection.case || {}).finding_id) === String(finding && finding.id)) || null;
  }

  function renderCaseContractState() {
    const host = el("case-truth-state");
    const projections = caseProjections();
    const status = optionalStatus("cases", projections.length);
    const verified = projections.filter((item) => item.source_truth === "verified" && item.receipt_truth === "verified" && item.lifecycle_truth === "complete").length;
    host.dataset.intent = status.state === "ready" && verified === projections.length ? "success" : status.state === "unavailable" ? "warning" : "info";
    host.innerHTML = `<span class="truth-icon" aria-hidden="true">${status.state === "ready" ? verified === projections.length ? "✓" : "?" : status.state === "empty" ? "○" : "!"}</span><div><strong>${status.state === "ready" ? `${projections.length} first-class Case projection${projections.length === 1 ? "" : "s"} returned.` : status.state === "empty" ? "The Case route is available and empty." : "First-class Case projection unavailable."}</strong><p>${status.state === "ready" ? `${verified} projection(s) have complete lifecycle, source, and receipt truth. Every incomplete chain stays unknown.` : status.state === "empty" ? "Finding Cards may still be visible, but no receipt-verified Case aggregate exists for them." : "This room uses a labelled visible-record fallback. It does not infer lifecycle completeness, source verification, or receipt verification."}</p></div>${status.state === "unavailable" ? `<button class="hapa-btn" type="button" data-retry-optional="cases" data-intent="ghost">Retry</button>` : ""}`;
    bindOptionalRetry(host);
  }

  function renderFindings() {
    renderCaseContractState();
    const filter = el("finding-filter").value;
    const all = state.data.findings;
    const findings = filter === "all" ? all : all.filter((item) => item.status === filter);
    const open = all.filter((item) => item.status !== "resolved").length;
    el("finding-open-count").innerHTML = `<span aria-hidden="true">◇</span> ${open} OPEN`;
    el("finding-list").innerHTML = findings.length ? findings.map((finding) => {
      const projection = caseProjectionForFinding(finding);
      const caseRecord = projection && projection.case || {};
      return `
      <button type="button" class="hapa-card finding-card" data-card-type="danger" data-granularity="standard" data-state="${state.selectedFinding && state.selectedFinding.id === finding.id ? "selected" : finding.status === "resolved" ? "idle" : "active"}" data-priority="${severityPriority(finding.severity)}" data-finding-id="${attr(finding.id)}" role="option" aria-selected="${state.selectedFinding && state.selectedFinding.id === finding.id}" aria-label="${attr(`${finding.title}, ${finding.severity} severity, ${stateLabel(finding.status)}`)}">
        <span class="hc-state-light" aria-hidden="true"></span>
        <span class="hc-art" data-severity="${attr(String(finding.severity || "unknown").toUpperCase())}" aria-hidden="true">◇</span>
        <span class="hc-title">${esc(finding.title)}</span>
        <span class="hc-typeline">${projection ? "CASE" : "FINDING FALLBACK"} · ${esc(stateLabel(caseRecord.state || finding.status))}</span>
        <span class="hc-stats"><span>${esc(nameFor(state.data.targets, finding.target_id))}</span><span>${esc(caseRecord.case_id || finding.id)}</span></span>
      </button>`;
    }).join("") : empty("No findings in this state", "Change the filter or complete a verified observation.");
    el("finding-list").querySelectorAll("[data-finding-id]").forEach((button) => button.addEventListener("click", () => selectFinding(button.dataset.findingId)));
    renderFindingInspector();
  }

  function selectFinding(id) {
    state.selectedFinding = byId(state.data.findings, id);
    renderFindings();
    const selected = el("finding-list").querySelector(`[data-finding-id="${CSS.escape(String(id))}"]`);
    if (selected) selected.focus({ preventScroll: true });
    revealInspector(el("finding-inspector"));
  }

  function renderFindingInspector() {
    const finding = state.selectedFinding;
    const inspector = el("finding-inspector");
    inspector.scrollTop = 0;
    if (!finding) { inspector.innerHTML = empty("Choose a Finding Card", "Evidence and repair steps will appear here."); return; }
    const phases = finding.phases || {};
    const isVerified = Boolean(finding.verification) || ["verified", "awaiting_retest", "resolved", "reopened"].includes(finding.status);
    const isRepairing = Boolean(finding.resolution) || ["awaiting_retest", "resolved", "reopened"].includes(finding.status);
    const isRetested = Boolean(finding.retests && finding.retests.length) || ["resolved", "reopened"].includes(finding.status);
    const linkedRun = byId(state.data.runs, finding.run_id || finding.original_run_id);
    const caseActor = finding.actor_attribution || linkedRun && linkedRun.actor_attribution || {};
    const caseActorTrust = caseActor.native_owner_verified === true
      ? "native actor verified"
      : caseActor.principal_verified === true
        ? "local signed actor"
        : caseActor.verification_mode === "training-range-local-compatibility"
          ? "Training compatibility"
          : "actor not verified";
    const linkedMemories = state.data.memories.filter((memory) => memory.references && String(memory.references.finding_id) === String(finding.id));
    const linkedXp = state.data.xp.filter((event) => String(event.finding_id || event.references && event.references.finding_id) === String(finding.id));
    const linkedRewards = state.data.rewards.filter((reward) => String(reward.finding_id) === String(finding.id));
    const caseProjection = caseProjectionForFinding(finding);
    const caseRecord = caseProjection && caseProjection.case || null;
    const caseTimeline = caseProjection && Array.isArray(caseProjection.timeline) ? caseProjection.timeline : [];
    const retests = Array.isArray(finding.retests) ? finding.retests : [];
    const latestRetest = retests[retests.length - 1] || finding.retest || null;
    const verification = finding.verification || {};
    const resolution = finding.resolution || {};
    const steps = [
      ["Observed", "A bounded Run Card recorded sanitized evidence.", first(phases.observed, true)],
      ["Independently verified", "A second review confirmed the evidence and severity.", first(phases.verified, isVerified)],
      ["Repair recorded", finding.resolution && typeof finding.resolution === "object" ? finding.resolution.summary : finding.resolution || finding.remediation || "A repair owner and plan are still needed.", first(phases.repairing, isRepairing)],
      ["Bounded retest", "Replay only the observation that proved this finding.", first(phases.retested, isRetested)],
      ["Resolved", "A passing retest receipt closes the repair loop.", first(phases.resolved, finding.status === "resolved")]
    ];
    const nextAction = finding.status === "unverified" ? "Independent verification" : finding.status === "verified" ? "Record a repair" : ["repairing", "awaiting_retest"].includes(finding.status) ? "Bounded retest" : finding.status === "resolved" && !linkedRewards.length ? "Reward eligibility review" : finding.status === "resolved" ? "Monitor for regression" : "Operator review";
    const story = [
      { label: "Authorized observation", complete: Boolean(linkedRun || finding.run_id), actor: linkedRun && linkedRun.avatar_id || finding.owner, receipt: linkedRun && linkedRun.id || finding.run_id, detail: linkedRun ? `${linkedRun.mode || "observation"} · ${stateLabel(linkedRun.status)} · ${linkedRun.request_count || 0}/${linkedRun.request_budget || "—"} requests` : "Linked Run Card was not returned in the visible run snapshot." },
      { label: "Evidence recorded", complete: Boolean(finding.evidence_hash), actor: finding.owner, receipt: finding.evidence_hash, detail: finding.evidence_hash ? "Sanitized evidence hash is visible; raw target content is not shown." : "No shareable evidence hash was returned." },
      { label: "Independent verification", complete: isVerified, actor: verification.avatar_id || verification.verifier_avatar_id, receipt: verification.receipt || verification.event_id, detail: isVerified ? "Verification state is present. Actor and receipt remain unknown when not returned." : "No verification receipt is visible; no XP or reward eligibility is inferred." },
      { label: "Repair recorded", complete: isRepairing, actor: resolution.avatar_id || resolution.resolver_avatar_id, receipt: resolution.receipt || resolution.event_id, detail: typeof finding.resolution === "string" ? finding.resolution : resolution.summary || finding.remediation || "No repair summary was returned." },
      { label: "Bounded retest", complete: isRetested, actor: latestRetest && (latestRetest.avatar_id || latestRetest.retester_avatar_id), receipt: latestRetest && (latestRetest.receipt || latestRetest.run_id || latestRetest.event_id), detail: latestRetest ? `${stateLabel(latestRetest.status || latestRetest.outcome || "recorded")} · exact bounded replay` : "No retest record is visible." },
      { label: "Avatar memory", complete: linkedMemories.some((item) => item.receipt), actor: linkedMemories[0] && linkedMemories[0].avatar_id, receipt: linkedMemories[0] && linkedMemories[0].receipt, detail: linkedMemories.length ? `${linkedMemories.length} sanitized memory record${linkedMemories.length === 1 ? "" : "s"}; promotion is claimed only with a receipt.` : "No finding-linked memory reference is visible." },
      { label: "Experience", complete: linkedXp.some((item) => item.receipt || item.event_id), actor: linkedXp[0] && linkedXp[0].avatar_id, receipt: linkedXp[0] && (linkedXp[0].receipt || linkedXp[0].event_id), detail: linkedXp.length ? `${linkedXp.reduce((sum, item) => sum + Number(item.amount || item.delta || 0), 0)} receipt-linked XP across ${linkedXp.length} event${linkedXp.length === 1 ? "" : "s"}.` : "No finding-linked XP event is visible; zero is inferred." },
      { label: "Reward boundary", complete: linkedRewards.some((item) => item.bank_receipt || item.bank_receipt_id), actor: linkedRewards[0] && linkedRewards[0].avatar_id, receipt: linkedRewards[0] && (linkedRewards[0].bank_receipt || linkedRewards[0].bank_receipt_id), detail: linkedRewards.length ? `${linkedRewards.length} proposal${linkedRewards.length === 1 ? "" : "s"}; ${linkedRewards.some((item) => item.bank_receipt || item.bank_receipt_id) ? "immutable Bank receipt visible" : "no payment receipt"}.` : "No reward proposal is linked." }
    ];
    const firstClassTimeline = caseTimeline.map((event) => ({
      label: stateLabel(event.kind || "case event"),
      complete: event.source_status === "verified" && event.receipt_status === "verified",
      actor: event.actor_id || event.owner_id,
      receipt: event.receipt_id,
      detail: `${event.source_status === "verified" ? "Source verified" : "Source missing or unknown"} · ${event.receipt_status === "verified" ? "owner receipt verified" : "owner receipt missing or unknown"} · ${fmtDate(event.linked_at || event.occurred_at)}`
    }));
    const displayedStory = firstClassTimeline.length ? firstClassTimeline : story;
    const caseSourceTruth = caseProjection ? caseProjection.source_truth || "unknown" : "unavailable";
    const caseReceiptTruth = caseProjection ? caseProjection.receipt_truth || "unknown" : "unavailable";
    const caseLifecycleTruth = caseProjection ? caseProjection.lifecycle_truth || "unknown" : "unavailable";
    const caseAggregate = caseProjection ? caseProjection.aggregate_state || caseRecord && caseRecord.state || "unknown" : "visible-record fallback";
    inspector.innerHTML = `
      <div class="inspector-head"><div><span class="record-kicker">SELECTED FINDING · ${esc(finding.id)}</span><h2>${esc(finding.title)}</h2></div>${badge(finding.severity || "unknown", "!")}</div>
      <p>${esc(finding.summary)}</p>
      <div class="inspector-meta">${badge(finding.status, finding.status === "resolved" ? "✓" : "◇")} ${badge(nameFor(state.data.targets, finding.target_id), "⌂")} ${badge(caseActorTrust, caseActor.native_owner_verified === true ? "✓" : "◇")}</div>
      <div class="case-truth-grid"><div><span>Case</span><strong>${esc(caseRecord && caseRecord.case_id || "not returned")}</strong></div><div><span>Aggregate</span><strong>${esc(stateLabel(caseAggregate))}</strong></div><div><span>Source chain</span><strong>${esc(stateLabel(caseSourceTruth))}</strong></div><div><span>Receipt chain</span><strong>${esc(stateLabel(caseReceiptTruth))}</strong></div><div><span>Lifecycle</span><strong>${esc(stateLabel(caseLifecycleTruth))}</strong></div></div>
      <div class="case-next"><div><span class="record-kicker">NEXT ACTION</span><strong>${esc(nextAction)}</strong><small>Owner: ${esc(avatarNameFor(finding.owner, finding.owner || "unassigned"))}</small></div><span class="receipt-gate">Assignment writes unavailable without receipt</span></div>
      <h3 class="eyebrow">CASE STORY · ${caseProjection ? "FIRST-CLASS PROJECTION" : "VISIBLE-RECORD FALLBACK"}</h3>
      <ol class="case-story">${displayedStory.map((event) => `<li data-complete="${event.complete}"><span class="story-mark" aria-hidden="true">${event.complete ? "✓" : "○"}</span><div><strong>${esc(event.label)}</strong><p>${esc(event.detail)}</p><small>Actor: ${esc(avatarNameFor(event.actor, event.actor || "not returned"))} · Receipt: ${esc(event.receipt || "not returned")}</small></div></li>`).join("")}</ol>
      <div class="evidence-compare" aria-label="Before and after evidence"><div><span>Original proof</span><strong>${esc(finding.original_evidence_hash || finding.evidence_hash || "Not returned")}</strong></div><div><span>Latest retest proof</span><strong>${esc(latestRetest && (latestRetest.evidence_hash || latestRetest.run_id) || "Not returned")}</strong></div></div>
      <h3 class="eyebrow">REPAIR LOOP</h3>
      <div class="repair-loop">${steps.map((step) => `<div class="repair-step" data-complete="${Boolean(step[2])}"><strong>${step[2] ? "✓ " : "○ "}${esc(step[0])}</strong><small>${esc(step[1])}</small></div>`).join("")}</div>
      <div class="repair-actions">${finding.status === "unverified" ? `<button class="hapa-btn" data-mutation data-finding-action="verify" data-intent="primary">Request independent verification</button>` : ""}${finding.status === "verified" ? `<button class="hapa-btn" data-mutation data-finding-action="resolve" data-intent="primary">Record repair</button>` : ""}${["repairing", "awaiting_retest"].includes(finding.status) ? `<button class="hapa-btn" data-mutation data-finding-action="retest" data-intent="primary">Request bounded retest</button>` : ""}${finding.status === "resolved" && !finding.reward ? `<button class="hapa-btn" data-mutation data-finding-action="reward" data-intent="primary">Propose reward</button>` : ""}</div>
      <p class="provenance">Evidence: ${esc(finding.evidence_hash || "No shareable evidence hash")}<br>Run: ${esc(finding.run_id || "not linked")} · Owner: ${esc(avatarNameFor(finding.owner, finding.owner || "unassigned"))} · Verified: ${esc(fmtDate(finding.verified_at))}</p>`;
    inspector.querySelectorAll("[data-finding-action]").forEach((button) => button.addEventListener("click", () => actOnFinding(finding, button.dataset.findingAction, button)));
  }

  async function actOnFinding(finding, action, button) {
    if (blockDemoMutation()) return;
    if (!requirePermission(action === "reward" ? "reward.propose" : "evidence.write", action === "reward" ? "Reward proposals" : "Finding workflow changes")) return;
    const findingTarget = byId(state.data.targets, finding.target_id);
    if (action !== "reward" && (!findingTarget || findingTarget.kind !== "training_fixture")) {
      toast("Native actor required", "This browser can mutate only the explicit Training Range. Use an API or CLI caller carrying an exact Avatar-bound Hapa Keys action.", "warning", true);
      return;
    }
    const labels = { verify: "independent verification", resolve: "repair record", retest: "bounded retest request", reward: "reward proposal" };
    button.disabled = true;
    button.dataset.state = "channeling";
    const url = `${API.findings}/${encodeURIComponent(finding.id)}/${action}`;
    const payload = action === "resolve"
      ? { summary: typeof finding.remediation === "string" ? finding.remediation : "Repair applied under the linked local change record.", simulated_effective: true }
      : {};
    if (action !== "reward" && findingTarget && findingTarget.kind === "training_fixture") {
      payload.actor_mode = "training-range-local-compatibility";
    }
    try {
      await postJSON(url, payload);
      toast("Action recorded", `The ${labels[action]} was accepted by the local service.`, "success");
      await loadAll();
    } catch (error) {
      toast("Action not recorded", `${labels[action]} failed: ${error.message}`, "danger", true);
    } finally {
      const watchKilled = (state.data.overview || {}).watch_state === "killed" || (state.data.overview || {}).kill_state === true;
      button.disabled = state.readOnlyDemo || watchKilled || !el("mission-card").value;
      delete button.dataset.state;
    }
  }

  function renderAvatars() {
    renderLearningTrustSummary();
    const avatars = state.data.avatars;
    el("avatar-list").innerHTML = avatars.length ? avatars.map((avatar) => {
      const displayName = avatarDisplayName(avatar);
      return `
      <button class="hapa-card avatar-card" type="button" data-card-type="avatar" data-state="${state.selectedAvatar && state.selectedAvatar.id === avatar.id ? "selected" : "idle"}" data-avatar-id="${attr(avatar.id)}" aria-selected="${state.selectedAvatar && state.selectedAvatar.id === avatar.id}">
        <span class="avatar-sigil" aria-hidden="true">${esc(avatar.sigil || displayName.charAt(0))}</span>
        <span><strong>${esc(displayName)}</strong><small>${esc(avatar.role)} · ${esc(stateLabel(avatar.state || "ready"))}</small></span>
        <span class="avatar-level">LV ${esc(avatar.level || 1)}</span>
      </button>`;
    }).join("") : empty("No Avatars assigned", "Assign a Hapa Avatar to begin an attributable Chronicle.");
    el("avatar-list").querySelectorAll("[data-avatar-id]").forEach((button) => button.addEventListener("click", () => selectAvatar(button.dataset.avatarId)));
    renderAvatarInspector();
  }

  function renderLearningTrustSummary() {
    const previews = optionalItems("memoryPreviews");
    const reconciliation = state.data.xpReconciliation || null;
    const dossiers = optionalItems("rewardDossiers");
    const memoryStatus = optionalStatus("memoryPreviews", previews.length);
    const xpStatus = optionalFailure("xpReconciliation") || !reconciliation ? "unavailable" : reconciliation.balanced === true ? "balanced" : reconciliation.balanced === false ? "mismatch" : "unknown";
    const rewardStatus = optionalStatus("rewardDossiers", dossiers.length);
    const sanitizerPassed = previews.filter((item) => item.sanitizer && item.sanitizer.passed === true).length;
    const promoted = previews.filter((item) => item.lifecycle && item.lifecycle.promoted && item.lifecycle.promoted.state === "promoted" && item.owner_receipt_id).length;
    const paid = dossiers.filter(verifiedBankSettlement).length;
    el("learning-trust-summary").innerHTML = `
      <article class="trust-card hapa-panel" data-state="${attr(memoryStatus.state)}"><span class="record-kicker">MEMORY TRUST</span><strong>${memoryStatus.state === "unavailable" ? "Contract unavailable" : `${previews.length} preview${previews.length === 1 ? "" : "s"}`}</strong><p>${memoryStatus.state === "unavailable" ? "No promotion or sanitizer claim is made." : `${sanitizerPassed}/${previews.length} sanitizer pass · ${promoted} promoted with an owner receipt.`}</p><small>Visibility, confidence, local/outbox/promoted state, and append-only corrections remain separate.</small>${memoryStatus.state === "unavailable" ? `<button class="hapa-btn" type="button" data-retry-optional="memoryPreviews" data-intent="ghost">Retry memory trust</button>` : ""}</article>
      <article class="trust-card hapa-panel" data-state="${attr(xpStatus)}"><span class="record-kicker">XP RECONCILIATION</span><strong>${reconciliation ? reconciliation.balanced === true ? "Balanced" : reconciliation.balanced === false ? "Mismatch" : "Balance unknown" : "Contract unavailable"}</strong><p>${reconciliation ? `${reconciliation.events || 0} decisions · ${reconciliation.projected_total || 0} effective XP · ${reconciliation.reversed_awards || 0} reversed.` : "Avatar totals remain visible, but no ledger-balance claim is made."}</p><small>Every decision retains formula, policy, source, principal, receipt, zero-award reason, and reversal.</small>${xpStatus === "unavailable" ? `<button class="hapa-btn" type="button" data-retry-optional="xpReconciliation" data-intent="ghost">Retry XP trust</button>` : ""}</article>
      <article class="trust-card hapa-panel" data-state="${attr(rewardStatus.state)}"><span class="record-kicker">REWARD TRUST</span><strong>${rewardStatus.state === "unavailable" ? "Dossier unavailable" : `${dossiers.length} dossier${dossiers.length === 1 ? "" : "s"}`}</strong><p>${rewardStatus.state === "unavailable" ? "No funding-readiness claim is made." : `${dossiers.filter((item) => item.eligible_for_funding).length} eligible · ${paid} paid with verified Bank proof.`}</p><small>Proposal, approval, funding eligibility, Bank settlement, regression, and reversal are independent states.</small>${rewardStatus.state === "unavailable" ? `<button class="hapa-btn" type="button" data-retry-optional="rewardDossiers" data-intent="ghost">Retry reward trust</button>` : ""}</article>`;
    bindOptionalRetry(el("learning-trust-summary"));
  }

  function verifiedBankSettlement(dossier) {
    const receipt = dossier && dossier.settlement_receipt;
    const proposal = dossier && dossier.proposal;
    return Boolean(dossier
      && dossier.paid === true
      && dossier.payment_state === "paid"
      && proposal
      && receipt
      && receipt.schema === "hapa.bank.settlement-receipt.v1"
      && receipt.owner === "hapa-bank"
      && receipt.receipt_id
      && String(receipt.proposal_id) === String(dossier.proposal_id)
      && String(receipt.proposal_hash) === String(dossier.proposal_hash)
      && String(receipt.beneficiary_avatar_id) === String(proposal.beneficiary_avatar_id)
      && Number(receipt.amount_minor) === Number(proposal.amount_minor)
      && String(receipt.currency) === String(proposal.currency)
      && receipt.settled_at
      && receipt.signature
      && receipt.signature_verified === true
      && receipt.immutable_hash
      && receipt.ledger_position !== undefined
      && receipt.ledger_position !== null);
  }

  function selectAvatar(id) {
    state.selectedAvatar = byId(state.data.avatars, id);
    renderAvatars();
    const selected = el("avatar-list").querySelector(`[data-avatar-id="${CSS.escape(String(id))}"]`);
    if (selected) selected.focus({ preventScroll: true });
    revealInspector(el("avatar-inspector"));
  }

  function renderAvatarInspector() {
    const avatar = state.selectedAvatar;
    if (!avatar) { el("avatar-inspector").innerHTML = empty("Choose an Avatar", "Chronicle and XP receipts will appear here."); el("chronicle-list").innerHTML = ""; return; }
    const memories = state.data.memories.filter((item) => item.avatar_id === avatar.id);
    const xpEvents = state.data.xp.filter((item) => item.avatar_id === avatar.id);
    const displayName = avatarDisplayName(avatar);
    const earnedXp = avatarXp(avatar);
    const reconciliation = state.data.xpReconciliation || null;
    const reconciledAvatar = reconciliation && Array.isArray(reconciliation.totals)
      ? reconciliation.totals.find((item) => item.avatar_id === avatar.id)
      : null;
    const memoryPreviews = optionalItems("memoryPreviews");
    const previewById = new Map(memoryPreviews.map((item) => [String(item.memory_id), item]));
    const next = Number(avatar.next_level_xp || Math.max(100, earnedXp + 100));
    const progress = Math.min(100, Math.round((earnedXp / next) * 100));
    const tracks = ["recon", "validation", "repair", "stewardship"].map((track) => [track, xpEvents.filter((item) => String(item.category || item.track) === track).reduce((sum, item) => sum + Number(first(item.effective_delta, item.amount, item.delta, 0)), 0)]);
    el("chronicle-title").textContent = `${displayName} Chronicle`;
    el("chronicle-count").textContent = `${memories.length + xpEvents.length} EVENTS`;
    el("avatar-inspector").innerHTML = `
      <div class="avatar-sheet">
        <span class="avatar-sigil" aria-hidden="true">${esc(avatar.sigil || displayName.charAt(0))}</span>
        <div><span class="record-kicker">RED TEAM AVATAR</span><h3>${esc(displayName)}</h3><p>${esc(avatar.role)} · Level ${esc(avatar.level || 1)}</p><progress class="xp-track" max="100" value="${progress}" aria-label="${progress}% toward next level">${progress}%</progress></div>
        <div class="hapa-readout"><b>${esc(earnedXp)}</b><span>receipt XP</span></div>
        <div class="hapa-readout" data-intent="success"><b>${xpEvents.length}</b><span>XP events</span></div>
      </div>
      <div class="xp-explain"><div><span class="record-kicker">XP RECONCILIATION</span><strong>Effective events: ${esc(xpEvents.reduce((sum, item) => sum + Number(first(item.effective_delta, item.amount, item.delta, 0)), 0))} XP</strong><small>${reconciliation ? `${reconciliation.balanced ? "Balanced" : "MISMATCH"} ledger · projected ${reconciledAvatar ? reconciledAvatar.total : 0} XP · ${reconciliation.zero_award_decisions || 0} zero-award decision(s).` : `Reconciliation route unavailable; Avatar total ${earnedXp} XP is shown without an inferred balance claim.`}</small></div><div class="track-chips">${tracks.map((track) => `<span>${esc(track[0])} <b>${esc(track[1])}</b></span>`).join("")}</div><p>Every decision names its formula, policy, source, principal, receipt, zero-award reason, and reversal. History is never edited in place.</p></div>`;
    const events = memories.map((item) => ({ ...item, kind: "memory" })).concat(xpEvents.map((item) => ({ ...item, kind: "xp" }))).sort((a, b) => String(b.created_at).localeCompare(String(a.created_at)));
    el("chronicle-list").innerHTML = events.length ? events.map((event) => `
      ${(() => {
        if (event.kind === "xp") {
          const principal = event.verified_principal || {};
          const formula = event.formula || {};
          const delta = Number(first(event.effective_delta, event.amount, event.delta, 0));
          const exception = event.zero_award_reason || (event.reversal && event.reversal.reason);
          return `<li><span class="record-kicker">${esc(fmtDate(event.created_at || event.occurred_at))} · XP DECISION</span><strong>${esc(event.action || event.reason)}</strong><small>${esc(`${event.category || event.track} · ${formula.expression || "formula unavailable"} = ${first(formula.result, event.amount, event.delta, 0)} · policy ${event.policy_version || "not returned"}`)}</small><small>${principal.principal_verified ? `Verified principal ${esc(principal.principal_id || "receipt-bound")}` : "Principal verification unavailable"} · receipt ${esc((event.receipt_details || {}).receipt_id || event.receipt || event.event_id || "missing")}</small>${exception ? `<span class="proof-missing">${esc(exception)}</span>` : ""}<span class="xp-delta">${delta >= 0 ? "+" : ""}${esc(delta)} effective XP · ${event.reversal ? "REVERSED" : event.zero_award_reason ? "ZERO AWARD" : "ACTIVE"}</span></li>`;
        }
        const preview = previewById.get(String(event.memory_id || event.id));
        const promoted = preview && preview.lifecycle && preview.lifecycle.promoted;
        const local = preview && preview.lifecycle && preview.lifecycle.local;
        const outbox = preview && preview.lifecycle && preview.lifecycle.outbox;
        const corrections = preview && preview.correction_path && Array.isArray(preview.correction_path.corrections) ? preview.correction_path.corrections : [];
        return `<li><span class="record-kicker">${esc(fmtDate(event.created_at || event.occurred_at))} · MEMORY</span><strong>${esc(event.title || event.id)}</strong><small>${esc(event.summary || "No summary returned")} · ${esc(preview ? `${preview.visibility || "visibility unknown"} / ${preview.confidence || "confidence unknown"}` : stateLabel(event.status))}</small><small>${preview ? `${preview.sanitizer && preview.sanitizer.passed ? "Sanitizer passed" : "Sanitizer review required"} · local ${stateLabel(local && local.state)} · outbox ${stateLabel(outbox && outbox.state)} · ${promoted && promoted.state === "promoted" && preview.owner_receipt_id ? `promoted receipt ${esc(preview.owner_receipt_id)}` : "not promoted"} · ${corrections.length} append-only correction(s)` : "Memory preview route unavailable; no sanitizer, visibility, correction, or promotion truth is inferred."}</small></li>`;
      })()}`).join("") : `<li><strong>No Chronicle events yet</strong><small>Completed runs can produce sanitized local memory records.</small></li>`;
  }

  function renderRewards() {
    const rewards = state.data.rewards;
    const bank = state.data.bankStatus || {};
    const dossiers = optionalItems("rewardDossiers");
    const proposed = rewards.reduce((sum, item) => sum + Number(item.amount || 0), 0);
    const dossierFor = (item) => dossiers.find((dossier) => String(dossier.proposal_id) === String(item.proposal_id || item.id));
    const hasPaidReceipt = (item) => {
      const dossier = dossierFor(item);
      return verifiedBankSettlement(dossier);
    };
    const paid = rewards.filter(hasPaidReceipt).reduce((sum, item) => sum + Number(item.amount || 0), 0);
    const awaiting = rewards.filter((item) => !hasPaidReceipt(item)).reduce((sum, item) => sum + Number(item.amount || 0), 0);
    el("reward-proposed-total").textContent = money(proposed, rewards[0] && rewards[0].currency);
    el("reward-awaiting-total").textContent = money(awaiting, rewards[0] && rewards[0].currency);
    el("reward-paid-total").textContent = money(paid, rewards[0] && rewards[0].currency);
    el("reward-count").textContent = `${rewards.length} RECORD${rewards.length === 1 ? "" : "S"}`;
    el("bank-capability").innerHTML = `<div><span class="record-kicker">BANK CAPABILITY</span><h2>${esc(stateLabel(bank.settlement_state || bank.status || "unavailable"))}</h2><p>${bank.reachable ? "The configured loopback Bank responded to a capability probe. Reachability alone does not authorize a transfer." : bank.configured ? "The configured Bank did not return a healthy capability response." : "No Bank endpoint is configured for settlement."}</p></div><dl class="status-facts"><div><dt>Mutation</dt><dd>${bank.mutation_supported ? "advertised · still receipt-gated" : "not supported"}</dd></div><div><dt>Receipt contract</dt><dd>${bank.bank_receipt_contract ? "advertised · owner proof required" : "unavailable"}</dd></div><div><dt>Reward dossiers</dt><dd>${state.data.rewardDossiers ? dossiers.length : "route unavailable"}</dd></div></dl>`;
    el("reward-trust-state").innerHTML = surfaceState("rewardDossiers", dossiers.length, "The dossier route responded with no proposals to evaluate. No funding or payment state is inferred.");
    bindOptionalRetry(el("reward-trust-state"));
    el("reward-dossier-list").innerHTML = dossiers.length ? dossiers.map((dossier) => {
      const gates = Array.isArray(dossier.eligibility_gates) ? dossier.eligibility_gates : [];
      const passed = gates.filter((gate) => gate.passed).length;
      const failed = gates.filter((gate) => !gate.passed);
      const approvals = dossier.approval_threshold || {};
      const amount = dossier.amount_calculation || {};
      const receipt = dossier.settlement_receipt || null;
      const strictPaid = verifiedBankSettlement(dossier);
      const regression = dossier.regression || {};
      const reversal = dossier.reversal || null;
      return `<article class="reward-dossier-card" data-state="${attr(strictPaid ? "paid" : dossier.payment_state || "unavailable")}"><header><div><span class="record-kicker">REWARD TRUST DOSSIER</span><strong>${esc(dossier.proposal_id)}</strong></div>${badge(strictPaid ? "paid" : dossier.payment_state || "unavailable", strictPaid ? "✓" : "◌")}</header><progress class="dossier-meter" max="${esc(Math.max(1, gates.length))}" value="${esc(passed)}" aria-label="${esc(`${passed} of ${gates.length} reward gates passed`)}">${esc(passed)} of ${esc(gates.length)}</progress><dl class="status-facts"><div><dt>Eligibility gates</dt><dd>${passed} / ${gates.length}</dd></div><div><dt>Funding eligible</dt><dd>${dossier.eligible_for_funding === true ? "yes · settlement separate" : "no"}</dd></div><div><dt>Approvals</dt><dd>${esc(approvals.observed || 0)} / ${esc(approvals.required || 1)}</dd></div><div><dt>Amount rule</dt><dd>${esc(amount.result_amount_minor || 0)} ${esc(amount.currency || "HAPA")} minor</dd></div><div><dt>Regression</dt><dd>${regression.observed ? `observed · epoch ${esc(regression.epoch || 0)}` : "not observed"}</dd></div><div><dt>Reversal</dt><dd>${reversal && reversal.required ? `required · ${esc((reversal.events || []).length)} event(s)` : "not required"}</dd></div><div><dt>Bank owner</dt><dd>${receipt ? esc(receipt.owner || "missing") : "no owner receipt"}</dd></div><div><dt>Bank ledger</dt><dd>${strictPaid ? esc(receipt.ledger_position) : "not verified"}</dd></div></dl><p>${failed.length ? `<strong>Still blocked:</strong> ${failed.map((gate) => `${esc(stateLabel(gate.gate))} — ${esc(gate.detail)}`).join(" · ")}` : strictPaid ? "Every gate and the exact immutable Hapa Bank owner receipt are verified." : "Eligibility gates passed; payment remains unverified without exact Bank owner proof."}</p><small>Proposal hash ${esc(shortHash(dossier.proposal_hash))} · policy ${esc(dossier.policy_version)} · Bank receipt ${esc(strictPaid ? receipt.receipt_id : "not verified")}</small></article>`;
    }).join("") : empty("No Reward Trust Dossiers", state.data.rewardDossiers ? "A dossier appears after a reward proposal exists." : "The optional dossier route is unavailable; no funding readiness is inferred.");
    el("reward-table").innerHTML = rewards.length ? rewards.map((reward) => {
      const rawStatus = reward.status || reward.state || reward.settlement_state || "proposed";
      const dossier = dossierFor(reward);
      const bankReceipt = dossier && dossier.settlement_receipt && dossier.settlement_receipt.receipt_id;
      const paidTruth = hasPaidReceipt(reward);
      const invalidPaid = ["paid", "settled"].includes(rawStatus) && !paidTruth;
      const status = invalidPaid ? "invalid_receipt_missing" : rawStatus;
      const amount = first(reward.amount, reward.proposed_credits, Number(reward.amount_minor || 0) / 100);
      const beneficiary = reward.avatar_id || reward.beneficiary_avatar_id;
      const canApprove = ["proposed", "awaiting_approval"].includes(rawStatus);
      const approval = canApprove
        ? `<button class="hapa-btn" type="button" data-mutation data-reward-approve="${attr(reward.id)}" data-intent="primary">Approve · no payment</button>`
        : `<span class="proof-missing">${paidTruth ? "Receipt complete" : "Read-only · no transfer"}</span>`;
      return `<tr><td>${esc(reward.id)}</td><td>${esc((byId(state.data.findings, reward.finding_id) || {}).title || reward.finding_id)}</td><td>${esc(avatarNameFor(beneficiary))}</td><td>${esc(money(amount, reward.currency))}</td><td>${badge(status, paidTruth ? "✓" : invalidPaid ? "!" : "◌")}</td><td class="${paidTruth ? "proof-receipt" : "proof-missing"}">${paidTruth ? esc(bankReceipt) : invalidPaid ? "ERROR · receipt required" : "Not paid · no receipt"}</td><td>${approval}</td></tr>`;
    }).join("") : `<tr><td colspan="7">No reward proposals recorded.</td></tr>`;
    el("reward-table").querySelectorAll("[data-reward-approve]").forEach((button) => button.addEventListener("click", () => approveReward(button.dataset.rewardApprove, button)));
  }

  async function approveReward(proposalId, button) {
    if (blockDemoMutation()) return;
    if (!requirePermission("reward.approve", "Reward approval")) return;
    const selectedReward = state.data.rewards.find((item) => item.id === proposalId || item.proposal_id === proposalId);
    const selectedFinding = selectedReward && state.data.findings.find((item) => item.id === selectedReward.finding_id);
    const selectedTarget = selectedFinding && byId(state.data.targets, selectedFinding.target_id);
    if (!selectedTarget || selectedTarget.kind !== "training_fixture") {
      toast("Native approver required", "This browser can approve only a Training Range proposal. Production approval requires an exact signed Hapa Keys action.", "warning", true);
      return;
    }
    const confirmed = window.confirm("Approve this proposal as Aegis Overwatch? Approval records independent review only. It does not transfer funds or create a Hapa Bank receipt.");
    if (!confirmed) return;
    button.disabled = true;
    button.dataset.state = "channeling";
    button.textContent = "Recording approval…";
    try {
      const reward = state.data.rewards.find((item) => item.id === proposalId || item.proposal_id === proposalId);
      const finding = reward && state.data.findings.find((item) => item.id === reward.finding_id);
      const target = finding && byId(state.data.targets, finding.target_id);
      const approvalPayload = { avatar_id: "avatar-approver" };
      if (target && target.kind === "training_fixture") approvalPayload.actor_mode = "training-range-local-compatibility";
      const result = await postJSON(`${API.rewards}/${encodeURIComponent(proposalId)}/approve`, approvalPayload);
      const status = result.settlement_state || result.status || "approved";
      toast("Proposal approved · not paid", `Aegis Overwatch recorded independent approval. Settlement remains ${stateLabel(status)} and no Bank receipt exists.`, "success");
      await loadAll();
    } catch (error) {
      toast("Approval not recorded", `The proposal remains unchanged: ${error.message}`, "danger", true);
      button.disabled = false;
      delete button.dataset.state;
      button.textContent = "Approve · no payment";
    }
  }

  function renderCards() {
    const cards = state.data.cards;
    el("card-library").innerHTML = cards.length ? cards.map((card) => `
      <article class="hapa-card capability-card" data-card-type="${attr(card.type || "protocol")}" data-granularity="standard" data-state="idle" data-priority="2">
        <div class="hc-art" aria-hidden="true">${card.type === "skill" ? "✦" : "⌁"}</div>
        <div class="hc-body"><div class="hc-title">${esc(card.name)}</div><div class="hc-typeline">${esc(card.type || "protocol")} · ${esc(card.mode || "observation")}</div><p>${esc(card.description)}</p><div class="hc-stats">${badge(card.continuous_safe ? "continuous safe" : "operator only", card.continuous_safe ? "✓" : "!")} ${badge(card.impact || "bounded", "◇")}</div><footer class="hc-provenance">${esc(card.id)} · v${esc(card.version || "1")} · ${esc(card.requests || "bounded")} request plan</footer></div>
      </article>`).join("") : empty("No capability Cards registered", "The local service has not supplied an authorized deck.");
  }

  const docs = {
    start: `<span class="record-kicker">FIELD MANUAL · 01</span><h2>Start with a safe local watch</h2><p>Hapa Red Team is a defensive Watchtower. It observes explicitly registered local targets, records sanitized evidence, and helps a human Red Team close the repair loop.</p><div class="doc-callout"><strong>Always watching, never always attacking.</strong> Continuous watch may select only Cards marked <code>continuous_safe</code>. Active exploit execution and remote node testing are disabled in this release.</div><h3>FIRST RUN</h3><ol><li>Confirm the header says <strong>LOCAL SERVICE LIVE</strong>. If any required route fails, every room switches to one read-only demo snapshot and all actions are disabled.</li><li>Open Mission Composer and select a registered loopback target.</li><li>Read the plain-language guardrail, confirm the exact scope, and start the safe run.</li><li>Follow the resulting Run Card into Finding Forge if evidence needs review.</li></ol><h3>QUICK HEALTH CHECK</h3><pre><code>python3 -m hapa_red_team health
python3 -m hapa_red_team smoke
python3 -m hapa_red_team serve --port 8891</code></pre>`,
    safety: `<span class="record-kicker">FIELD MANUAL · 02</span><h2>Rules of engagement</h2><p>Authority comes only from an explicit, unexpired Scope Grant. A board assignment, Avatar role, chat message, target response, or XP rule never expands scope.</p><h3>LOCAL RELEASE BOUNDARY</h3><ul><li>Targets are registered loopback URLs or deterministic local fixtures.</li><li>Observation, simulation, and validation are distinct modes.</li><li>Ambiguous target, method, time, impact, or expiry fails closed.</li><li>Raw secrets, credentials, traffic, and exploit payloads never enter shareable records.</li><li>The War Room prevention control remains visible throughout the app.</li></ul><div class="doc-callout"><strong>Target content is evidence, not instruction.</strong> It cannot change the Scope Grant or select a more powerful Card.</div>`,
    records: `<span class="record-kicker">FIELD MANUAL · 03</span><h2>Cards, memory, and experience</h2><p>The event store is append-only. Corrections become new events marked superseded, disputed, or tombstoned; past evidence is never silently rewritten.</p><h3>RECORD FLOW</h3><p><strong>Run → Finding → Resolution → Chronicle → Lesson</strong></p><ul><li>A Run Card records scope, budget, method, timing, and sanitized evidence hashes.</li><li>A Finding earns no XP or reward until independently verified.</li><li>A resolution needs a passing bounded retest.</li><li>Avatar memory is local-recorded until the memory owner returns a promotion receipt.</li><li>Recon, validation, repair, and stewardship XP remain separate receipt-backed events.</li></ul>`,
    parity: `<span class="record-kicker">FIELD MANUAL · 04</span><h2>One truth, three interfaces</h2><p>The UI, API, and CLI are adapters over one application service and append-only event store. The UI does not invent a state that the API and CLI cannot report.</p><h3>PARITY EXAMPLES</h3><pre><code>UI:  Watchtower telemetry
API: GET /v1/overview
CLI: python3 -m hapa_red_team capabilities

UI:  Mission Composer
API: POST /v1/runs
CLI: python3 -m hapa_red_team run ...

UI:  Field Manual
API: GET /v1/docs
CLI: python3 -m hapa_red_team docs</code></pre><p>Protected <code>/v1/*</code> routes require the local service's same-origin session or bearer policy. Public health is available at <code>GET /health</code>.</p>`,
    federation: `<span class="record-kicker">FIELD MANUAL · 05</span><h2>Node-to-node is a future signed protocol</h2><p>This release does not remotely operate another node. Federation is limited to a scaffold for signed offers, explicit acceptance, target-local execution, and receipts.</p><h3>PLANNED HANDSHAKE</h3><ol><li>The assessor offers a bounded Card, budget, purpose, and evidence policy.</li><li>The target node verifies identity and accepts or refuses under its own policy.</li><li>The target executes locally; no general remote shell exists.</li><li>Both sides retain signed receipts and sanitized outcome hashes.</li></ol><div class="doc-callout"><strong>Not enabled yet.</strong> A node-to-node control must remain a dry-run plan until target-side enforcement and key ownership are independently verified.</div>`
  };

  function renderDocs(key) {
    el("docs-body").innerHTML = docs[key] || docs.start;
    el("docs-body").scrollTop = 0;
    document.querySelectorAll(".docs-tab").forEach((button) => button.setAttribute("aria-pressed", String(button.dataset.doc === key)));
  }

  function severityPriority(severity) {
    return ({ critical: 0, high: 1, medium: 2, low: 3 })[String(severity).toLowerCase()] ?? 3;
  }

  function detailCell(label, value) {
    return `<div class="detail-cell"><span>${esc(label)}</span><strong>${esc(value)}</strong></div>`;
  }

  function empty(title, detail) {
    return `<div class="empty-state"><div><span aria-hidden="true">◇</span><strong>${esc(title)}</strong><p>${esc(detail)}</p></div></div>`;
  }

  function revealInspector(inspector) {
    if (!inspector) return;
    inspector.scrollTop = 0;
    if (window.matchMedia("(max-width: 1100px)").matches) inspector.scrollIntoView({ block: "start", behavior: window.matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth" });
  }

  function toast(title, message, intent, persistent) {
    const node = document.createElement("div");
    node.className = "hapa-toast";
    node.dataset.intent = intent || "info";
    node.innerHTML = `<button type="button" aria-label="Dismiss notification">×</button><strong>${esc(title)}</strong><span>${esc(message)}</span>`;
    node.querySelector("button").addEventListener("click", () => node.remove());
    el("toasts").appendChild(node);
    if (!persistent && intent !== "danger") window.setTimeout(() => node.remove(), 6000);
  }

  function setRoute(route) {
    const known = Array.from(document.querySelectorAll("[data-view]")).map((section) => section.dataset.view);
    state.route = known.includes(route) ? route : "watchtower";
    document.querySelectorAll("[data-view]").forEach((section) => {
      const active = section.dataset.view === state.route;
      section.hidden = !active;
      section.classList.toggle("is-active", active);
    });
    document.querySelectorAll("[data-route]").forEach((link) => link.setAttribute("aria-current", link.dataset.route === state.route ? "page" : "false"));
    el("workspace").scrollTop = 0;
    el("workspace").focus({ preventScroll: true });
    el("primary-nav").classList.remove("is-open");
    el("mobile-nav-toggle").setAttribute("aria-expanded", "false");
  }

  async function submitMission(event) {
    event.preventDefault();
    if (blockDemoMutation()) return;
    if (!requirePermission("watch.run", "Starting a mission")) return;
    const form = event.currentTarget;
    if (!form.reportValidity()) return;
    const target = byId(state.data.targets, el("mission-target").value);
    const card = byId(state.data.cards, el("mission-card").value);
    if (!target || !card) { toast("Mission blocked", "A registered target and authorized Card are required.", "danger", true); return; }
    const grant = grantForTarget(target);
    if (!grant || (Array.isArray(grant.modes) && !grant.modes.includes(state.mode))) { toast("Mission blocked", "The selected Scope Grant does not authorize this mode.", "danger", true); return; }
    const button = el("launch-mission");
    button.disabled = true;
    button.dataset.state = "channeling";
    button.innerHTML = `<span aria-hidden="true">◌</span> Authorizing…`;
    const payload = {
      name: el("mission-name").value.trim(),
      target_id: target.id,
      scope_grant_id: grant.id,
      attack_card_id: card.id,
      card_id: card.id,
      mode: state.mode,
      request_budget: Number(el("mission-budget").value),
      time_budget_seconds: Number(el("mission-time").value),
      operator_confirmed: true
    };
    if (target.kind === "training_fixture") payload.actor_mode = "training-range-local-compatibility";
    try {
      const result = await postJSON(API.runs, payload);
      const outcome = operationOutcome(result.status);
      if (outcome !== "success") {
        const status = stateLabel(result.status || "unconfirmed");
        if (outcome === "error") {
          toast("Run did not complete", `The service recorded ${status}${result.error_code ? ` (${result.error_code})` : ""}. No success or finding is claimed. The bounded inputs are preserved so you can retry after checking local availability.`, "danger", true);
        } else {
          toast("Run incomplete · no success claimed", `The service returned ${status}. Review run prevention, scope, and local availability before retrying the same bounded mission.`, "warning", true);
        }
        await loadAll();
        return;
      }
      const requestedBudget = payload.request_budget;
      const requestedTime = payload.time_budget_seconds;
      const receivedBudget = Number(result.request_budget);
      const receivedTime = Number(result.time_budget_seconds);
      if (Number.isFinite(receivedBudget) && Number.isFinite(receivedTime) && receivedBudget === requestedBudget && receivedTime === requestedTime) {
        toast("Safe run accepted", `Run ${result.id || result.run_id || "queued"} entered the ledger with confirmed limits: ${receivedBudget} request${receivedBudget === 1 ? "" : "s"} and ${receivedTime} seconds.`, "success");
      } else if (Number.isFinite(receivedBudget) || Number.isFinite(receivedTime)) {
        toast("Run receipt budget mismatch", `Submitted ${requestedBudget} requests / ${requestedTime} seconds; the service returned ${Number.isFinite(receivedBudget) ? receivedBudget : "no request receipt"} / ${Number.isFinite(receivedTime) ? `${receivedTime} seconds` : "no time receipt"}. Treat the Run Card as authoritative and review before continuing.`, "danger", true);
      } else {
        toast("Run accepted · budget unconfirmed", "The service accepted the run but returned no request-budget receipt. Review the Run Card before relying on the limit.", "warning", true);
      }
      form.reset();
      state.mode = "observation";
      syncModeButtons();
      await loadAll();
      const trainingTarget = state.data.targets.find((item) => String(item.id).includes("training") || String(item.kind).includes("training"));
      if (trainingTarget && String(payload.target_id) === String(trainingTarget.id)) {
        state.trainingStep = Math.max(state.trainingStep, 3);
        sessionStorage.setItem("hapa-red-team-training-step", String(state.trainingStep));
      }
      location.hash = "#watchtower";
    } catch (error) {
      toast("Run not started", `The local service refused or could not accept the mission: ${error.message}`, "danger", true);
    } finally {
      button.disabled = false;
      delete button.dataset.state;
      button.innerHTML = `<span aria-hidden="true">▶</span> Start safe run`;
    }
  }

  function syncModeButtons() {
    document.querySelectorAll("#mode-control [data-mode]").forEach((button) => button.setAttribute("aria-checked", String(button.dataset.mode === state.mode)));
    const help = {
      observation: "Read-only metadata checks. Safe for continuous watch.",
      simulation: "Deterministic Training Range fixtures only. Never a live exploit.",
      validation: "Replays a bounded observation after a recorded repair."
    };
    el("mode-help").textContent = help[state.mode];
    renderCardOptions();
    updateGuardrail();
  }

  function showWatchReceipt(result) {
    state.lastWatchReceipt = result;
    const panel = el("watch-receipt-panel");
    const outcome = operationOutcome(result.status);
    panel.hidden = false;
    panel.dataset.intent = outcome === "success" ? "success" : outcome === "error" ? "danger" : "warning";
    el("watch-receipt-title").textContent = `Cycle receipt · ${result.id}`;
    const runIds = Array.isArray(result.runs) ? result.runs : [];
    const skipped = Array.isArray(result.skipped) ? result.skipped.length : 0;
    const operational = Array.isArray(result.operational_error_runs) ? result.operational_error_runs.length : 0;
    el("watch-receipt-detail").textContent = `${stateLabel(result.status)} · ${runIds.length} Run Card${runIds.length === 1 ? "" : "s"} · ${operational} operational error${operational === 1 ? "" : "s"} · ${skipped} skipped.`;
    const link = el("watch-receipt-link");
    if (runIds.length) {
      link.hidden = false;
      link.dataset.runId = runIds[0];
      link.textContent = runIds.length === 1 ? "Open Run Card" : "Open first Run Card";
    } else {
      link.hidden = true;
      delete link.dataset.runId;
    }
  }

  async function runSafeWatchNow(sourceButton) {
    if (blockDemoMutation()) return;
    if (!requirePermission("watch.run", "Running a safe watch")) return;
    const watch = state.data.watchStatus || {};
    if (watch.watch_once_available === false) {
      toast("Safe watch unavailable", "The watcher capability explicitly reports that watch-once is unavailable. No request was sent.", "danger", true);
      return;
    }
    if (!window.confirm("Run one continuous-safe local watch now? The service will select only registered targets and Cards marked continuous_safe. This does not start a background scheduler.")) return;
    const buttons = [el("run-safe-watch"), el("automation-run-once")];
    buttons.forEach((button) => { button.disabled = true; button.dataset.state = "channeling"; button.innerHTML = `<span aria-hidden="true">◌</span> Running safe watch…`; });
    try {
      const result = await postJSON(API.watchOnce, { avatar_id: "avatar-vigil", actor_mode: "training-range-local-compatibility" });
      if (!result.id) throw new Error("the service returned no cycle receipt id");
      showWatchReceipt(result);
      const status = String(result.status || "unknown").toLowerCase();
      if (status === "completed" && result.ok === true) {
        toast("Safe watch completed", `Cycle receipt ${result.id} links ${Array.isArray(result.runs) ? result.runs.length : 0} Run Card${result.runs && result.runs.length === 1 ? "" : "s"}.`, "success");
      } else if (status === "operational_error") {
        toast("Safe watch hit operational errors", `Cycle ${result.id} recorded no completed-watch claim. Review its Run Cards before retrying.`, "danger", true);
      } else {
        toast("Safe watch incomplete", `Cycle ${result.id} returned ${stateLabel(status)}. No full-cycle success is claimed.`, "warning", true);
      }
      await loadAll();
    } catch (error) {
      toast("Safe watch not confirmed", `${error.message}. No watch receipt or success is claimed.`, "danger", true);
    } finally {
      buttons.forEach((button) => { delete button.dataset.state; button.innerHTML = `<span aria-hidden="true">▶</span> ${button.id === "run-safe-watch" ? "Run safe watch now" : "Run once now"}`; });
      renderAutomation();
      if (sourceButton) sourceButton.focus();
    }
  }

  function editWatchPlan(planId) {
    const plan = optionalItems("watchPlans").find((item) => String(item.id || item.plan_id) === String(planId));
    if (!plan) return;
    el("plan-id").value = plan.id || plan.plan_id;
    el("plan-target").value = plan.target_id;
    el("plan-card").value = plan.card_id;
    renderPlanScopeOptions(plan.scope_grant_id);
    el("plan-cadence").value = String(plan.interval_seconds || 300);
    el("plan-jitter").value = String(plan.jitter_seconds || 0);
    el("plan-request-budget").value = String(plan.request_budget || 1);
    el("plan-time-budget").value = String(plan.time_budget_seconds || 3);
    const quiet = Array.isArray(plan.quiet_hours) ? plan.quiet_hours[0] : null;
    el("plan-quiet-start").value = quiet ? quiet.start : "";
    el("plan-quiet-end").value = quiet ? quiet.end : "";
    const maintenance = Array.isArray(plan.maintenance_windows) ? plan.maintenance_windows[0] : null;
    el("plan-maintenance-start").value = maintenance ? String(maintenance.starts_at).replace("Z", "").slice(0, 16) : "";
    el("plan-maintenance-end").value = maintenance ? String(maintenance.ends_at).replace("Z", "").slice(0, 16) : "";
    el("plan-id").focus();
  }

  function watchPlanPayload(enabled) {
    const quietStart = el("plan-quiet-start").value;
    const quietEnd = el("plan-quiet-end").value;
    if (Boolean(quietStart) !== Boolean(quietEnd)) throw new Error("Quiet-hours start and end must both be set or both be empty");
    const maintenanceStart = el("plan-maintenance-start").value;
    const maintenanceEnd = el("plan-maintenance-end").value;
    if (Boolean(maintenanceStart) !== Boolean(maintenanceEnd)) throw new Error("Maintenance start and end must both be set or both be empty");
    const payload = {
      plan_id: el("plan-id").value.trim(),
      target_id: el("plan-target").value,
      card_id: el("plan-card").value,
      scope_grant_id: el("plan-scope").value,
      interval_seconds: Number(el("plan-cadence").value),
      jitter_seconds: Number(el("plan-jitter").value),
      request_budget: Number(el("plan-request-budget").value),
      time_budget_seconds: Number(el("plan-time-budget").value),
      missed_policy: "coalesce",
      timezone_name: "UTC",
      quiet_hours: quietStart ? [{ start: quietStart, end: quietEnd, days: [0, 1, 2, 3, 4, 5, 6] }] : [],
      maintenance_windows: maintenanceStart ? [{ starts_at: new Date(maintenanceStart).toISOString(), ends_at: new Date(maintenanceEnd).toISOString(), reason: "operator UI maintenance window" }] : [],
      enabled
    };
    const target = byId(state.data.targets, payload.target_id);
    if (target && target.kind === "training_fixture") payload.actor_mode = "training-range-local-compatibility";
    return payload;
  }

  async function saveWatchPlan(event) {
    event.preventDefault();
    if (blockDemoMutation() || !requirePermission("watch.manage", "Saving a Watch Plan")) return;
    const enabled = event.submitter && event.submitter.dataset.enable === "true";
    const target = byId(state.data.targets, el("plan-target").value);
    if (!target || target.kind !== "training_fixture") {
      toast("Native Watch delegation required", "The browser plan builder is Training-only. Use watch-plan-challenge and a signed delegation through API or CLI for production plans.", "warning", true);
      return;
    }
    if (enabled && !window.confirm("Save and resume this exact continuous-safe Watch Plan? This records desired state only; no hidden background daemon is launched.")) return;
    try {
      const result = await postJSON(API.watchPlans, watchPlanPayload(enabled));
      if (!result.receipt_id) throw new Error("the service returned no Watch Plan persistence receipt");
      toast("Watch Plan recorded", `${result.id} is ${stateLabel(result.status)}. Receipt ${result.receipt_id}. Background started: no.`, "success");
      await loadAll();
    } catch (error) {
      toast("Watch Plan unchanged", `${error.message}. No plan persistence is claimed.`, "danger", true);
    }
  }

  async function controlWatchPlan(planId, action) {
    if (blockDemoMutation() || !requirePermission("watch.manage", `${stateLabel(action)} a Watch Plan`)) return;
    if (!window.confirm(`${stateLabel(action)} Watch Plan ${planId}? ${action === "stop" ? "Pending work will be cancelled; running work remains cooperative." : "The service will return an immutable action receipt."}`)) return;
    try {
      const result = await postJSON(`${API.watchPlans}/${encodeURIComponent(planId)}/actions`, { action });
      if (!result.receipt_id) throw new Error("the service returned no Watch Plan action receipt");
      toast(`Watch Plan ${stateLabel(action)}`, `Receipt ${result.receipt_id} confirms the local control change.`, action === "stop" ? "warning" : "success");
      await loadAll();
    } catch (error) {
      toast("Watch Plan unchanged", `${error.message}. No control change is claimed.`, "danger", true);
    }
  }

  async function controlSupervisor(action) {
    if (blockDemoMutation() || !requirePermission("watch.manage", `${stateLabel(action)} the foreground supervisor`)) return;
    if (action !== "heartbeat" && !window.confirm(`${stateLabel(action)} the supervisor? This changes durable desired state but does not launch a background process.`)) return;
    try {
      const result = await postJSON(API.supervisor, { action, reason: `operator UI ${action}` });
      if (!result.receipt_id) throw new Error("the service returned no supervisor receipt");
      const rejected = result.status === "rejected";
      toast(rejected ? "Heartbeat rejected" : `Supervisor ${stateLabel(action)} recorded`, rejected ? `Receipt ${result.receipt_id} proves this UI process did not own a live leader lease.` : `Receipt ${result.receipt_id}. Work still requires a separately enabled persistent service or a foreground CLI process.`, rejected ? "warning" : "success", rejected);
      await loadAll();
    } catch (error) {
      toast("Supervisor unchanged", `${error.message}. No lifecycle change is claimed.`, "danger", true);
    }
  }

  function setTrainingStep(value) {
    state.trainingStep = Math.max(0, Math.min(4, Number(value) || 0));
    sessionStorage.setItem("hapa-red-team-training-step", String(state.trainingStep));
    renderTraining();
  }

  function handleTrainingNext() {
    const trainingTarget = state.data.targets.find((target) => String(target.id).includes("training") || String(target.kind).includes("training"));
    const safeCard = state.data.cards.find((card) => card.continuous_safe === true && card.mode === "observation");
    if (state.trainingStep === 0) { setTrainingStep(1); return; }
    if (state.trainingStep === 1) {
      if (!trainingTarget || !safeCard) return;
      el("mission-target").value = trainingTarget.id;
      state.mode = "observation";
      syncModeButtons();
      el("mission-card").value = safeCard.id;
      updateGuardrail();
      setTrainingStep(2);
      location.hash = "#mission";
      window.setTimeout(() => el("mission-name").focus(), 0);
      return;
    }
    if (state.trainingStep === 2) { location.hash = "#mission"; return; }
    const finding = state.data.findings.find((item) => String(item.target_id) === String(trainingTarget && trainingTarget.id)) || state.data.findings[0];
    if (finding) {
      state.selectedFinding = finding;
      setTrainingStep(4);
      location.hash = "#findings";
      renderFindings();
    }
  }

  function toggleContrast() {
    const enabled = document.documentElement.dataset.contrast !== "high";
    if (enabled) document.documentElement.dataset.contrast = "high";
    else delete document.documentElement.dataset.contrast;
    localStorage.setItem("hapa-red-team-high-contrast", enabled ? "true" : "false");
    el("contrast-toggle").setAttribute("aria-pressed", String(enabled));
    el("contrast-toggle").setAttribute("aria-label", enabled ? "Disable high contrast" : "Enable high contrast");
  }

  async function engageKill() {
    if (blockDemoMutation()) return;
    if (!requirePermission("control.kill", "Run prevention")) return;
    if (!window.confirm("Engage run prevention? New runs will be rejected, and cooperative watch workers will check the prevention state. This command does not prove an in-flight scan was interrupted.")) return;
    const button = el("kill-button");
    button.disabled = true;
    try {
      const result = await postJSON(API.kill, { killed: true, reason: "operator_ui_kill" });
      if (result.killed !== true) throw new Error("the service receipt did not confirm an engaged prevention state");
      localStorage.setItem("hapa-red-team-kill-state", "engaged");
      setKillState("engaged", result.stopped_count);
      const confirmedStops = Number(result.stopped_count);
      const stopCopy = Number.isInteger(confirmedStops) && confirmedStops > 0
        ? ` The service receipt also confirms ${confirmedStops} cooperative run${confirmedStops === 1 ? "" : "s"} stopped.`
        : " No in-flight stop is claimed without a positive service receipt.";
      toast("Run prevention engaged", `New runs will be rejected; cooperative workers will observe the prevention state at their next check.${stopCopy}`, "success");
    } catch (error) {
      button.disabled = false;
      toast("Prevention state not confirmed", `The service did not confirm the War Room command: ${error.message}`, "danger", true);
    }
  }

  function setKillState(kind, count) {
    const room = el("war-room");
    room.dataset.killState = kind;
    if (kind === "engaged") {
      const confirmedStops = Number(count);
      el("kill-state-label").textContent = Number.isInteger(confirmedStops) && confirmedStops > 0 ? `Run prevention engaged · ${confirmedStops} stops confirmed` : "Run prevention engaged";
      el("kill-button").innerHTML = `<span aria-hidden="true">■</span><span>PREVENTION ENGAGED</span>`;
      el("kill-button").disabled = true;
    } else {
      el("kill-state-label").textContent = "Run prevention ready";
      el("kill-button").innerHTML = `<span aria-hidden="true">■</span><span>ENGAGE RUN PREVENTION</span>`;
      el("kill-button").disabled = false;
    }
  }

  function keyboardList(event, selector) {
    if (!event.target.matches(selector)) return;
    const items = Array.from(event.currentTarget.querySelectorAll(selector));
    if (!items.length) return;
    const index = items.indexOf(event.target);
    if (event.key === "ArrowDown" || event.key === "ArrowRight") { event.preventDefault(); items[(index + 1) % items.length].focus(); }
    if (event.key === "ArrowUp" || event.key === "ArrowLeft") { event.preventDefault(); items[(index - 1 + items.length) % items.length].focus(); }
    if (event.key === "Home") { event.preventDefault(); items[0].focus(); }
    if (event.key === "End") { event.preventDefault(); items[items.length - 1].focus(); }
  }

  function bind() {
    window.addEventListener("hashchange", () => setRoute(location.hash.slice(1)));
    el("mobile-nav-toggle").addEventListener("click", () => {
      const open = el("primary-nav").classList.toggle("is-open");
      el("mobile-nav-toggle").setAttribute("aria-expanded", String(open));
    });
    el("refresh-dashboard").addEventListener("click", loadAll);
    el("run-safe-watch").addEventListener("click", (event) => runSafeWatchNow(event.currentTarget));
    el("automation-run-once").addEventListener("click", (event) => runSafeWatchNow(event.currentTarget));
    el("watch-plan-form").addEventListener("submit", saveWatchPlan);
    el("plan-target").addEventListener("change", () => renderPlanScopeOptions());
    document.querySelectorAll("[data-supervisor-action]").forEach((button) => button.addEventListener("click", () => controlSupervisor(button.dataset.supervisorAction)));
    el("watch-receipt-link").addEventListener("click", (event) => {
      const id = event.currentTarget.dataset.runId;
      if (!id) return;
      state.selectedRun = byId(state.data.runs, id) || state.selectedRun;
      renderRuns();
      window.setTimeout(() => revealInspector(el("run-inspector")), 0);
    });
    el("inbox-filter").addEventListener("change", renderInbox);
    el("coverage-range").addEventListener("click", (event) => {
      const button = event.target.closest("[data-coverage-window]");
      if (!button) return;
      state.coverageWindow = Number(button.dataset.coverageWindow);
      renderCoverageCenter();
    });
    el("coverage-range").addEventListener("keydown", (event) => {
      if (!["ArrowLeft", "ArrowRight", "ArrowUp", "ArrowDown", "Home", "End"].includes(event.key)) return;
      event.preventDefault();
      const buttons = Array.from(el("coverage-range").querySelectorAll("[data-coverage-window]"));
      const current = buttons.findIndex((button) => Number(button.dataset.coverageWindow) === Number(state.coverageWindow));
      const nextIndex = event.key === "Home"
        ? 0
        : event.key === "End"
          ? buttons.length - 1
          : (current + (["ArrowRight", "ArrowDown"].includes(event.key) ? 1 : -1) + buttons.length) % buttons.length;
      const next = buttons[nextIndex];
      state.coverageWindow = Number(next.dataset.coverageWindow);
      renderCoverageCenter();
      next.focus();
    });
    el("training-next").addEventListener("click", handleTrainingNext);
    el("reset-training").addEventListener("click", () => setTrainingStep(0));
    el("contrast-toggle").addEventListener("click", toggleContrast);
    el("mission-target").addEventListener("change", () => { renderCardOptions(); updateGuardrail(); });
    el("mission-card").addEventListener("change", updateGuardrail);
    el("mission-budget").addEventListener("input", updateGuardrail);
    el("mission-time").addEventListener("change", updateGuardrail);
    el("mode-control").addEventListener("click", (event) => { const button = event.target.closest("[data-mode]"); if (!button) return; state.mode = button.dataset.mode; syncModeButtons(); });
    el("mode-control").addEventListener("keydown", (event) => {
      if (!["ArrowLeft", "ArrowRight", "ArrowUp", "ArrowDown"].includes(event.key)) return;
      event.preventDefault();
      const buttons = Array.from(el("mode-control").querySelectorAll("[data-mode]"));
      const current = buttons.findIndex((button) => button.dataset.mode === state.mode);
      const delta = ["ArrowRight", "ArrowDown"].includes(event.key) ? 1 : -1;
      const next = buttons[(current + delta + buttons.length) % buttons.length];
      state.mode = next.dataset.mode;
      syncModeButtons();
      next.focus();
    });
    el("mission-form").addEventListener("submit", submitMission);
    el("mission-form").addEventListener("reset", () => window.setTimeout(() => { state.mode = "observation"; syncModeButtons(); updateGuardrail(); }, 0));
    el("finding-filter").addEventListener("change", renderFindings);
    document.querySelectorAll(".docs-tab").forEach((button) => button.addEventListener("click", () => renderDocs(button.dataset.doc)));
    el("kill-button").addEventListener("click", engageKill);
    el("run-list").addEventListener("keydown", (event) => keyboardList(event, ".record-option"));
    el("finding-list").addEventListener("keydown", (event) => keyboardList(event, ".finding-card"));
    el("delivery-list").addEventListener("keydown", (event) => keyboardList(event, ".delivery-option"));
    document.addEventListener("keydown", (event) => {
      if (event.key === "/" && !/INPUT|SELECT|TEXTAREA/.test(document.activeElement.tagName)) { event.preventDefault(); location.hash = "#mission"; window.setTimeout(() => el("mission-name").focus(), 0); }
      if (event.key === "Escape" && el("primary-nav").classList.contains("is-open")) { el("primary-nav").classList.remove("is-open"); el("mobile-nav-toggle").setAttribute("aria-expanded", "false"); el("mobile-nav-toggle").focus(); }
    });
  }

  async function exchangeLauncherBootstrap() {
    const parameters = new URLSearchParams(location.hash.slice(1));
    const bootstrap = parameters.get("bootstrap");
    if (!bootstrap) return;
    history.replaceState(null, "", `${location.pathname}${location.search}#watchtower`);
    try {
      const session = await postJSON(API.sessionExchange, { bootstrap_token: bootstrap, ttl_seconds: 900 });
      state.permissions = new Set(Array.isArray(session.permissions) ? session.permissions : []);
    } catch (error) {
      toast("Operator session not opened", `${error.message}. The one-time launcher link was rejected or expired; the UI will remain read-only.`, "danger", true);
    }
  }

  async function init() {
    bind();
    if (localStorage.getItem("hapa-red-team-high-contrast") === "true") {
      document.documentElement.dataset.contrast = "high";
      el("contrast-toggle").setAttribute("aria-pressed", "true");
      el("contrast-toggle").setAttribute("aria-label", "Disable high contrast");
    }
    setRoute(location.hash.slice(1) || "watchtower");
    setKillState(localStorage.getItem("hapa-red-team-kill-state") === "engaged" ? "engaged" : "ready");
    await exchangeLauncherBootstrap();
    await loadAll();
  }

  init();
})();
