"""Static release gates for the dependency-free NeonBlade Watchtower UI."""

from html.parser import HTMLParser
from pathlib import Path
import re
import unittest


ROOT = Path(__file__).resolve().parents[1]
WEB = ROOT / "web"


class MarkupInventory(HTMLParser):
    def __init__(self):
        super().__init__()
        self.ids: list[str] = []
        self.views: set[str] = set()
        self.scripts: list[str] = []
        self.stylesheets: list[str] = []
        self.inline_handlers: list[str] = []
        self.war_room_depth: int | None = None
        self.depth = 0

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        self.depth += 1
        if "id" in attrs:
            self.ids.append(attrs["id"])
        if "data-view" in attrs:
            self.views.add(attrs["data-view"])
        if tag == "script" and attrs.get("src"):
            self.scripts.append(attrs["src"])
        if tag == "link" and attrs.get("rel") == "stylesheet":
            self.stylesheets.append(attrs.get("href", ""))
        self.inline_handlers.extend(key for key in attrs if key.startswith("on"))
        if attrs.get("id") == "war-room":
            self.war_room_depth = self.depth

    def handle_endtag(self, _tag):
        self.depth -= 1


class WatchtowerStaticTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.html = (WEB / "index.html").read_text(encoding="utf-8")
        cls.css = (WEB / "styles.css").read_text(encoding="utf-8")
        cls.js = (WEB / "app.js").read_text(encoding="utf-8")
        cls.inventory = MarkupInventory()
        cls.inventory.feed(cls.html)

    def test_dependency_free_entry_files_exist(self):
        self.assertTrue((WEB / "index.html").is_file())
        self.assertTrue((WEB / "styles.css").is_file())
        self.assertTrue((WEB / "app.js").is_file())
        self.assertEqual(self.inventory.stylesheets, ["/styles.css"])
        self.assertEqual(self.inventory.scripts, ["/app.js"])
        self.assertNotRegex(self.html, r"https?://(?!127\.0\.0\.1)")

    def test_markup_ids_are_unique_and_no_inline_handlers_exist(self):
        duplicates = {item for item in self.inventory.ids if self.inventory.ids.count(item) > 1}
        self.assertEqual(duplicates, set())
        self.assertEqual(self.inventory.inline_handlers, [])

    def test_required_operator_rooms_are_present(self):
        self.assertEqual(
            self.inventory.views,
            {
                "watchtower",
                "inbox",
                "findings",
                "automation",
                "telemetry",
                "avatars",
                "rewards",
                "integrations",
                "mission",
                "training",
                "cards",
                "docs",
            },
        )
        for phrase in (
            "Today",
            "Inbox",
            "Cases",
            "Automation",
            "Telemetry",
            "Squad",
            "Integrations",
            "Mission Composer",
            "Plain-language guardrail",
            "Rewards Chamber",
            "Field Manual",
        ):
            self.assertIn(phrase, self.html)

    def test_war_room_kill_control_is_global_and_persistent(self):
        self.assertIn('id="war-room"', self.html)
        self.assertIn('id="kill-button"', self.html)
        self.assertIn("ENGAGE RUN PREVENTION", self.html)
        self.assertNotIn("STOP ALL RUNS", self.html + self.js)
        self.assertIn('position: fixed', self.css[self.css.index(".war-room {"):])
        self.assertIn('localStorage.setItem("hapa-red-team-kill-state", "engaged")', self.js)
        self.assertIn('kill: "/v1/control/kill"', self.js)
        self.assertIn("does not prove an in-flight scan was interrupted", self.js)
        self.assertIn("No in-flight stop is claimed without a positive service receipt", self.js)
        self.assertIn("confirmedStops > 0", self.js)

    def test_truth_safe_rewards_do_not_conflate_proposal_and_payment(self):
        self.assertIn("Proposed is not paid.", self.html)
        self.assertIn("SETTLEMENT UNAVAILABLE", self.html)
        self.assertIn("bank_receipt", self.js)
        self.assertIn("invalid_receipt_missing", self.js)
        self.assertIn("Not paid · no receipt", self.js)
        self.assertIn("Approve · no payment", self.js)
        self.assertIn("It does not transfer funds or create a Hapa Bank receipt", self.js)
        self.assertIn("/approve", self.js)

    def test_hapa_native_avatar_call_signs_are_present(self):
        for name in (
            "Vigil Scout",
            "Red Reaper",
            "Green Healer",
            "BLUE.NULL Warden",
            "Aegis Overwatch",
        ):
            self.assertIn(name, self.js)

    def test_neonblade_tokens_and_component_grammar_are_used(self):
        for token in (
            "--hapa-bg-deep",
            "--hapa-panel",
            "--hapa-neon-cyan",
            "--hapa-type-protocol",
            "--hapa-type-avatar",
            "--hapa-type-resource",
            "--hapa-type-danger",
        ):
            self.assertIn(token, self.css)
        for class_name in ("hapa-card", "hapa-panel", "hapa-panel-head", "hapa-readout", "hapa-btn", "hapa-badge", "hapa-table"):
            self.assertIn(class_name, self.html + self.js)
        self.assertIn("data-card-type", self.js)
        self.assertIn("data-granularity", self.js)
        self.assertIn("data-state", self.html + self.js)
        self.assertIn("data-priority", self.js)

    def test_all_canonical_read_routes_are_wired(self):
        for route in (
            "/v1/overview",
            "/v1/targets",
            "/v1/scope-grants",
            "/v1/attack-cards",
            "/v1/runs",
            "/v1/findings",
            "/v1/avatars",
            "/v1/memories",
            "/v1/xp-events",
            "/v1/reward-proposals",
            "/v1/watch-status",
            "/v1/card-outbox",
            "/v1/bank-status",
            "/v1/events",
            "/v1/docs",
            "/v1/smoke",
        ):
            self.assertIn(f'"{route}"', self.js)

    def test_write_controls_use_only_narrow_service_actions(self):
        self.assertIn('postJSON(API.runs, payload)', self.js)
        self.assertIn('`${API.findings}/${encodeURIComponent(finding.id)}/${action}`', self.js)
        self.assertIn('postJSON(API.kill, { killed: true', self.js)
        for action in ("verify", "resolve", "retest", "reward"):
            self.assertIn(action, self.js)
        self.assertNotIn('"/v1/exec"', self.js)
        self.assertNotIn('type="url"', self.html)

    def test_opening_ui_is_read_only_until_one_time_launcher_exchange(self):
        self.assertIn('session: "/v1/session"', self.js)
        self.assertIn('sessionExchange: "/v1/session/exchange"', self.js)
        self.assertIn("LOCAL SERVICE · READ ONLY", self.js)
        self.assertIn('const bootstrap = parameters.get("bootstrap")', self.js)
        self.assertIn("history.replaceState", self.js)
        self.assertIn("exchangeLauncherBootstrap", self.js)
        self.assertIn("state.permissions.has(permission)", self.js)
        for permission in (
            "watch.run",
            "control.kill",
            "evidence.write",
            "reward.propose",
            "reward.approve",
        ):
            self.assertIn(permission, self.js)
        self.assertIn("merely opening the UI grants read access only", self.js)

    def test_loading_error_demo_and_retry_states_are_explicit(self):
        self.assertIn("Opening the local Watchtower", self.html)
        self.assertIn("Read-only demo snapshot in view", self.js)
        self.assertIn("Retry all required routes", self.js)
        self.assertIn("DEMO DATA · OFFLINE", self.js)
        self.assertIn("danger", self.js)

    def test_required_route_failure_is_atomic_read_only_demo(self):
        self.assertIn("state.readOnlyDemo = state.failures.length > 0", self.js)
        self.assertIn("state.data[key] = state.readOnlyDemo ? fixtures[key] : result.value", self.js)
        self.assertIn("const overviewIsLive = !state.readOnlyDemo", self.js)
        self.assertIn('document.querySelectorAll("[data-mutation]")', self.js)
        self.assertIn("control.disabled = true", self.js)
        self.assertIn("blockDemoMutation()", self.js)
        self.assertIn("all mutations and run prevention controls are disabled", self.js)
        self.assertGreaterEqual((self.html + self.js).count("data-mutation"), 4)

    def test_refresh_batches_are_generation_safe(self):
        self.assertIn("loadGeneration: 0", self.js)
        self.assertIn("const generation = ++state.loadGeneration", self.js)
        self.assertIn("if (generation !== state.loadGeneration) return", self.js)
        awaited = self.js.index("const [results, optionalResults] = await Promise.all")
        stale_guard = self.js.index("if (generation !== state.loadGeneration) return")
        state_write = self.js.index("state.failures = results.filter")
        render = self.js.index("renderAll();", state_write)
        reenable = self.js.index("setMutationAvailability(!state.readOnlyDemo)", render)
        self.assertLess(awaited, stale_guard)
        self.assertLess(stale_guard, state_write)
        self.assertLess(state_write, render)
        self.assertLess(render, reenable)

    def test_manual_watch_command_is_distinct_and_receipt_gated(self):
        self.assertIn("Refresh data", self.html)
        self.assertNotIn("Refresh watch", self.html)
        self.assertIn('id="run-safe-watch"', self.html)
        self.assertIn("Run safe watch now", self.html + self.js)
        self.assertIn('watchOnce: "/v1/watch-once"', self.js)
        self.assertIn("postJSON(API.watchOnce", self.js)
        self.assertIn("if (!result.id)", self.js)
        self.assertIn("the service returned no cycle receipt id", self.js)
        self.assertIn('id="watch-receipt-panel"', self.html)
        self.assertEqual(self.html.count('id="watch-receipt-link"'), 1)
        self.assertIn("No full-cycle success is claimed", self.js)
        self.assertIn("No watch receipt or success is claimed", self.js)
        self.assertIn("This does not start a background scheduler", self.js)

    def test_future_route_shells_are_optional_and_never_force_demo(self):
        for route in (
            "/v1/telemetry",
            "/v1/readiness",
            "/v1/diagnostics",
            "/v1/watch-plans",
            "/v1/supervisor",
            "/v1/supervisor/receipts",
            "/v1/jobs",
            "/v1/candidates",
            "/v1/coverage",
            "/v1/slo-results",
            "/v1/alerts",
            "/v1/inbox",
            "/v1/cases",
            "/v1/today",
            "/v1/deliveries",
            "/v1/briefings",
            "/v1/trust",
            "/v1/reward-dossiers",
        ):
            self.assertIn(f'"{route}"', self.js)
        self.assertIn("const optionalKeys =", self.js)
        self.assertIn("state.optionalFailures = optionalResults.filter", self.js)
        self.assertIn("state.data[key] = result && result.ok ? result.value : null", self.js)
        self.assertIn("state.readOnlyDemo = state.failures.length > 0", self.js)
        self.assertNotIn("state.optionalFailures.length > 0", self.js)

    def test_inbox_mutations_require_advertised_capability_and_receipt(self):
        for label in ("Acknowledge", "Assign", "Snooze"):
            self.assertIn(label, self.js)
        self.assertIn("item.mutation_supported", self.js)
        self.assertIn("No backend write capability was advertised", self.js)
        self.assertIn('`${API.inbox}/${encodeURIComponent(item.id)}/actions`', self.js)
        self.assertIn("? { action, owner_id:", self.js)
        self.assertIn("{ action, until: new Date(", self.js)
        self.assertIn('{ action: "acknowledge" }', self.js)
        self.assertIn("result.action_receipt && result.action_receipt.receipt_id", self.js)
        self.assertIn("the service returned no persistence receipt", self.js)
        receipt_check = self.js.index("if (!receipt)")
        success_claim = self.js.index("confirms the workflow update", receipt_check)
        self.assertLess(receipt_check, success_claim)
        self.assertIn("The Inbox item remains unchanged", self.js)
        self.assertNotIn('`${API.alerts}/${encodeURIComponent(item.id)}/actions`', self.js)
        self.assertNotIn('actor_id: "operator-ui"', self.js)

    def test_coverage_center_exposes_ranges_blind_spots_and_no_authority_truth(self):
        for identity in (
            'id="coverage-contract-state"',
            'id="coverage-readouts"',
            'id="coverage-table"',
            'id="candidate-list"',
            'id="coverage-plan"',
        ):
            self.assertIn(identity, self.html)
        for seconds in (3600, 86400, 604800, 2592000):
            self.assertIn(f'data-coverage-window="{seconds}"', self.html)
        for phrase in (
            "Never observed",
            "blind_slots",
            "authorization_created",
            "work_enqueued",
            "Nothing was queued",
            "authority created: no",
        ):
            self.assertIn(phrase, self.js)
        self.assertIn('el("coverage-range").addEventListener("keydown"', self.js)

    def test_monitoring_surfaces_slos_alert_lifecycle_and_unknown_state(self):
        for identity in ('id="slo-list"', 'id="alert-list"', 'id="monitoring-overall-state"'):
            self.assertIn(identity, self.html)
        for phrase in (
            "error_budget_remaining_ratio",
            "excluded_by_class",
            "occurrence_count",
            "runbook_ref",
            "evidence_refs",
            "MONITORING TRUTH INCOMPLETE",
            "0 RETURNED · NOT A HEALTH CLAIM",
        ):
            self.assertIn(phrase, self.js)
        self.assertIn("Missing samples render unknown", self.html)

    def test_today_and_cases_distinguish_projection_from_visible_record_fallback(self):
        self.assertIn('id="today-command-summary"', self.html)
        self.assertIn('id="case-truth-state"', self.html)
        for phrase in (
            "SNAPSHOT FALLBACK · SOURCE UNKNOWN",
            "Clear posture is never inferred",
            "first-class Case projection",
            "VISIBLE-RECORD FALLBACK",
            "Source chain",
            "Receipt chain",
        ):
            self.assertIn(phrase, self.html + self.js)

    def test_delivery_operator_actions_are_local_receipt_gated(self):
        self.assertIn('`${API.deliveries}/${encodeURIComponent(deliveryId(item))}/actions`', self.js)
        for action in ('"acknowledge"', '"snooze"', '"escalate"', '"send_now"', '"replay"'):
            self.assertIn(action, self.js)
        for phrase in (
            "actionReceipt.action_receipt_id",
            "actionReceipt.remote_truth !== false",
            "hapa.owner-delivery-receipt.v1",
            "Remote delivery remains unproven",
            "No remote delivery is claimed",
            "Disabled by default",
        ):
            self.assertIn(phrase, self.js)
        self.assertIn('el("delivery-list").addEventListener("keydown"', self.js)

    def test_learning_and_reward_truth_require_exact_owner_receipts(self):
        for phrase in (
            "MEMORY TRUST",
            "XP RECONCILIATION",
            "REWARD TRUST",
            "hapa.bank.settlement-receipt.v1",
            'receipt.owner === "hapa-bank"',
            "receipt.proposal_hash",
            "receipt.beneficiary_avatar_id",
            "receipt.amount_minor",
            "receipt.currency",
            "receipt.settled_at",
            "receipt.signature",
            "receipt.signature_verified === true",
            "receipt.immutable_hash",
            "receipt.ledger_position",
            "append-only correction",
            "No funding-readiness claim is made",
        ):
            self.assertIn(phrase, self.js)
        self.assertIn("&& !paidTruth", self.js)

    def test_optional_operational_surfaces_have_retryable_unavailable_states(self):
        self.assertIn("function surfaceState", self.js)
        self.assertIn("data-retry-optional", self.js)
        self.assertIn("function bindOptionalRetry", self.js)
        for key in (
            "coverage",
            "candidates",
            "sloResults",
            "alerts",
            "inbox",
            "cases",
            "today",
            "deliveries",
            "memoryPreviews",
            "xpReconciliation",
            "rewardDossiers",
        ):
            self.assertIn(f'"{key}"', self.js)

    def test_case_story_unifies_security_lifecycle_without_inference(self):
        for phrase in (
            "CASE STORY",
            "Authorized observation",
            "Evidence recorded",
            "Independent verification",
            "Repair recorded",
            "Bounded retest",
            "Avatar memory",
            "Experience",
            "Reward boundary",
            "Original proof",
            "Latest retest proof",
        ):
            self.assertIn(phrase, self.js)
        self.assertIn("no payment receipt", self.js)
        self.assertIn("No verification receipt is visible", self.js)

    def test_accessibility_contrast_zoom_and_mobile_war_room_gates(self):
        self.assertIn('id="contrast-toggle"', self.html)
        self.assertIn('aria-pressed="false"', self.html)
        self.assertIn('html[data-contrast="high"]', self.css)
        self.assertIn("@media (forced-colors: active)", self.css)
        self.assertNotIn("font-size: 7px", self.css)
        self.assertIn("scroll-padding-bottom", self.css)
        self.assertIn("env(safe-area-inset-bottom)", self.css)
        self.assertIn("max-height: 84px", self.css)
        self.assertIn("@media (prefers-reduced-motion: reduce)", self.css)

    def test_training_guide_is_resettable_and_receipt_truthful(self):
        self.assertIn("First Watch Training", self.html)
        self.assertIn('id="reset-training"', self.html)
        self.assertIn("this browser session only", self.html.lower())
        self.assertIn('sessionStorage.setItem("hapa-red-team-training-step"', self.js)
        self.assertIn("setTrainingStep(0)", self.js)
        self.assertIn("will not start a run or check the confirmation box", self.js)
        self.assertIn("Only a service-returned Run Card advances security truth", self.js)

    def test_automation_telemetry_integrations_and_reward_truth_shells(self):
        for phrase in (
            "No hidden daemon",
            "receipt-backed",
            "snapshot is not a historical trend",
            "Missing samples render unknown",
            "No delivery write contract is exposed",
            "No settlement receipt contract",
            "XP RECONCILIATION",
        ):
            self.assertIn(phrase.lower(), (self.html + self.js).lower())

    def test_watch_plan_and_supervisor_controls_are_permission_and_receipt_gated(self):
        for identity in (
            'id="watch-plan-form"', 'id="plan-scope"', 'id="plan-save-paused"',
            'id="plan-save-resumed"', 'id="supervisor-controls"',
            'id="supervisor-receipts"',
        ):
            self.assertIn(identity, self.html)
        self.assertIn('"watch.manage"', self.js)
        self.assertIn("postJSON(API.watchPlans", self.js)
        self.assertIn("postJSON(API.supervisor", self.js)
        self.assertIn("the service returned no Watch Plan persistence receipt", self.js)
        self.assertIn("the service returned no supervisor receipt", self.js)
        self.assertIn("does not launch a background process", self.js)

    def test_actor_identity_truth_is_visible_and_training_is_explicit(self):
        self.assertIn("native actor verified", self.js)
        self.assertIn("Training compatibility", self.js)
        self.assertIn("actor not verified", self.js)
        self.assertIn('actor_mode = "training-range-local-compatibility"', self.js)
        self.assertIn("browser plan builder is Training-only", self.js)
        self.assertIn("this target requires an Avatar-bound native actor action", self.js)
        self.assertNotIn('actor_id: "operator-ui"', self.js)

    def test_mission_budget_matches_supported_server_contract(self):
        self.assertIn('id="mission-budget" name="request_budget" type="number" min="1" max="25" value="1"', self.html)
        self.assertIn('id="mission-time" name="time_budget_seconds" type="number" min="0.1" max="60" step="0.1" value="3"', self.html)
        self.assertIn("request_budget: Number(el(\"mission-budget\").value)", self.js)
        self.assertIn("time_budget_seconds: Number(el(\"mission-time\").value)", self.js)
        self.assertIn("grant.budgets.requests", self.js)
        self.assertIn("grant.budgets.time_seconds", self.js)
        self.assertIn("Run receipt budget mismatch", self.js)
        self.assertIn("budget unconfirmed", self.js)

    def test_operational_errors_never_render_as_success(self):
        self.assertIn('new Set(["operational_error", "failed", "error"])', self.js)
        self.assertIn('new Set(["cancelled", "partial", "partial_success", "completed_with_errors", "needs_review"])', self.js)
        outcome = self.js.index("const outcome = operationOutcome(result.status)")
        non_success = self.js.index('if (outcome !== "success")', outcome)
        success = self.js.index('toast("Safe run accepted"', non_success)
        self.assertLess(outcome, non_success)
        self.assertLess(non_success, success)
        self.assertIn("Run did not complete", self.js)
        self.assertIn("Run incomplete · no success claimed", self.js)
        self.assertIn("bounded inputs are preserved", self.js)

    def test_watch_cycle_partial_or_error_is_truth_safe(self):
        self.assertIn("linkedOperationalErrors.length > 0", self.js)
        self.assertIn("skippedCount > 0", self.js)
        self.assertIn("Manual watch hit an operational error", self.js)
        self.assertIn("Manual watch completed only partially", self.js)
        self.assertIn("No completed watch is claimed", self.js)
        self.assertIn('runs.filter((run) => operationOutcome(run.status) === "success")', self.js)
        self.assertIn("lastCompletedRun", self.js)

    def test_selection_to_detail_and_keyboard_access_are_implemented(self):
        self.assertIn("aria-selected", self.js)
        self.assertIn("scrollIntoView", self.js)
        self.assertIn("inspector.scrollTop = 0", self.js)
        self.assertIn('event.key === "ArrowDown"', self.js)
        self.assertIn('event.key === "Escape"', self.js)
        self.assertIn("focus-visible", self.css)
        self.assertIn("skip-link", self.html)

    def test_reduced_motion_and_responsive_breakpoints_exist(self):
        self.assertIn("@media (prefers-reduced-motion: reduce)", self.css)
        self.assertRegex(self.css, r"@media \(max-width: 760px\)")
        self.assertIn("animation-iteration-count: 1", self.css)
        self.assertIn('matchMedia("(prefers-reduced-motion: reduce)")', self.js)

    def test_api_values_are_escaped_before_html_templates(self):
        self.assertRegex(self.js, r"const esc = .*replace")
        self.assertIn("${esc(target.name)}", self.js)
        self.assertIn("${esc(finding.title)}", self.js)
        self.assertIn("${esc(displayName)}", self.js)
        self.assertIn('finding.resolution && typeof finding.resolution === "object"', self.js)
        self.assertNotIn('style="', self.js + self.html)
        self.assertNotIn("eval(", self.js)
        self.assertNotIn("new Function", self.js)


if __name__ == "__main__":
    unittest.main()
