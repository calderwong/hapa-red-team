"""JSON-first command-line adapter."""

from __future__ import annotations

import argparse
import json
import sys
import urllib.request
from typing import Any, Sequence
from urllib.parse import quote, urlsplit

from .api import KNOWN_PERMISSIONS, READ_PERMISSIONS, ensure_api_token, serve
from .constants import DEFAULT_HOST, DEFAULT_PORT
from .service import RedTeamService
from .watch_service import LaunchAgentManager
from .watch_runtime import SupervisorLeaseKeeper


class JsonArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        raise ValueError(f"argument error: {message}")


def _parser() -> argparse.ArgumentParser:
    parser = JsonArgumentParser(prog="hapa-red-team", description="Local-first Hapa defensive Watchtower")
    parser.add_argument("--state-root", help="runtime state directory (defaults outside Git)")
    parser.add_argument(
        "--training-range-compatibility",
        action="store_true",
        help="enable the explicit local-only Training Range actor lane",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("health")
    telemetry = sub.add_parser("telemetry")
    telemetry.add_argument("--window-seconds", type=float, default=3600)
    sub.add_parser("readiness")
    sub.add_parser("diagnostics")
    sub.add_parser("deep-check")
    ui_session = sub.add_parser(
        "ui-session",
        help="create a one-time scoped local operator URL from the running service",
    )
    ui_session.add_argument("--url", default=f"http://{DEFAULT_HOST}:{DEFAULT_PORT}")
    ui_session.add_argument(
        "--permission",
        action="append",
        choices=KNOWN_PERMISSIONS,
        default=[],
        help="add a scoped UI permission (read permissions are always included)",
    )
    sub.add_parser("capabilities")
    sub.add_parser("bootstrap")
    sub.add_parser("smoke")
    sub.add_parser("dashboard")
    watch_once = sub.add_parser("watch-once")
    watch_once.add_argument("--training-range-local", action="store_true")
    sub.add_parser("watch-status")
    sub.add_parser("watch-plans")
    plan_receipts = sub.add_parser("watch-plan-receipts")
    plan_receipts.add_argument("--plan-id")
    plan_set = sub.add_parser("watch-plan-set")
    plan_set.add_argument("plan_id")
    plan_set.add_argument("target_id")
    plan_set.add_argument("card_id")
    plan_set.add_argument("scope_grant_id")
    plan_set.add_argument("--interval", type=float, default=300.0)
    plan_set.add_argument("--jitter", type=float, default=0.0)
    plan_set.add_argument("--next-due-at")
    plan_set.add_argument("--missed-policy", choices=("coalesce", "catch_up_one"), default="coalesce")
    plan_set.add_argument("--request-budget", type=int, default=1)
    plan_set.add_argument("--time-budget-seconds", type=float, default=3.0)
    plan_set.add_argument("--quiet-start")
    plan_set.add_argument("--quiet-end")
    plan_set.add_argument("--quiet-days", default="0,1,2,3,4,5,6")
    plan_set.add_argument("--maintenance-start")
    plan_set.add_argument("--maintenance-end")
    plan_state = plan_set.add_mutually_exclusive_group()
    plan_state.add_argument("--enabled", action="store_true", dest="enabled")
    plan_state.add_argument("--paused", action="store_false", dest="enabled")
    plan_set.set_defaults(enabled=None)
    plan_actor = plan_set.add_mutually_exclusive_group()
    plan_actor.add_argument(
        "--actor-delegation",
        help="signed native Watch delegation JSON; no file or command is read",
    )
    plan_actor.add_argument("--training-range-local", action="store_true")
    plan_challenge = sub.add_parser("watch-plan-challenge")
    plan_challenge.add_argument(
        "json", help="Watch Plan specification JSON; no file or command is read"
    )
    for action in ("pause", "drain", "resume", "stop"):
        control = sub.add_parser(f"watch-plan-{action}")
        control.add_argument("plan_id")
    sub.add_parser("supervisor-status")
    sub.add_parser("supervisor-receipts")
    for action in ("start", "resume", "drain", "stop", "heartbeat"):
        control = sub.add_parser(f"supervisor-{action}")
        control.add_argument("--reason", default="operator CLI request")
    service_install = sub.add_parser(
        "watch-service-install",
        help="install the explicit per-user macOS Watchtower service in a disabled state",
    )
    service_install.add_argument("--interval", type=float, default=60.0)
    service_install.add_argument("--max-jobs", type=int, default=10)
    service_install.add_argument(
        "--consent", action="store_true",
        help="confirm the reviewed LaunchAgent installation contract",
    )
    for action in ("enable", "disable", "uninstall"):
        service_control = sub.add_parser(
            f"watch-service-{action}",
            help=f"{action} the explicit per-user macOS Watchtower service",
        )
        service_control.add_argument(
            "--consent", action="store_true",
            help=f"confirm the reviewed Watchtower service {action} action",
        )
    sub.add_parser("watch-service-status")
    sub.add_parser("watch-service-receipts")
    for name in ("avatars", "cards", "targets", "scopes", "runs", "findings", "memories", "xp", "rewards", "docs", "events", "card-outbox", "bank-status"):
        sub.add_parser(name)
    sub.add_parser("xp-reconciliation")
    memory_previews = sub.add_parser("memory-previews")
    memory_previews.add_argument("--avatar")
    sub.add_parser("reward-dossiers")
    sub.add_parser("signed-scopes")
    signed_status = sub.add_parser("signed-scope-status")
    signed_status.add_argument("grant_id")
    register_signed = sub.add_parser("register-signed-scope")
    register_signed.add_argument(
        "json",
        help="signed Scope Grant envelope JSON object; no file or command is read",
    )
    signed_action = sub.add_parser("apply-signed-scope-action")
    signed_action.add_argument("grant_id")
    signed_action.add_argument(
        "json",
        help="signed suspend, resume, or revoke envelope JSON; no file or command is read",
    )
    listing = sub.add_parser("list")
    listing.add_argument("resource", choices=("avatars", "cards", "targets", "scopes", "runs", "findings", "memories", "xp", "rewards", "docs", "events"))
    run = sub.add_parser("run")
    run.add_argument("card_id")
    run.add_argument("target_id")
    run.add_argument(
        "--mode",
        default="observation",
        choices=("observe", "observation", "simulate", "simulation", "validate", "validation"),
    )
    run.add_argument("--avatar", default="avatar-vigil")
    run.add_argument("--request-budget", type=int, default=1)
    run.add_argument("--time-budget-seconds", type=float, default=3.0)
    run.add_argument("--scope-grant")
    run_actor = run.add_mutually_exclusive_group()
    run_actor.add_argument(
        "--actor-action", help="signed control action JSON; no file or command is read"
    )
    run_actor.add_argument("--training-range-local", action="store_true")
    register_target = sub.add_parser("register-target")
    register_target.add_argument("target_id")
    register_target.add_argument("name")
    register_target.add_argument("url")
    register_target.add_argument("--auth-path", default="/private")
    register_target.add_argument("--summary", default="Registered local loopback service.")
    verify = sub.add_parser("verify")
    verify.add_argument("finding_id")
    verify.add_argument("--avatar", default="avatar-vera")
    verify_actor = verify.add_mutually_exclusive_group()
    verify_actor.add_argument("--actor-action")
    verify_actor.add_argument("--training-range-local", action="store_true")
    resolve = sub.add_parser("resolve")
    resolve.add_argument("finding_id")
    resolve.add_argument("summary")
    resolve.add_argument("--avatar", default="avatar-patch")
    resolve.add_argument("--not-effective", action="store_true", help="Training Range retest should remain vulnerable")
    resolve_actor = resolve.add_mutually_exclusive_group()
    resolve_actor.add_argument("--actor-action")
    resolve_actor.add_argument("--training-range-local", action="store_true")
    retest = sub.add_parser("retest")
    retest.add_argument("finding_id")
    retest.add_argument("--avatar", default="avatar-steward")
    retest_actor = retest.add_mutually_exclusive_group()
    retest_actor.add_argument("--actor-action")
    retest_actor.add_argument("--training-range-local", action="store_true")
    reward = sub.add_parser("reward")
    reward.add_argument("finding_id")
    approval = sub.add_parser("approve-reward")
    approval.add_argument("proposal_id")
    approval.add_argument("--avatar", default="avatar-approver")
    approval_actor = approval.add_mutually_exclusive_group()
    approval_actor.add_argument("--actor-action")
    approval_actor.add_argument("--training-range-local", action="store_true")
    offer = sub.add_parser("validate-offer")
    offer.add_argument("json", help="assessment-offer JSON object; no file or command is read")
    kill = sub.add_parser("kill")
    kill.add_argument("state", choices=("on", "off"))
    kill.add_argument("--reason", default="operator request")
    watch = sub.add_parser("watch")
    watch.add_argument("--interval", type=float, default=60.0)
    watch.add_argument("--max-jobs", type=int, default=10)
    watch.add_argument(
        "--cycles", type=int, default=0,
        help="number of foreground cycles; 0 runs until interrupted",
    )
    watch.add_argument(
        "--service-mode",
        choices=("foreground", "launchagent"),
        default="foreground",
        help=argparse.SUPPRESS,
    )
    server = sub.add_parser("serve")
    server.add_argument("--host", default=DEFAULT_HOST, choices=("127.0.0.1", "localhost"))
    server.add_argument("--port", type=int, default=DEFAULT_PORT)
    return parser


def _listing(service: RedTeamService, resource: str) -> Any:
    functions = {
        "avatars": service.avatars,
        "cards": service.attack_cards,
        "targets": service.targets,
        "scopes": service.scopes,
        "runs": service.runs,
        "findings": service.findings,
        "memories": service.memories,
        "xp": service.xp_totals,
        "rewards": service.rewards,
        "docs": service.docs,
        "events": service.events,
    }
    return {"items": functions[resource]()}


def _actor_arguments(args: argparse.Namespace) -> dict[str, Any]:
    raw = getattr(args, "actor_action", None)
    actor_action = None
    if raw is not None:
        actor_action = json.loads(raw)
        if not isinstance(actor_action, dict):
            raise ValueError("signed control action JSON must be an object")
    return {
        "actor_action": actor_action,
        "training_range_compatibility": bool(
            getattr(args, "training_range_local", False)
        ),
    }


def _watch_service_manager(service: RedTeamService) -> LaunchAgentManager:
    return LaunchAgentManager(
        state_root=service.state_root,
        app_root=service.app_root,
        store=service.store,
        supervisor_control=lambda action, reason: service.control_supervisor(
            action,
            actor_id="operator-cli",
            reason=reason,
        ),
    )


def dispatch(args: argparse.Namespace, service: RedTeamService) -> Any:
    command = args.command
    if command == "health":
        return service.health()
    if command == "telemetry":
        return service.telemetry(window_seconds=args.window_seconds)
    if command == "readiness":
        return service.readiness()
    if command == "diagnostics":
        return service.diagnostics()
    if command == "deep-check":
        return service.run_deep_diagnostic()
    if command == "ui-session":
        parsed = urlsplit(args.url)
        if parsed.scheme != "http" or parsed.hostname not in {"127.0.0.1", "localhost"}:
            raise ValueError("ui-session URL must use literal loopback HTTP")
        if parsed.username or parsed.password or parsed.query or parsed.fragment:
            raise ValueError("ui-session URL may not contain credentials, query, or fragment")
        base = args.url.rstrip("/")
        token, _path = ensure_api_token(service.state_root)
        permissions = sorted(
            set(READ_PERMISSIONS).union(args.permission or ["watch.run", "watch.manage"])
        )
        request = urllib.request.Request(
            f"{base}/v1/session/bootstrap",
            data=json.dumps({"permissions": permissions, "ttl_seconds": 120}).encode("utf-8"),
            method="POST",
            headers={
                "Authorization": f"Bearer {token}",
                "Content-Type": "application/json",
            },
        )
        with urllib.request.urlopen(request, timeout=2) as response:
            payload = json.load(response)
        return {
            "schema": "hapa.red-team.ui-launch.v1",
            "operator_url": f"{base}/#bootstrap={quote(str(payload['bootstrap_token']), safe='')}",
            "permissions": permissions,
            "expires_in_seconds": payload["expires_in_seconds"],
            "one_time": True,
        }
    if command == "capabilities":
        return service.capabilities()
    if command == "bootstrap":
        return service.bootstrap()
    if command == "smoke":
        return service.smoke()
    if command == "dashboard":
        return service.dashboard()
    if command == "watch-once":
        return service.watch_once(
            training_range_compatibility=bool(args.training_range_local)
        )
    if command == "watch-status":
        return service.watch_status()
    if command == "watch-plans":
        return {"items": service.watch_plan_items()}
    if command == "watch-plan-receipts":
        return {"items": service.watch_plan_receipts(args.plan_id)}
    if command == "watch-plan-set":
        quiet_hours = []
        if bool(args.quiet_start) != bool(args.quiet_end):
            raise ValueError("quiet start and end must be supplied together")
        if args.quiet_start:
            try:
                days = [int(item) for item in args.quiet_days.split(",")]
            except ValueError as exc:
                raise ValueError("quiet days must be comma-separated integers 0-6") from exc
            quiet_hours = [{"start": args.quiet_start, "end": args.quiet_end, "days": days}]
        maintenance_windows = []
        if bool(args.maintenance_start) != bool(args.maintenance_end):
            raise ValueError("maintenance start and end must be supplied together")
        if args.maintenance_start:
            maintenance_windows = [{
                "starts_at": args.maintenance_start,
                "ends_at": args.maintenance_end,
                "reason": "operator CLI maintenance window",
            }]
        specification = {
            "plan_id": args.plan_id,
            "target_id": args.target_id,
            "card_id": args.card_id,
            "scope_grant_id": args.scope_grant_id,
            "interval_seconds": args.interval,
            "jitter_seconds": args.jitter,
            "missed_policy": args.missed_policy,
            "request_budget": args.request_budget,
            "time_budget_seconds": args.time_budget_seconds,
            "quiet_hours": quiet_hours,
            "maintenance_windows": maintenance_windows,
        }
        if args.next_due_at:
            specification["next_due_at"] = args.next_due_at
        if args.enabled is not None:
            specification["enabled"] = args.enabled
        if args.actor_delegation is not None:
            delegation = json.loads(args.actor_delegation)
            if not isinstance(delegation, dict):
                raise ValueError("signed Watch delegation JSON must be an object")
            specification["actor_delegation"] = delegation
        elif args.training_range_local:
            specification["actor_mode"] = "training-range-local-compatibility"
        return service.configure_watch_plan(specification)
    if command == "watch-plan-challenge":
        specification = json.loads(args.json)
        if not isinstance(specification, dict):
            raise ValueError("Watch Plan specification JSON must be an object")
        return service.watch_plan_delegation_challenge(specification)
    if command.startswith("watch-plan-") and command.rsplit("-", 1)[1] in {
        "pause", "drain", "resume", "stop"
    }:
        return service.control_watch_plan(
            args.plan_id, action=command.rsplit("-", 1)[1], actor_id="operator-cli"
        )
    if command == "supervisor-status":
        return service.supervisor_status()
    if command == "supervisor-receipts":
        return {"items": service.supervisor.receipts(limit=200)}
    if command.startswith("supervisor-") and command.rsplit("-", 1)[1] in {
        "start", "resume", "drain", "stop", "heartbeat"
    }:
        return service.control_supervisor(
            command.rsplit("-", 1)[1], actor_id="operator-cli", reason=args.reason
        )
    if command == "watch-service-install":
        return _watch_service_manager(service).install(
            interval_seconds=args.interval,
            max_jobs=args.max_jobs,
            consent=args.consent,
            training_range_compatibility=service.allow_training_actor_compatibility,
        )
    if command == "watch-service-enable":
        return _watch_service_manager(service).enable(consent=args.consent)
    if command == "watch-service-disable":
        return _watch_service_manager(service).disable(consent=args.consent)
    if command == "watch-service-uninstall":
        return _watch_service_manager(service).uninstall(consent=args.consent)
    if command == "watch-service-status":
        return _watch_service_manager(service).status()
    if command == "watch-service-receipts":
        return {"items": _watch_service_manager(service).receipts(limit=200)}
    if command == "signed-scopes":
        return {"items": service.signed_scopes()}
    if command == "signed-scope-status":
        return service.signed_scope_status(args.grant_id)
    if command == "register-signed-scope":
        value = json.loads(args.json)
        if not isinstance(value, dict):
            raise ValueError("signed Scope Grant JSON must be an object")
        return service.register_signed_scope(value)
    if command == "apply-signed-scope-action":
        value = json.loads(args.json)
        if not isinstance(value, dict):
            raise ValueError("signed Scope Grant action JSON must be an object")
        return service.apply_signed_scope_action(args.grant_id, value)
    if command == "list":
        return _listing(service, args.resource)
    if command in {"avatars", "cards", "targets", "scopes", "runs", "findings", "memories", "xp", "rewards", "docs", "events"}:
        return _listing(service, command)
    if command == "card-outbox":
        return {"items": service.card_outbox(), "acknowledgement_state": "local_unacknowledged"}
    if command == "xp-reconciliation":
        return service.xp_reconciliation()
    if command == "memory-previews":
        return {"items": service.memory_previews(args.avatar)}
    if command == "reward-dossiers":
        return {"items": service.reward_dossiers()}
    if command == "bank-status":
        return service.bank_probe()
    if command == "run":
        return service.run_card(
            args.card_id,
            args.target_id,
            mode=args.mode,
            avatar_id=args.avatar,
            request_budget=args.request_budget,
            time_budget_seconds=args.time_budget_seconds,
            scope_grant_id=args.scope_grant,
            **_actor_arguments(args),
        )
    if command == "register-target":
        return service.register_target(
            {
                "id": args.target_id,
                "name": args.name,
                "url": args.url,
                "auth_path": args.auth_path,
                "summary": args.summary,
                "enabled": True,
            }
        )
    if command == "verify":
        return service.verify_finding(
            args.finding_id, avatar_id=args.avatar, **_actor_arguments(args)
        )
    if command == "resolve":
        return service.resolve_finding(
            args.finding_id,
            args.summary,
            avatar_id=args.avatar,
            simulated_effective=not args.not_effective,
            **_actor_arguments(args),
        )
    if command == "retest":
        return service.retest_finding(
            args.finding_id, avatar_id=args.avatar, **_actor_arguments(args)
        )
    if command == "reward":
        return service.propose_reward(args.finding_id)
    if command == "approve-reward":
        return service.approve_reward(
            args.proposal_id, avatar_id=args.avatar, **_actor_arguments(args)
        )
    if command == "validate-offer":
        value = json.loads(args.json)
        if not isinstance(value, dict):
            raise ValueError("assessment offer JSON must be an object")
        return service.validate_assessment_offer(value)
    if command == "kill":
        return service.set_kill_state(args.state == "on", reason=args.reason)
    if command == "watch":
        import signal
        import threading

        if args.interval < 5:
            raise ValueError("foreground supervisor interval must be at least five seconds")
        if args.cycles < 0:
            raise ValueError("cycles cannot be negative")
        if not 1 <= args.max_jobs <= 100:
            raise ValueError("max jobs must be between one and 100")
        stop = threading.Event()
        wake = threading.Event()
        persistent = args.service_mode == "launchagent"
        emit = (lambda _value: None) if persistent else _print
        prior_sigterm = None
        if persistent:
            attestation = _watch_service_manager(service).attest_runtime(
                interval_seconds=args.interval,
                max_jobs=args.max_jobs,
            )
            service.supervisor.bind_runtime_owner(attestation["owner_id"])
            prior_sigterm = signal.getsignal(signal.SIGTERM)
            def request_shutdown(_signum, _frame):  # noqa: ANN001
                stop.set()
                wake.set()

            signal.signal(signal.SIGTERM, request_shutdown)
        emit(
            service.supervisor.record_restart(
                reason=(
                    "explicit persistent LaunchAgent watch process started"
                    if persistent
                    else "explicit foreground watch process started"
                )
            )
        )
        if not persistent:
            emit(service.control_supervisor(
                "start",
                actor_id="operator-cli",
                reason="foreground watch command started",
            ))
        lease_keeper = SupervisorLeaseKeeper(
            service.supervisor,
            stop_event=stop,
            wake_event=wake,
        )
        heartbeat_thread = threading.Thread(
            target=lease_keeper.run,
            name="hapa-red-team-watch-heartbeat",
            daemon=True,
        )
        heartbeat_thread.start()
        completed_cycles = 0
        try:
            while not stop.is_set():
                posture = service.supervisor.status()
                if posture["desired_state"] == "stopped":
                    if not persistent:
                        break
                    # A loaded LaunchAgent stays idle when the durable control
                    # posture is stopped. The control poller wakes it promptly
                    # on resume without causing a KeepAlive restart storm.
                    wake.wait(args.interval)
                    wake.clear()
                    continue
                emit(service.run_supervisor_cycle(max_jobs=args.max_jobs))
                completed_cycles += 1
                if args.cycles and completed_cycles >= args.cycles:
                    break
                wake.wait(args.interval)
                wake.clear()
        except KeyboardInterrupt:
            stop.set()
            wake.set()
        finally:
            stop.set()
            wake.set()
            heartbeat_thread.join(timeout=2)
            released = service.supervisor.release()
            if persistent and prior_sigterm is not None:
                signal.signal(signal.SIGTERM, prior_sigterm)
        if persistent:
            return None
        return {
            "ok": True,
            "status": "released",
            "owner_id": service.supervisor.owner_id,
            "leadership_released": bool(released),
            "background_started": False,
            "supervisor": service.supervisor_status(receipt_limit=10),
        }
    if command == "serve":
        serve(service, host=args.host, port=args.port)
        return None
    raise ValueError("unknown command")


def _print(value: Any, *, stream=None) -> None:
    if stream is None:
        stream = sys.stdout
    stream.write(json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n")
    stream.flush()


def main(argv: Sequence[str] | None = None) -> int:
    try:
        args = _parser().parse_args(argv)
        result = dispatch(
            args,
            RedTeamService(
                args.state_root,
                allow_training_actor_compatibility=bool(
                    args.training_range_compatibility
                ),
            ),
        )
        if result is not None:
            _print(result)
        return 0
    except KeyboardInterrupt:
        return 130
    except Exception as exc:
        _print(
            {"ok": False, "error": type(exc).__name__, "message": str(exc).strip("'")},
            stream=sys.stderr,
        )
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
