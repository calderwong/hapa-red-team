"""Non-destructive backup, restore, recovery, and chaos-planning primitives."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import sqlite3
import tempfile
import threading
import uuid
from datetime import datetime
from pathlib import Path
from typing import Any

from .delivery import DeliveryOutbox
from .operations import DurableJobQueue, _as_datetime, _iso, _safe_identifier
from .storage import EventStore
from .util import canonical_json, utc_now


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        while True:
            chunk = stream.read(1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
    return "sha256:" + digest.hexdigest()


def _verify_event_chain(connection: sqlite3.Connection) -> dict[str, Any]:
    connection.row_factory = sqlite3.Row
    previous_hash = "GENESIS"
    checked = 0
    rows = connection.execute("SELECT * FROM events ORDER BY sequence ASC")
    for row in rows:
        expected = EventStore._digest(
            row["event_id"],
            row["aggregate_type"],
            row["aggregate_id"],
            row["event_type"],
            row["occurred_at"],
            row["payload_json"],
            previous_hash,
        )
        if row["previous_hash"] != previous_hash or row["event_hash"] != expected:
            return {"ok": False, "checked": checked, "failed_sequence": int(row["sequence"])}
        previous_hash = row["event_hash"]
        checked += 1
    return {"ok": True, "checked": checked, "head": previous_hash}


class BackupManager:
    """Create verified SQLite snapshots and restore only into an inactive root."""

    def __init__(self, store: EventStore, backup_root: str | os.PathLike[str] | None = None):
        self.store = store
        self.backup_root = Path(backup_root or (store.state_root / "backups")).expanduser().resolve()
        self.backup_root.mkdir(parents=True, exist_ok=True, mode=0o700)
        try:
            self.backup_root.chmod(0o700)
        except OSError:
            pass
        self._lock = threading.RLock()

    def create_backup(
        self, *, label: str = "scheduled", now: datetime | str | None = None
    ) -> dict[str, Any]:
        label = _safe_identifier(label, "backup label")
        created_at = _iso(now)
        stamp = _as_datetime(now).strftime("%Y%m%dT%H%M%S")
        backup_id = f"backup-{stamp}-{uuid.uuid4().hex[:12]}"
        final_path = self.backup_root / f"{backup_id}.sqlite3"
        manifest_path = self.backup_root / f"{backup_id}.json"
        source_head = self.store.head()
        with self._lock:
            descriptor, temporary_name = tempfile.mkstemp(
                prefix=f".{backup_id}.", suffix=".tmp", dir=self.backup_root
            )
            os.close(descriptor)
            temporary = Path(temporary_name)
            try:
                with self.store._connect() as source, sqlite3.connect(temporary) as target:
                    source.backup(target)
                os.chmod(temporary, 0o600)
                verification = self.verify_path(temporary, require_managed_path=False)
                if not verification["ok"]:
                    raise RuntimeError("backup verification failed")
                temporary.replace(final_path)
                os.chmod(final_path, 0o600)
            finally:
                temporary.unlink(missing_ok=True)
        manifest = {
            "schema": "hapa.red-team.backup-manifest.v1",
            "backup_id": backup_id,
            "label": label,
            "created_at": created_at,
            "path": str(final_path),
            "sha256": _sha256_file(final_path),
            "size_bytes": final_path.stat().st_size,
            "source_head": source_head,
            "verification": verification,
            "contains_runtime_secrets": False,
        }
        manifest_temp = manifest_path.with_suffix(".json.tmp")
        manifest_temp.write_text(canonical_json(manifest) + "\n", encoding="utf-8")
        os.chmod(manifest_temp, 0o600)
        manifest_temp.replace(manifest_path)
        self.store.append(
            "backup",
            backup_id,
            "resilience.backup.created",
            {
                "backup_id": backup_id,
                "label": label,
                "created_at": created_at,
                "sha256": manifest["sha256"],
                "size_bytes": manifest["size_bytes"],
                "source_head": source_head,
                "verification": verification,
                "runtime_path_recorded": False,
            },
            occurred_at=created_at,
        )
        return manifest

    def verify_backup(self, backup_id_or_path: str | os.PathLike[str]) -> dict[str, Any]:
        path = self._managed_backup_path(backup_id_or_path)
        result = self.verify_path(path, require_managed_path=True)
        result["sha256"] = _sha256_file(path) if result["ok"] else None
        result["path"] = str(path)
        return result

    def verify_path(
        self, path: str | os.PathLike[str], *, require_managed_path: bool = True
    ) -> dict[str, Any]:
        candidate = Path(path).expanduser().resolve()
        if require_managed_path and candidate.parent != self.backup_root:
            raise ValueError("backup path is outside the managed backup root")
        if not candidate.is_file():
            return {"ok": False, "sqlite_ok": False, "chain_ok": False, "reason": "missing"}
        try:
            with sqlite3.connect(candidate) as connection:
                connection.execute("PRAGMA query_only = ON")
                connection.row_factory = sqlite3.Row
                quick = str(connection.execute("PRAGMA quick_check").fetchone()[0])
                chain = _verify_event_chain(connection) if quick == "ok" else {"ok": False, "checked": 0}
            return {
                "ok": quick == "ok" and bool(chain["ok"]),
                "sqlite_ok": quick == "ok",
                "chain_ok": bool(chain["ok"]),
                "checked_events": int(chain.get("checked", 0)),
                "head": chain.get("head"),
                "failed_sequence": chain.get("failed_sequence"),
            }
        except (sqlite3.Error, OSError) as exc:
            return {
                "ok": False,
                "sqlite_ok": False,
                "chain_ok": False,
                "reason": type(exc).__name__,
            }

    def restore_to(
        self,
        backup_id_or_path: str | os.PathLike[str],
        destination_state_root: str | os.PathLike[str],
    ) -> dict[str, Any]:
        source_path = self._managed_backup_path(backup_id_or_path)
        verification = self.verify_path(source_path)
        if not verification["ok"]:
            raise RuntimeError("only a verified backup may be restored")
        destination_root = Path(destination_state_root).expanduser().resolve()
        if destination_root == self.store.state_root:
            raise ValueError("in-place restore of the active state root is forbidden")
        destination_root.mkdir(parents=True, exist_ok=True, mode=0o700)
        destination = destination_root / "events.sqlite3"
        if destination.exists():
            raise FileExistsError("restore destination already contains an event database")
        temporary = destination_root / f".restore-{uuid.uuid4().hex}.tmp"
        try:
            with sqlite3.connect(source_path) as source, sqlite3.connect(temporary) as target:
                source.execute("PRAGMA query_only = ON")
                source.backup(target)
            os.chmod(temporary, 0o600)
            restored_verification = self.verify_path(temporary, require_managed_path=False)
            if not restored_verification["ok"]:
                raise RuntimeError("restored database failed verification")
            temporary.replace(destination)
            os.chmod(destination, 0o600)
        finally:
            temporary.unlink(missing_ok=True)
        restored_at = utc_now()
        self.store.append(
            "backup",
            source_path.stem,
            "resilience.restore.prepared",
            {
                "backup_id": source_path.stem,
                "restored_at": restored_at,
                "destination_recorded": False,
                "auto_started": False,
                "verification": restored_verification,
            },
        )
        return {
            "ok": True,
            "backup_id": source_path.stem,
            "destination": str(destination),
            "verification": restored_verification,
            "auto_started": False,
        }

    def list_backups(self, *, limit: int = 100) -> list[dict[str, Any]]:
        result: list[dict[str, Any]] = []
        for path in sorted(self.backup_root.glob("backup-*.json"), reverse=True)[: max(1, min(int(limit), 1000))]:
            try:
                payload = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                continue
            result.append(payload)
        return result

    def _managed_backup_path(self, value: str | os.PathLike[str]) -> Path:
        raw = Path(value)
        if raw.parent == Path(".") and not raw.suffix:
            raw = self.backup_root / f"{raw.name}.sqlite3"
        candidate = raw.expanduser().resolve()
        if candidate.parent != self.backup_root or candidate.suffix != ".sqlite3":
            raise ValueError("backup is outside the managed backup root")
        return candidate


class RecoveryManager:
    """Reconcile interrupted leases and report bounded recovery readiness."""

    def __init__(
        self,
        store: EventStore,
        *,
        queue: DurableJobQueue | None = None,
        delivery: DeliveryOutbox | None = None,
    ):
        self.store = store
        self.queue = queue
        self.delivery = delivery

    def reconcile(
        self,
        *,
        now: datetime | str | None = None,
        min_disk_free_bytes: int = 64 * 1024 * 1024,
    ) -> dict[str, Any]:
        current = _iso(now)
        quick = self.store.quick_check()
        disk_free = int(shutil.disk_usage(self.store.state_root).free)
        jobs = (
            self.queue.recover_expired(now=now)
            if self.queue is not None
            else {"recovered": 0, "quarantined": 0, "dead_lettered": 0}
        )
        deliveries = (
            self.delivery.recover_expired(now=now)
            if self.delivery is not None
            else {"recovered": 0, "dead_lettered": 0}
        )
        ok = bool(quick["ok"] and disk_free >= int(min_disk_free_bytes))
        payload = {
            "ok": ok,
            "status": "ready" if ok else "degraded",
            "reconciled_at": current,
            "sqlite_quick_check": quick["ok"],
            "disk_free_bytes": disk_free,
            "disk_headroom_ready": disk_free >= int(min_disk_free_bytes),
            "jobs": jobs,
            "deliveries": deliveries,
            "destructive_actions": False,
        }
        self.store.append("recovery", "startup", "resilience.recovery.reconciled", payload, occurred_at=current)
        return payload

    @staticmethod
    def chaos_scenarios() -> list[dict[str, Any]]:
        """Return safe test recipes; this method never injects a runtime fault."""
        return [
            {"id": "worker_crash_after_lease", "expected": "expired lease returns to retry_wait"},
            {"id": "worker_crash_after_remote_ack", "expected": "same idempotency key returns the owner receipt"},
            {"id": "database_busy", "expected": "bounded wait then retry; no duplicate chain event"},
            {"id": "disk_headroom_low", "expected": "readiness degrades and new work is not leased"},
            {"id": "connector_partition", "expected": "backoff and circuit open; scans continue locally"},
            {"id": "corrupt_backup", "expected": "restore fails before destination activation"},
            {"id": "telemetry_unavailable", "expected": "local truth continues; freshness becomes explicit"},
        ]


__all__ = ["BackupManager", "RecoveryManager"]
