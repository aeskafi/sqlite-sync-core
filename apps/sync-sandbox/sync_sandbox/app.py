"""Core state manager for apps/sync-sandbox supporting multi-profile local-first sync."""

from __future__ import annotations

import base64
import json
import os
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from sync_core import (
    DeviceSigner,
    OutboxManager,
    SyncClient,
    SyncDatabase,
    SyncScope,
    TransportError,
    build_client_seed_push,
    build_sync_table_ddl,
    export_encrypted_backup,
    generate_backup_key,
    restore_encrypted_backup,
    utc_now_rfc3339,
    uuidv7,
)

from .security import SandboxRestrictedKeyStore, ValidatedRelayTarget, validate_relay_url

ALLOWED_SYNC_INTERVALS: dict[str, float] = {
    "10s": 10.0,
    "30s": 30.0,
    "5m": 300.0,
    "30m": 1800.0,
}

ITEMS_TABLE_DDL = build_sync_table_ddl(
    "items",
    [
        "title TEXT NOT NULL",
        "body TEXT NOT NULL DEFAULT ''",
        "tags_json TEXT NOT NULL DEFAULT '[]'",
    ],
)


def _http_json(
    method: str,
    url: str,
    body: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
    timeout: float = 10.0,
) -> tuple[int, dict[str, Any]]:
    data = json.dumps(body, separators=(",", ":"), sort_keys=True).encode("utf-8") if body is not None else None
    hdrs = dict(headers or {})
    if data is not None:
        hdrs["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8")
            return resp.status, (json.loads(raw) if raw else {})
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError:
            parsed = {"error": raw or f"HTTP {exc.code}"}
        return exc.code, parsed
    except urllib.error.URLError as exc:
        raise TransportError(f"Cannot reach relay: {exc.reason}") from exc


def _normalize_tags(tags: list[str] | str | None) -> list[str]:
    if tags is None:
        return []
    if isinstance(tags, str):
        raw = [t.strip() for t in tags.split(",")]
    else:
        raw = [str(t).strip() for t in tags]
    seen: list[str] = []
    for t in raw:
        norm = t.lower()
        if norm and norm not in seen:
            seen.append(norm)
    return seen


@dataclass
class ProfileSession:
    relay_url: str | None = None
    relay_warnings: list[str] = field(default_factory=list)
    tenant_id: str | None = None
    user_id: str | None = None
    email: str | None = None
    device_id: str | None = None
    access_token: str | None = None
    refresh_token: str | None = None
    status: str = "Offline"  # Offline | Syncing | Synced | Conflict | Auth Error
    last_error: str | None = None
    last_sync_latency_ms: float | None = None
    last_sync_at: str | None = None
    auto_sync_enabled: bool = False
    auto_sync_interval: str = "30s"
    last_verification_token: str | None = None


class SandboxProfile:
    """Isolated client profile with its own SQLite WAL DB, Ed25519 key, and relay target."""

    def __init__(self, profile_id: str, base_dir: Path) -> None:
        self.profile_id = "".join(c for c in profile_id if c.isalnum() or c in ("-", "_")) or "default"
        self.dir = base_dir / self.profile_id
        self.dir.mkdir(parents=True, exist_ok=True)
        self.db_path = self.dir / "sandbox.sqlite"
        self.config_path = self.dir / "profile.json"
        self.keys_dir = self.dir / "keys"
        self.keystore = SandboxRestrictedKeyStore(self.keys_dir)
        self._lock = threading.RLock()
        self._sync_lock = threading.Lock()

        self.db = SyncDatabase(self.db_path, auto_migrate=True)
        self.db.conn.executescript(ITEMS_TABLE_DDL)

        self.session = ProfileSession()
        self._load_persisted_config()
        if not self.session.device_id:
            self.session.device_id = f"sbx-{self.profile_id}-{uuidv7()}"
            self._save_persisted_config()

        self._auto_stop = threading.Event()
        self._auto_thread: threading.Thread | None = None

    def _load_persisted_config(self) -> None:
        if not self.config_path.exists():
            return
        try:
            data = json.loads(self.config_path.read_text(encoding="utf-8"))
        except Exception:
            return
        self.session.relay_url = data.get("relay_url")
        self.session.relay_warnings = list(data.get("relay_warnings", []))
        self.session.tenant_id = data.get("tenant_id")
        self.session.user_id = data.get("user_id")
        self.session.email = data.get("email")
        self.session.device_id = data.get("device_id")
        self.session.auto_sync_interval = data.get("auto_sync_interval", "30s")

    def _save_persisted_config(self) -> None:
        # Never persist plaintext access/refresh tokens to disk.
        data = {
            "relay_url": self.session.relay_url,
            "relay_warnings": self.session.relay_warnings,
            "tenant_id": self.session.tenant_id,
            "user_id": self.session.user_id,
            "email": self.session.email,
            "device_id": self.session.device_id,
            "auto_sync_interval": self.session.auto_sync_interval,
        }
        self.config_path.write_text(json.dumps(data, indent=2, sort_keys=True), encoding="utf-8")

    def _scope(self) -> SyncScope:
        tenant = self.session.tenant_id or "local-offline"
        user = self.session.user_id or "local-user"
        device = self.session.device_id or "local-device"
        return SyncScope(tenant_id=tenant, user_id=user, device_id=device)

    def _outbox(self) -> OutboxManager:
        return OutboxManager(
            self.db,
            self._scope(),
            allowed_tables=["items"],
            conflict_policy="quarantined",
        )

    def _get_or_enroll_local_signer(self) -> tuple[DeviceSigner, str, bool]:
        device_id = self.session.device_id or f"sbx-{uuidv7()}"
        self.session.device_id = device_id
        existing = self.keystore.load_private_key(device_id)
        if existing is not None:
            signer = DeviceSigner.load(device_id, self.keystore)
            return signer, signer.public_key_b64, False
        signer, pub_b64 = DeviceSigner.enroll(device_id, self.keystore)
        return signer, pub_b64, True

    def _require_relay_url(self) -> str:
        if not self.session.relay_url:
            raise ValueError("No relay target configured. Set a relay URL first.")
        return self.session.relay_url

    def _require_access_token(self) -> str:
        if not self.session.access_token:
            self.session.status = "Auth Error"
            self.session.last_error = "Not signed in"
            raise PermissionError("Sign in required before contacting relay.")
        return self.session.access_token

    # --- Relay Target Loader ---

    def set_relay_url(self, raw_url: str) -> ValidatedRelayTarget:
        target = validate_relay_url(raw_url)
        with self._lock:
            self.session.relay_url = target.normalized_url
            self.session.relay_warnings = list(target.warnings)
            self._save_persisted_config()
        return target

    def check_relay_health(self) -> dict[str, Any]:
        url = self._require_relay_url()
        t0 = time.perf_counter()
        try:
            code, resp = _http_json("GET", f"{url}/healthz", timeout=4.0)
            latency_ms = round((time.perf_counter() - t0) * 1000, 2)
            ok = code == 200 and resp.get("status") == "ok"
            if not ok:
                self.session.status = "Offline"
                self.session.last_error = f"Health check returned HTTP {code}"
            elif self.session.status == "Offline":
                self.session.status = "Synced" if self.session.access_token else "Offline"
            return {"ok": ok, "status_code": code, "latency_ms": latency_ms, "relay_url": url, "warnings": self.session.relay_warnings}
        except TransportError as exc:
            self.session.status = "Offline"
            self.session.last_error = str(exc)
            return {"ok": False, "error": str(exc), "relay_url": url, "warnings": self.session.relay_warnings}

    # --- Auth & Device Flow ---

    def sign_up(self, *, tenant_id: str, email: str, password: str, auto_verify: bool = False) -> dict[str, Any]:
        url = self._require_relay_url()
        code, resp = _http_json(
            "POST",
            f"{url}/v1/auth/register",
            {"tenant_id": tenant_id, "email": email, "password": password},
        )
        if code != 201:
            raise ValueError(resp.get("message") or resp.get("error") or f"Sign-up failed (HTTP {code})")
        self.session.last_verification_token = resp.get("verification_token")
        if auto_verify and resp.get("verification_token"):
            self.verify_email(resp["verification_token"])
            resp["email_verified"] = True
        return resp

    def verify_email(self, verification_token: str) -> dict[str, Any]:
        url = self._require_relay_url()
        code, resp = _http_json(
            "POST",
            f"{url}/v1/auth/verify-email",
            {"verification_token": verification_token},
        )
        if code != 200:
            raise ValueError(resp.get("message") or resp.get("error") or f"Email verification failed (HTTP {code})")
        self.session.last_verification_token = None
        return resp

    def sign_in(self, *, email: str, password: str, auto_enroll_device: bool = True) -> dict[str, Any]:
        url = self._require_relay_url()
        device_id = self.session.device_id
        code, resp = _http_json(
            "POST",
            f"{url}/v1/auth/login",
            {"email": email, "password": password, "device_id": device_id},
        )
        if code != 200:
            self.session.status = "Auth Error"
            self.session.last_error = resp.get("message") or resp.get("error") or "Login failed"
            raise PermissionError(self.session.last_error)

        with self._lock:
            self.session.tenant_id = resp["tenant_id"]
            self.session.user_id = resp["user_id"]
            self.session.email = email.strip().lower()
            self.session.access_token = resp["access_token"]
            self.session.refresh_token = resp["refresh_token"]
            self.session.last_error = None
            self.session.status = "Synced"
            self._save_persisted_config()

        if auto_enroll_device:
            self.enroll_device(label=f"sandbox-{self.profile_id}")

        return {
            "user_id": self.session.user_id,
            "tenant_id": self.session.tenant_id,
            "device_id": self.session.device_id,
            "email": self.session.email,
        }

    def refresh_tokens(self) -> dict[str, Any]:
        url = self._require_relay_url()
        if not self.session.refresh_token:
            raise PermissionError("No refresh token available.")
        code, resp = _http_json(
            "POST",
            f"{url}/v1/auth/refresh",
            {"refresh_token": self.session.refresh_token},
        )
        if code != 200:
            self.session.status = "Auth Error"
            self.session.last_error = resp.get("message") or "Token refresh failed"
            self.session.access_token = None
            self.session.refresh_token = None
            raise PermissionError(self.session.last_error)
        self.session.access_token = resp["access_token"]
        self.session.refresh_token = resp["refresh_token"]
        self.session.last_error = None
        if self.session.status == "Auth Error":
            self.session.status = "Synced"
        return {"refreshed": True, "expires_in": resp.get("expires_in")}

    def sign_out(self) -> None:
        self.stop_auto_sync()
        with self._lock:
            self.session.access_token = None
            self.session.refresh_token = None
            self.session.status = "Offline"
            self.session.last_error = None

    def enroll_device(self, label: str | None = None) -> dict[str, Any]:
        url = self._require_relay_url()
        token = self._require_access_token()
        signer, pub_b64, _ = self._get_or_enroll_local_signer()
        code, resp = _http_json(
            "POST",
            f"{url}/v1/devices/enroll",
            {
                "device_id": signer.device_id,
                "public_key_b64": pub_b64,
                "label": label or f"sandbox-{self.profile_id}",
            },
            headers={"Authorization": f"Bearer {token}"},
        )
        if code == 201:
            return {"device_id": signer.device_id, "enrolled": True, "public_key_b64": pub_b64}
        if code == 401 and "already enrolled" in str(resp.get("message", "")).lower():
            return {"device_id": signer.device_id, "enrolled": True, "already_enrolled": True}
        raise ValueError(resp.get("message") or resp.get("error") or f"Device enroll failed (HTTP {code})")

    def list_devices(self) -> list[dict[str, Any]]:
        url = self._require_relay_url()
        token = self._require_access_token()
        code, resp = _http_json(
            "GET",
            f"{url}/v1/devices",
            headers={"Authorization": f"Bearer {token}"},
        )
        if code != 200:
            raise ValueError(resp.get("message") or f"Failed to list devices (HTTP {code})")
        return list(resp.get("devices", []))

    def revoke_device(self, device_id: str) -> dict[str, Any]:
        url = self._require_relay_url()
        token = self._require_access_token()
        code, resp = _http_json(
            "POST",
            f"{url}/v1/devices/revoke",
            {"device_id": device_id},
            headers={"Authorization": f"Bearer {token}"},
        )
        if code != 200:
            raise ValueError(resp.get("message") or f"Device revoke failed (HTTP {code})")
        return resp

    # --- Local CRUD + Search + Tagging ---

    def create_item(self, *, title: str, body: str = "", tags: list[str] | str | None = None) -> dict[str, Any]:
        if not title.strip():
            raise ValueError("Item title is required")
        item_id = uuidv7()
        tags_list = _normalize_tags(tags)
        self._outbox().write_and_enqueue(
            table_name="items",
            row_id=item_id,
            operation="INSERT",
            payload={
                "title": title.strip(),
                "body": body,
                "tags_json": json.dumps(tags_list),
            },
        )
        return self.get_item(item_id)  # type: ignore[return-value]

    def update_item(
        self,
        item_id: str,
        *,
        title: str | None = None,
        body: str | None = None,
        tags: list[str] | str | None = None,
    ) -> dict[str, Any]:
        current = self.get_item(item_id, include_deleted=True)
        if current is None:
            raise KeyError(f"Item {item_id!r} not found")
        new_title = title.strip() if title is not None else current["title"]
        new_body = body if body is not None else current["body"]
        new_tags = _normalize_tags(tags) if tags is not None else current["tags"]
        self._outbox().write_and_enqueue(
            table_name="items",
            row_id=item_id,
            operation="UPDATE",
            payload={
                "title": new_title,
                "body": new_body,
                "tags_json": json.dumps(new_tags),
                "is_deleted": 0,
            },
        )
        return self.get_item(item_id, include_deleted=True)  # type: ignore[return-value]

    def soft_delete_item(self, item_id: str) -> dict[str, Any]:
        current = self.get_item(item_id, include_deleted=True)
        if current is None:
            raise KeyError(f"Item {item_id!r} not found")
        self._outbox().write_and_enqueue(
            table_name="items",
            row_id=item_id,
            operation="DELETE",
            payload={
                "title": current["title"],
                "body": current["body"],
                "tags_json": json.dumps(current["tags"]),
            },
        )
        return self.get_item(item_id, include_deleted=True)  # type: ignore[return-value]

    def restore_item(self, item_id: str) -> dict[str, Any]:
        current = self.get_item(item_id, include_deleted=True)
        if current is None:
            raise KeyError(f"Item {item_id!r} not found")
        return self.update_item(item_id, title=current["title"], body=current["body"], tags=current["tags"])

    def get_item(self, item_id: str, *, include_deleted: bool = False) -> dict[str, Any] | None:
        sql = "SELECT * FROM items WHERE id = ? AND tenant_id = ?"
        params: tuple[object, ...] = (item_id, self._scope().tenant_id)
        if not include_deleted:
            sql += " AND is_deleted = 0"
        row = self.db.query_one(sql, params)
        return self._format_item(row) if row is not None else None

    def _format_item(self, row: Any) -> dict[str, Any]:
        try:
            tags = json.loads(row["tags_json"] or "[]")
        except json.JSONDecodeError:
            tags = []
        return {
            "id": row["id"],
            "tenant_id": row["tenant_id"],
            "title": row["title"],
            "body": row["body"],
            "tags": tags,
            "version": int(row["version"]),
            "updated_at": row["updated_at"],
            "updated_by_device_id": row["updated_by_device_id"],
            "is_deleted": bool(row["is_deleted"]),
        }

    def list_items(
        self,
        *,
        query: str = "",
        tag: str = "",
        status_filter: str = "active",  # active | deleted | pending | conflict | all
    ) -> list[dict[str, Any]]:
        scope = self._scope()
        sql = "SELECT * FROM items WHERE tenant_id = ?"
        params: list[object] = [scope.tenant_id]

        if status_filter == "active":
            sql += " AND is_deleted = 0"
        elif status_filter == "deleted":
            sql += " AND is_deleted = 1"

        sql += " ORDER BY updated_at DESC"
        rows = self.db.query_all(sql, tuple(params))

        pending_ids = {
            r["row_id"]
            for r in self.db.query_all(
                "SELECT DISTINCT row_id FROM sync_outbox WHERE tenant_id = ? AND status IN ('PENDING', 'IN_FLIGHT', 'FAILED')",
                (scope.tenant_id,),
            )
        }
        conflict_ids = {
            r["row_id"]
            for r in self.db.query_all(
                "SELECT DISTINCT row_id FROM sync_conflicts WHERE tenant_id = ? AND resolved = 0",
                (scope.tenant_id,),
            )
        }

        q_lower = query.strip().lower()
        t_lower = tag.strip().lower()
        items: list[dict[str, Any]] = []
        for row in rows:
            item = self._format_item(row)
            item["sync_pending"] = item["id"] in pending_ids
            item["has_conflict"] = item["id"] in conflict_ids
            if status_filter == "pending" and not item["sync_pending"]:
                continue
            if status_filter == "conflict" and not item["has_conflict"]:
                continue
            if q_lower and q_lower not in item["title"].lower() and q_lower not in item["body"].lower():
                continue
            if t_lower and t_lower not in [str(t).lower() for t in item["tags"]]:
                continue
            items.append(item)
        return items

    def list_all_tags(self) -> list[str]:
        rows = self.db.query_all(
            "SELECT tags_json FROM items WHERE tenant_id = ? AND is_deleted = 0",
            (self._scope().tenant_id,),
        )
        tags: set[str] = set()
        for r in rows:
            try:
                for t in json.loads(r["tags_json"] or "[]"):
                    tags.add(str(t))
            except json.JSONDecodeError:
                pass
        return sorted(tags)

    # --- Sync Controls ---

    def _build_sync_client(self) -> SyncClient:
        url = self._require_relay_url()
        self._require_access_token()
        signer, _, _ = self._get_or_enroll_local_signer()
        return SyncClient(
            base_url=url,
            outbox=self._outbox(),
            signer=signer,
            access_token_provider=lambda: self._require_access_token(),
        )

    def sync_now(self) -> dict[str, Any]:
        if not self._sync_lock.acquire(blocking=False):
            return {
                "ok": True,
                "skipped_concurrent": True,
                "cursor": self._outbox().diagnostics()["last_pulled_cursor"],
                "latency_ms": self.session.last_sync_latency_ms,
                "status": self.session.status,
            }
        try:
            with self._lock:
                self.session.status = "Syncing"
            t0 = time.perf_counter()
            client = self._build_sync_client()
            result = client.sync_once()
            latency_ms = round((time.perf_counter() - t0) * 1000, 2)
            self.session.last_sync_latency_ms = latency_ms
            self.session.last_sync_at = utc_now_rfc3339()

            if result.error:
                err_lower = result.error.lower()
                if "401" in err_lower or "auth" in err_lower or "unauthorized" in err_lower or "pop" in err_lower:
                    self.session.status = "Auth Error"
                else:
                    self.session.status = "Offline"
                self.session.last_error = result.error
                return {
                    "ok": False,
                    "error": result.error,
                    "latency_ms": latency_ms,
                    "cursor": result.last_cursor,
                    "status": self.session.status,
                }

            diag = self._outbox().diagnostics()
            if diag["unresolved_conflicts"] > 0:
                self.session.status = "Conflict"
            else:
                self.session.status = "Synced"
            self.session.last_error = None
            return {
                "ok": True,
                "pushed_batches": result.pushed_batches,
                "pulled_changes": result.pulled_changes,
                "cursor": result.last_cursor,
                "latency_ms": latency_ms,
                "unresolved_conflicts": diag["unresolved_conflicts"],
                "status": self.session.status,
            }
        except PermissionError as exc:
            self.session.status = "Auth Error"
            self.session.last_error = str(exc)
            return {"ok": False, "error": str(exc), "status": self.session.status}
        except Exception as exc:
            self.session.status = "Offline"
            self.session.last_error = str(exc)
            return {"ok": False, "error": str(exc), "status": self.session.status}
        finally:
            self._sync_lock.release()

    def set_auto_sync(self, enabled: bool, interval_key: str = "30s") -> dict[str, Any]:
        if interval_key not in ALLOWED_SYNC_INTERVALS:
            raise ValueError(f"Unsupported interval {interval_key!r}; choose from {list(ALLOWED_SYNC_INTERVALS)}")
        self.session.auto_sync_interval = interval_key
        self.session.auto_sync_enabled = enabled
        self._save_persisted_config()
        self.stop_auto_sync()
        if enabled:
            seconds = ALLOWED_SYNC_INTERVALS[interval_key]
            self._auto_stop.clear()

            def _loop() -> None:
                while not self._auto_stop.wait(seconds):
                    if self.session.access_token and self.session.relay_url:
                        self.sync_now()

            self._auto_thread = threading.Thread(target=_loop, daemon=True, name=f"sandbox-autosync-{self.profile_id}")
            self._auto_thread.start()
        return {"enabled": self.session.auto_sync_enabled, "interval": self.session.auto_sync_interval}

    def stop_auto_sync(self) -> None:
        self._auto_stop.set()
        if self._auto_thread is not None:
            self._auto_thread.join(timeout=1.5)
            self._auto_thread = None

    def list_outbox(self, limit: int = 100) -> list[dict[str, Any]]:
        rows = self.db.query_all(
            """
            SELECT op_id, batch_id, table_name, row_id, operation, base_version,
                   status, attempt_count, last_error, client_timestamp, updated_at
            FROM sync_outbox
            WHERE tenant_id = ?
            ORDER BY created_at DESC
            LIMIT ?
            """,
            (self._scope().tenant_id, limit),
        )
        return [dict(r) for r in rows]

    def list_conflicts(self, *, only_unresolved: bool = False) -> list[dict[str, Any]]:
        sql = "SELECT * FROM sync_conflicts WHERE tenant_id = ?"
        if only_unresolved:
            sql += " AND resolved = 0"
        sql += " ORDER BY detected_at DESC"
        rows = self.db.query_all(sql, (self._scope().tenant_id,))
        out: list[dict[str, Any]] = []
        for r in rows:
            item = dict(r)
            item["local_payload"] = json.loads(r["local_payload_json"]) if r["local_payload_json"] else None
            item["remote_payload"] = json.loads(r["remote_payload_json"]) if r["remote_payload_json"] else None
            out.append(item)
        return out

    def resolve_quarantined_conflict(
        self,
        conflict_id: str,
        *,
        choice: str,  # keep_local | keep_remote | merge
        merged_payload: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        if choice not in ("keep_local", "keep_remote", "merge"):
            raise ValueError("choice must be one of: keep_local, keep_remote, merge")

        row = self.db.query_one(
            "SELECT * FROM sync_conflicts WHERE conflict_id = ? AND tenant_id = ?",
            (conflict_id, self._scope().tenant_id),
        )
        if row is None:
            raise KeyError(f"Conflict {conflict_id!r} not found")

        local_payload = json.loads(row["local_payload_json"]) if row["local_payload_json"] else {}
        remote_payload = json.loads(row["remote_payload_json"]) if row["remote_payload_json"] else {}
        remote_version = int(row["remote_version"] or 0)
        now = utc_now_rfc3339()

        if choice == "keep_remote":
            winning = dict(remote_payload)
            enqueue_push = False
        elif choice == "keep_local":
            winning = dict(local_payload)
            enqueue_push = True
        else:
            if merged_payload is not None:
                winning = dict(merged_payload)
            else:
                winning = dict(remote_payload)
                for k in ("title", "body", "tags_json"):
                    if k in local_payload:
                        winning[k] = local_payload[k]
            enqueue_push = True

        outbox = self._outbox()
        with self.db.transaction() as conn:
            winning["id"] = row["row_id"]
            winning["tenant_id"] = row["tenant_id"]
            winning["updated_at"] = now
            winning["updated_by_device_id"] = self._scope().device_id
            winning["version"] = remote_version if not enqueue_push else remote_version + 1
            winning.setdefault("is_deleted", 0)
            conn.execute(
                """
                INSERT INTO items (id, tenant_id, version, updated_at, updated_by_device_id, is_deleted, title, body, tags_json)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    version = excluded.version,
                    updated_at = excluded.updated_at,
                    updated_by_device_id = excluded.updated_by_device_id,
                    is_deleted = excluded.is_deleted,
                    title = excluded.title,
                    body = excluded.body,
                    tags_json = excluded.tags_json
                """,
                (
                    row["row_id"],
                    row["tenant_id"],
                    winning["version"],
                    now,
                    self._scope().device_id,
                    int(winning["is_deleted"]),
                    str(winning.get("title", "")),
                    str(winning.get("body", "")),
                    str(winning.get("tags_json", "[]")),
                ),
            )
            if enqueue_push:
                outbox.enqueue(
                    conn,
                    table_name="items",
                    row_id=row["row_id"],
                    operation="UPDATE",
                    payload={
                        "title": winning.get("title", ""),
                        "body": winning.get("body", ""),
                        "tags_json": winning.get("tags_json", "[]"),
                        "is_deleted": int(winning.get("is_deleted", 0)),
                    },
                    base_version=remote_version,
                    client_timestamp=now,
                )
            conn.execute(
                """
                UPDATE sync_conflicts
                SET resolved = 1, resolution_json = ?, resolved_at = ?
                WHERE conflict_id = ?
                """,
                (json.dumps({"choice": choice, "applied_version": winning["version"]}), now, conflict_id),
            )

        remaining = self._outbox().diagnostics()["unresolved_conflicts"]
        if remaining == 0 and self.session.status == "Conflict":
            self.session.status = "Synced"
        return {"conflict_id": conflict_id, "choice": choice, "unresolved_conflicts": remaining}

    # --- Encrypted Snapshot Export / Import & DR Seed ---

    def export_snapshot(self, key_hex: str | None = None) -> dict[str, Any]:
        key = bytes.fromhex(key_hex) if key_hex else generate_backup_key()
        snap_dir = self.dir / "snapshots"
        snap_dir.mkdir(parents=True, exist_ok=True)
        out_path = snap_dir / f"snapshot-{int(time.time())}.bundle.json"
        scope = self._scope()
        meta = export_encrypted_backup(
            self.db,
            output_path=out_path,
            key=key,
            tenant_id=scope.tenant_id,
            user_id=scope.user_id,
            device_id=scope.device_id,
        )
        return {
            "bundle_path": str(out_path),
            "key_hex": key.hex(),
            "metadata": meta,
        }

    def verify_and_restore_snapshot(self, *, bundle_path: str, key_hex: str) -> dict[str, Any]:
        key = bytes.fromhex(key_hex)
        restore_path = self.dir / "snapshots" / f"restored-{int(time.time())}.sqlite"
        meta = restore_encrypted_backup(
            bundle_path=bundle_path,
            restore_path=restore_path,
            key=key,
            expected_tenant_id=self._scope().tenant_id,
        )
        return {"restored_path": str(restore_path), "metadata": meta}

    def push_client_seed(self) -> dict[str, Any]:
        url = self._require_relay_url()
        token = self._require_access_token()
        signer, _, _ = self._get_or_enroll_local_signer()
        seed_batch = build_client_seed_push(
            self.db,
            tenant_id=self._scope().tenant_id,
            device_id=signer.device_id,
            tables=["items"],
        )
        raw = json.dumps(seed_batch, sort_keys=True, separators=(",", ":")).encode("utf-8")
        signed = signer.sign_request(
            access_token=token,
            tenant_id=self._scope().tenant_id,
            method="POST",
            path_and_query="/v1/sync/push",
            body=raw,
        )
        req = urllib.request.Request(
            f"{url}/v1/sync/push",
            data=raw,
            headers={**signed.headers, "Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=10.0) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            raise ValueError(f"Seed push failed (HTTP {exc.code}): {exc.read().decode('utf-8', errors='replace')}") from exc

    def status_snapshot(self) -> dict[str, Any]:
        diag = self._outbox().diagnostics()
        return {
            "profile_id": self.profile_id,
            "relay_url": self.session.relay_url,
            "relay_warnings": self.session.relay_warnings,
            "signed_in": bool(self.session.access_token),
            "email": self.session.email,
            "tenant_id": self.session.tenant_id,
            "user_id": self.session.user_id,
            "device_id": self.session.device_id,
            "status": self.session.status,
            "last_error": self.session.last_error,
            "last_sync_latency_ms": self.session.last_sync_latency_ms,
            "last_sync_at": self.session.last_sync_at,
            "auto_sync_enabled": self.session.auto_sync_enabled,
            "auto_sync_interval": self.session.auto_sync_interval,
            "last_verification_token": self.session.last_verification_token,
            "diagnostics": diag,
            "tags": self.list_all_tags(),
        }

    def close(self) -> None:
        self.stop_auto_sync()
        self.db.close()


class SandboxManager:
    """Hosts multiple isolated SandboxProfile instances for side-by-side testing."""

    def __init__(self, data_dir: str | Path = "./sandbox-data") -> None:
        self.data_dir = Path(data_dir)
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self._profiles: dict[str, SandboxProfile] = {}
        self.active_profile_id = "client-a"
        self.get_or_create("client-a")
        self.get_or_create("client-b")

    def get_or_create(self, profile_id: str) -> SandboxProfile:
        safe_id = "".join(c for c in profile_id if c.isalnum() or c in ("-", "_")) or "client-a"
        if safe_id not in self._profiles:
            self._profiles[safe_id] = SandboxProfile(safe_id, self.data_dir)
        return self._profiles[safe_id]

    def switch_profile(self, profile_id: str) -> SandboxProfile:
        prof = self.get_or_create(profile_id)
        self.active_profile_id = prof.profile_id
        return prof

    @property
    def active(self) -> SandboxProfile:
        return self.get_or_create(self.active_profile_id)

    def list_profiles(self) -> list[str]:
        return sorted(self._profiles.keys())

    def close(self) -> None:
        for prof in self._profiles.values():
            prof.close()
