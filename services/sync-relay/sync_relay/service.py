"""Core business logic for sync-relay: auth, device PoP verification, push/pull, and invalidations."""

from __future__ import annotations

import json
import threading
import time
from typing import Any

from sync_core import (
    AuthError,
    ReplayError,
    SignatureError,
    resolve_conflict,
    utc_now_rfc3339,
    uuidv7,
    validate_identifier,
    verify_ed25519_signature,
)

from .audit import AuditLogger, hash_pii
from .auth import AccessClaims, AuthManager, SlidingWindowRateLimiter, hash_token
from .config import RelayConfig
from .store import RelayStore

REQUIRED_POP_HEADERS = (
    "authorization",
    "x-tenant-id",
    "x-device-id",
    "x-timestamp",
    "x-nonce",
    "x-content-sha256",
    "x-signature",
)


class InvalidationHub:
    """Lightweight in-process pub/sub notifying connected SSE/WebSocket clients of new cursors."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._subscribers: dict[str, list[threading.Event]] = {}
        self._latest_cursor: dict[str, str] = {}

    def publish(self, tenant_id: str, cursor: str) -> None:
        with self._lock:
            self._latest_cursor[tenant_id] = cursor
            for ev in list(self._subscribers.get(tenant_id, [])):
                ev.set()

    def subscribe(self, tenant_id: str) -> threading.Event:
        ev = threading.Event()
        with self._lock:
            self._subscribers.setdefault(tenant_id, []).append(ev)
        return ev

    def unsubscribe(self, tenant_id: str, ev: threading.Event) -> None:
        with self._lock:
            subs = self._subscribers.get(tenant_id, [])
            if ev in subs:
                subs.remove(ev)

    def latest(self, tenant_id: str) -> str:
        with self._lock:
            return self._latest_cursor.get(tenant_id, "0")


class SyncRelayService:
    """Zero-trust relay orchestrator enforcing auth, PoP, tenant scoping, and idempotent sync."""

    def __init__(self, config: RelayConfig, store: RelayStore | None = None) -> None:
        self.config = config
        self.store = store or RelayStore(config.db_path)
        self.auth = AuthManager(config.token_secret, config.access_token_ttl_seconds)
        self.audit = AuditLogger(self.store.conn)
        self.auth_limiter = SlidingWindowRateLimiter(config.auth_rate_limit_per_minute, 60)
        self.sync_limiter = SlidingWindowRateLimiter(config.sync_rate_limit_per_minute, 60)
        self.hub = InvalidationHub()

    # --- Auth & User Lifecycle ---

    def register_user(
        self,
        *,
        tenant_id: str,
        email: str,
        password: str,
        client_key: str = "global",
    ) -> dict[str, Any]:
        if not self.auth_limiter.allow(f"register:{client_key}"):
            raise AuthError("Rate limit exceeded for registration")

        email_norm = email.strip().lower()
        if "@" not in email_norm or "." not in email_norm:
            raise AuthError("Invalid email address")

        pw_hash = self.auth.hash_password(password)
        verification_token = self.auth.generate_opaque_token()
        verification_hash = hash_token(verification_token)
        user_id = uuidv7()
        now = utc_now_rfc3339()

        with self.store.transaction() as conn:
            existing = conn.execute(
                "SELECT 1 FROM relay_users WHERE email_normalized = ?",
                (email_norm,),
            ).fetchone()
            if existing is not None:
                self.audit.log(
                    event_type="auth.register",
                    outcome="denied_duplicate",
                    tenant_id=tenant_id,
                    details={"email": hash_pii(email_norm)},
                )
                raise AuthError("Account already exists")

            conn.execute(
                """
                INSERT INTO relay_users (
                    user_id, tenant_id, email_normalized, password_hash,
                    email_verified, verification_token_hash, created_at
                ) VALUES (?, ?, ?, ?, 0, ?, ?)
                """,
                (user_id, tenant_id, email_norm, pw_hash, verification_hash, now),
            )
            self.audit.log(
                event_type="auth.register",
                outcome="success",
                tenant_id=tenant_id,
                user_id=user_id,
                details={"email": hash_pii(email_norm)},
            )

        return {
            "user_id": user_id,
            "tenant_id": tenant_id,
            "email_verified": False,
            # Returned so deployments/tests can send via SMTP; never log raw token in prod.
            "verification_token": verification_token,
        }

    def verify_email(self, *, verification_token: str) -> bool:
        token_hash = hash_token(verification_token)
        with self.store.transaction() as conn:
            row = conn.execute(
                "SELECT user_id, tenant_id FROM relay_users WHERE verification_token_hash = ?",
                (token_hash,),
            ).fetchone()
            if row is None:
                raise AuthError("Invalid verification token")
            conn.execute(
                """
                UPDATE relay_users
                SET email_verified = 1, verification_token_hash = NULL
                WHERE user_id = ?
                """,
                (row["user_id"],),
            )
            self.audit.log(
                event_type="auth.verify_email",
                outcome="success",
                tenant_id=row["tenant_id"],
                user_id=row["user_id"],
            )
        return True

    def login(
        self,
        *,
        email: str,
        password: str,
        device_id: str | None = None,
        client_key: str = "global",
    ) -> dict[str, Any]:
        if not self.auth_limiter.allow(f"login:{client_key}"):
            raise AuthError("Rate limit exceeded for login")

        email_norm = email.strip().lower()
        row = self.store.query_one(
            """
            SELECT user_id, tenant_id, password_hash, email_verified
            FROM relay_users WHERE email_normalized = ?
            """,
            (email_norm,),
        )
        if row is None or not self.auth.verify_password(row["password_hash"], password):
            with self.store.transaction():
                self.audit.log(
                    event_type="auth.login",
                    outcome="denied_bad_credentials",
                    details={"email": hash_pii(email_norm)},
                )
            raise AuthError("Invalid credentials")

        if self.config.require_verified_email and int(row["email_verified"]) != 1:
            with self.store.transaction():
                self.audit.log(
                    event_type="auth.login",
                    outcome="denied_unverified_email",
                    tenant_id=row["tenant_id"],
                    user_id=row["user_id"],
                )
            raise AuthError("Email verification required")

        access_token = self.auth.mint_access_token(
            user_id=row["user_id"],
            tenant_id=row["tenant_id"],
            device_id=device_id,
        )
        raw_refresh = self.auth.generate_opaque_token()
        family_id = uuidv7()
        now_ts = int(time.time())
        with self.store.transaction() as conn:
            conn.execute(
                """
                INSERT INTO relay_refresh_tokens (
                    token_hash, family_id, user_id, tenant_id, device_id,
                    expires_at, revoked, used, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, 0, 0, ?)
                """,
                (
                    hash_token(raw_refresh),
                    family_id,
                    row["user_id"],
                    row["tenant_id"],
                    device_id,
                    now_ts + self.config.refresh_token_ttl_seconds,
                    utc_now_rfc3339(),
                ),
            )
            self.audit.log(
                event_type="auth.login",
                outcome="success",
                tenant_id=row["tenant_id"],
                user_id=row["user_id"],
                device_id=device_id,
            )

        return {
            "user_id": row["user_id"],
            "tenant_id": row["tenant_id"],
            "access_token": access_token,
            "refresh_token": raw_refresh,
            "expires_in": self.config.access_token_ttl_seconds,
        }

    def refresh_session(self, *, refresh_token: str) -> dict[str, Any]:
        """Rotate refresh token with automatic reuse detection (revokes entire token family)."""
        token_h = hash_token(refresh_token)
        now_ts = int(time.time())
        reuse_detected = False
        with self.store.transaction() as conn:
            row = conn.execute(
                """
                SELECT token_hash, family_id, user_id, tenant_id, device_id, expires_at, revoked, used
                FROM relay_refresh_tokens WHERE token_hash = ?
                """,
                (token_h,),
            ).fetchone()
            if row is None:
                raise AuthError("Invalid refresh token")

            if int(row["used"]) == 1 or int(row["revoked"]) == 1:
                # Reuse detected! Revoke the entire token family immediately and COMMIT before raising.
                conn.execute(
                    "UPDATE relay_refresh_tokens SET revoked = 1 WHERE family_id = ?",
                    (row["family_id"],),
                )
                self.audit.log(
                    event_type="auth.refresh_reuse_detected",
                    outcome="family_revoked",
                    tenant_id=row["tenant_id"],
                    user_id=row["user_id"],
                    device_id=row["device_id"],
                )
                reuse_detected = True
            elif int(row["expires_at"]) <= now_ts:
                raise AuthError("Refresh token expired")
            else:
                conn.execute(
                    "UPDATE relay_refresh_tokens SET used = 1 WHERE token_hash = ?",
                    (token_h,),
                )
                new_refresh = self.auth.generate_opaque_token()
                conn.execute(
                    """
                    INSERT INTO relay_refresh_tokens (
                        token_hash, family_id, user_id, tenant_id, device_id,
                        expires_at, revoked, used, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, 0, 0, ?)
                    """,
                    (
                        hash_token(new_refresh),
                        row["family_id"],
                        row["user_id"],
                        row["tenant_id"],
                        row["device_id"],
                        now_ts + self.config.refresh_token_ttl_seconds,
                        utc_now_rfc3339(),
                    ),
                )
                self.audit.log(
                    event_type="auth.refresh",
                    outcome="rotated",
                    tenant_id=row["tenant_id"],
                    user_id=row["user_id"],
                    device_id=row["device_id"],
                )

        if reuse_detected:
            raise AuthError("Refresh token reuse detected; session family revoked")

        access_token = self.auth.mint_access_token(
            user_id=row["user_id"],
            tenant_id=row["tenant_id"],
            device_id=row["device_id"],
        )
        return {
            "access_token": access_token,
            "refresh_token": new_refresh,
            "expires_in": self.config.access_token_ttl_seconds,
        }

    # --- Device Enrollment ---

    def _authenticate_bearer(self, headers: dict[str, str]) -> AccessClaims:
        lower = {k.lower(): v for k, v in headers.items()}
        auth_header = lower.get("authorization", "")
        if not auth_header.startswith("Bearer "):
            raise AuthError("Missing or malformed Bearer Authorization header")
        token = auth_header[7:].strip()
        return self.auth.verify_access_token(token)

    def enroll_device(
        self,
        *,
        headers: dict[str, str],
        device_id: str,
        public_key_b64: str,
        label: str | None = None,
    ) -> dict[str, Any]:
        claims = self._authenticate_bearer(headers)
        now = utc_now_rfc3339()
        with self.store.transaction() as conn:
            existing = conn.execute(
                "SELECT tenant_id, user_id FROM relay_devices WHERE device_id = ?",
                (device_id,),
            ).fetchone()
            if existing is not None:
                raise AuthError("Device ID is already enrolled")

            conn.execute(
                """
                INSERT INTO relay_devices (
                    device_id, tenant_id, user_id, public_key_b64, label, revoked, enrolled_at
                ) VALUES (?, ?, ?, ?, ?, 0, ?)
                """,
                (device_id, claims.tenant_id, claims.user_id, public_key_b64, label, now),
            )
            self.audit.log(
                event_type="device.enroll",
                outcome="success",
                tenant_id=claims.tenant_id,
                user_id=claims.user_id,
                device_id=device_id,
            )
        return {
            "device_id": device_id,
            "tenant_id": claims.tenant_id,
            "user_id": claims.user_id,
            "enrolled_at": now,
        }

    def list_devices(self, *, headers: dict[str, str]) -> dict[str, Any]:
        claims = self._authenticate_bearer(headers)
        rows = self.store.query_all(
            """
            SELECT device_id, label, revoked, enrolled_at
            FROM relay_devices
            WHERE tenant_id = ? AND user_id = ?
            ORDER BY enrolled_at DESC
            """,
            (claims.tenant_id, claims.user_id),
        )
        return {
            "devices": [
                {
                    "device_id": r["device_id"],
                    "label": r["label"],
                    "revoked": bool(r["revoked"]),
                    "enrolled_at": r["enrolled_at"],
                }
                for r in rows
            ]
        }

    def revoke_device(self, *, headers: dict[str, str], device_id: str) -> dict[str, Any]:
        claims = self._authenticate_bearer(headers)
        with self.store.transaction() as conn:
            row = conn.execute(
                """
                SELECT tenant_id, user_id, revoked
                FROM relay_devices
                WHERE device_id = ?
                """,
                (device_id,),
            ).fetchone()
            if (
                row is None
                or row["tenant_id"] != claims.tenant_id
                or row["user_id"] != claims.user_id
            ):
                raise AuthError("Device not found in caller scope")

            conn.execute(
                "UPDATE relay_devices SET revoked = 1 WHERE device_id = ? AND tenant_id = ? AND user_id = ?",
                (device_id, claims.tenant_id, claims.user_id),
            )
            self.audit.log(
                event_type="device.revoke",
                outcome="success",
                tenant_id=claims.tenant_id,
                user_id=claims.user_id,
                device_id=device_id,
            )
        return {"device_id": device_id, "revoked": True}

    # --- Zero-Trust PoP Request Guard ---

    def verify_sync_request(
        self,
        *,
        method: str,
        path_and_query: str,
        headers: dict[str, str],
        body: bytes,
    ) -> AccessClaims:
        lower = {k.lower(): v for k, v in headers.items()}
        missing = [h for h in REQUIRED_POP_HEADERS if not lower.get(h)]
        if missing:
            raise AuthError(f"Missing required PoP headers: {', '.join(missing)}")

        claims = self._authenticate_bearer(lower)
        header_tenant = lower["x-tenant-id"]
        header_device = lower["x-device-id"]
        timestamp_str = lower["x-timestamp"]
        nonce = lower["x-nonce"]
        content_sha256 = lower["x-content-sha256"]
        signature_b64 = lower["x-signature"]

        if header_tenant != claims.tenant_id:
            with self.store.transaction():
                self.audit.log(
                    event_type="sync.auth",
                    outcome="denied_tenant_mismatch",
                    tenant_id=claims.tenant_id,
                    user_id=claims.user_id,
                    device_id=header_device,
                )
            raise AuthError("X-Tenant-Id does not match token tenant scope")

        if not self.sync_limiter.allow(f"sync:{claims.tenant_id}:{header_device}"):
            raise AuthError("Sync rate limit exceeded")

        # Validate clock skew (±30s default)
        try:
            ts_int = int(timestamp_str)
        except ValueError as exc:
            raise ReplayError("Invalid X-Timestamp header") from exc

        now_ts = int(time.time())
        if abs(now_ts - ts_int) > self.config.clock_skew_seconds:
            with self.store.transaction():
                self.audit.log(
                    event_type="sync.pop",
                    outcome="denied_clock_skew",
                    tenant_id=claims.tenant_id,
                    user_id=claims.user_id,
                    device_id=header_device,
                )
            raise ReplayError("Request timestamp outside allowed clock skew window")

        device = self.store.query_one(
            """
            SELECT tenant_id, user_id, public_key_b64, revoked
            FROM relay_devices WHERE device_id = ?
            """,
            (header_device,),
        )
        if (
            device is None
            or int(device["revoked"]) == 1
            or device["tenant_id"] != claims.tenant_id
            or device["user_id"] != claims.user_id
        ):
            raise AuthError("Device is not enrolled, revoked, or outside caller scope")

        # Verify SHA-256 body digest & Ed25519 signature BEFORE recording nonce
        try:
            verify_ed25519_signature(
                public_key_b64=device["public_key_b64"],
                signature_b64=signature_b64,
                method=method,
                path_and_query=path_and_query,
                timestamp=timestamp_str,
                nonce=nonce,
                body=body,
                claimed_content_sha256=content_sha256,
            )
        except SignatureError:
            with self.store.transaction():
                self.audit.log(
                    event_type="sync.pop",
                    outcome="denied_invalid_signature",
                    tenant_id=claims.tenant_id,
                    user_id=claims.user_id,
                    device_id=header_device,
                )
            raise

        # Atomic nonce replay protection
        with self.store.transaction() as conn:
            conn.execute("DELETE FROM relay_nonces WHERE expires_at <= ?", (now_ts,))
            seen = conn.execute(
                "SELECT 1 FROM relay_nonces WHERE device_id = ? AND nonce = ?",
                (header_device, nonce),
            ).fetchone()
            if seen is not None:
                self.audit.log(
                    event_type="sync.pop",
                    outcome="denied_replayed_nonce",
                    tenant_id=claims.tenant_id,
                    user_id=claims.user_id,
                    device_id=header_device,
                )
                raise ReplayError("Replayed X-Nonce detected")

            conn.execute(
                "INSERT INTO relay_nonces (device_id, nonce, expires_at) VALUES (?, ?, ?)",
                (header_device, nonce, now_ts + self.config.nonce_ttl_seconds),
            )

        return AccessClaims(
            user_id=claims.user_id,
            tenant_id=claims.tenant_id,
            device_id=header_device,
            exp=claims.exp,
            iat=claims.iat,
            jti=claims.jti,
        )

    # --- Sync Push / Pull API ---

    def _current_cursor(self, conn: Any, tenant_id: str) -> str:
        row = conn.execute(
            "SELECT MAX(seq) FROM relay_change_log WHERE tenant_id = ?",
            (tenant_id,),
        ).fetchone()
        return str(row[0]) if row and row[0] is not None else "0"

    def handle_push(self, claims: AccessClaims, body: dict[str, Any]) -> dict[str, Any]:
        batch_id = str(body.get("batch_id", ""))
        device_id = str(body.get("device_id", ""))
        changes = body.get("changes", [])

        if not batch_id:
            raise AuthError("Missing batch_id")
        if device_id != claims.device_id:
            raise AuthError("Payload device_id does not match authenticated X-Device-Id")

        with self.store.transaction() as conn:
            # Idempotent batch replay check
            prior = conn.execute(
                "SELECT response_json FROM relay_batches WHERE tenant_id = ? AND batch_id = ?",
                (claims.tenant_id, batch_id),
            ).fetchone()
            if prior is not None:
                replay_resp = json.loads(prior["response_json"])
                replay_resp["idempotent_replay"] = True
                self.audit.log(
                    event_type="sync.push",
                    outcome="idempotent_replay",
                    tenant_id=claims.tenant_id,
                    user_id=claims.user_id,
                    device_id=device_id,
                    details={"batch_id": batch_id},
                )
                return replay_resp

            accepted_op_ids: list[str] = []
            conflicts: list[dict[str, Any]] = []
            rejected: list[dict[str, Any]] = []
            now = utc_now_rfc3339()

            for change in changes:
                op_id = str(change.get("op_id", ""))
                table_name = str(change.get("table_name", ""))
                row_id = str(change.get("row_id", ""))
                operation = str(change.get("operation", "")).upper()
                base_version = int(change.get("base_version", 0))
                client_ts = str(change.get("client_timestamp", now))
                payload = change.get("payload")

                try:
                    safe_table = validate_identifier(table_name, "table_name")
                except ValueError:
                    rejected.append({"op_id": op_id, "reason": "invalid_table_name"})
                    continue

                if self.config.allowed_tables is not None and safe_table not in self.config.allowed_tables:
                    rejected.append({"op_id": op_id, "reason": "table_not_allowed"})
                    continue

                if operation not in ("INSERT", "UPDATE", "DELETE"):
                    rejected.append({"op_id": op_id, "reason": "invalid_operation"})
                    continue

                existing = conn.execute(
                    """
                    SELECT version, is_deleted, origin_device_id, updated_at, payload_json
                    FROM relay_rows
                    WHERE tenant_id = ? AND table_name = ? AND row_id = ?
                    """,
                    (claims.tenant_id, safe_table, row_id),
                ).fetchone()

                server_version = int(existing["version"]) if existing else 0
                server_payload = (
                    json.loads(existing["payload_json"])
                    if existing and existing["payload_json"]
                    else None
                )

                # Optimistic concurrency control: base_version must match current server version.
                if existing is not None and base_version != server_version:
                    policy = self.config.default_conflict_policy
                    resolution = resolve_conflict(
                        policy,  # type: ignore[arg-type]
                        local_payload=payload,
                        remote_payload=server_payload,
                        local_timestamp=client_ts,
                        remote_timestamp=existing["updated_at"],
                        reason="base_version_mismatch",
                    )
                    if policy == "lww_field" and resolution.merged_payload is not None:
                        next_ver = server_version + 1
                        merged_json = json.dumps(resolution.merged_payload, sort_keys=True)
                        conn.execute(
                            """
                            UPDATE relay_rows
                            SET version = ?, origin_device_id = ?, updated_at = ?, payload_json = ?
                            WHERE tenant_id = ? AND table_name = ? AND row_id = ?
                            """,
                            (
                                next_ver,
                                device_id,
                                now,
                                merged_json,
                                claims.tenant_id,
                                safe_table,
                                row_id,
                            ),
                        )
                        conn.execute(
                            """
                            INSERT INTO relay_change_log (
                                change_id, tenant_id, table_name, row_id, operation,
                                version, origin_device_id, updated_at, payload_json
                            ) VALUES (?, ?, ?, ?, 'UPDATE', ?, ?, ?, ?)
                            """,
                            (
                                uuidv7(),
                                claims.tenant_id,
                                safe_table,
                                row_id,
                                next_ver,
                                device_id,
                                now,
                                merged_json,
                            ),
                        )
                        accepted_op_ids.append(op_id)
                        continue

                    conflicts.append(
                        {
                            "op_id": op_id,
                            "table_name": safe_table,
                            "row_id": row_id,
                            "policy_applied": policy,
                            "server_version": server_version,
                            "server_payload": server_payload,
                            "reason": resolution.reason,
                        }
                    )
                    continue

                next_version = server_version + 1
                is_deleted = 1 if operation == "DELETE" else 0
                stored_payload: dict[str, Any] = dict(payload or {})
                stored_payload["id"] = row_id
                stored_payload["tenant_id"] = claims.tenant_id
                stored_payload["version"] = next_version
                stored_payload["updated_at"] = now
                stored_payload["updated_by_device_id"] = device_id
                stored_payload["is_deleted"] = is_deleted
                payload_json = json.dumps(stored_payload, sort_keys=True)

                conn.execute(
                    """
                    INSERT INTO relay_rows (
                        tenant_id, table_name, row_id, version, is_deleted,
                        origin_device_id, updated_at, payload_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(tenant_id, table_name, row_id) DO UPDATE SET
                        version = excluded.version,
                        is_deleted = excluded.is_deleted,
                        origin_device_id = excluded.origin_device_id,
                        updated_at = excluded.updated_at,
                        payload_json = excluded.payload_json
                    """,
                    (
                        claims.tenant_id,
                        safe_table,
                        row_id,
                        next_version,
                        is_deleted,
                        device_id,
                        now,
                        payload_json,
                    ),
                )
                conn.execute(
                    """
                    INSERT INTO relay_change_log (
                        change_id, tenant_id, table_name, row_id, operation,
                        version, origin_device_id, updated_at, payload_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        uuidv7(),
                        claims.tenant_id,
                        safe_table,
                        row_id,
                        operation,
                        next_version,
                        device_id,
                        now,
                        payload_json,
                    ),
                )
                accepted_op_ids.append(op_id)

            server_cursor = self._current_cursor(conn, claims.tenant_id)
            response = {
                "batch_id": batch_id,
                "idempotent_replay": False,
                "server_cursor": server_cursor,
                "accepted_op_ids": accepted_op_ids,
                "conflicts": conflicts,
                "rejected": rejected,
            }
            conn.execute(
                """
                INSERT INTO relay_batches (
                    batch_id, tenant_id, user_id, device_id, response_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    batch_id,
                    claims.tenant_id,
                    claims.user_id,
                    device_id,
                    json.dumps(response, sort_keys=True),
                    now,
                ),
            )
            self.audit.log(
                event_type="sync.push",
                outcome="success",
                tenant_id=claims.tenant_id,
                user_id=claims.user_id,
                device_id=device_id,
                details={
                    "batch_id": batch_id,
                    "accepted": len(accepted_op_ids),
                    "conflicts": len(conflicts),
                    "rejected": len(rejected),
                },
            )

        if accepted_op_ids:
            self.hub.publish(claims.tenant_id, server_cursor)
        return response

    def handle_pull(self, claims: AccessClaims, *, since: str = "0", limit: int = 500) -> dict[str, Any]:
        try:
            since_seq = max(0, int(since))
        except ValueError:
            since_seq = 0
        page_limit = max(1, min(int(limit), 1000))

        rows = self.store.query_all(
            """
            SELECT seq, change_id, table_name, row_id, operation, version,
                   origin_device_id, updated_at, payload_json
            FROM relay_change_log
            WHERE tenant_id = ? AND seq > ?
            ORDER BY seq ASC
            LIMIT ?
            """,
            (claims.tenant_id, since_seq, page_limit + 1),
        )
        has_more = len(rows) > page_limit
        page = rows[:page_limit]
        next_cursor = str(page[-1]["seq"]) if page else str(since_seq)

        changes = [
            {
                "change_id": r["change_id"],
                "table_name": r["table_name"],
                "row_id": r["row_id"],
                "operation": r["operation"],
                "version": int(r["version"]),
                "origin_device_id": r["origin_device_id"],
                "updated_at": r["updated_at"],
                "payload": json.loads(r["payload_json"]) if r["payload_json"] else None,
            }
            for r in page
        ]
        return {
            "from_cursor": str(since_seq),
            "next_cursor": next_cursor,
            "has_more": has_more,
            "changes": changes,
        }
