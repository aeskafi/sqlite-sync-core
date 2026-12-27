"""End-to-end integration tests for services/sync-relay over real HTTP."""

from __future__ import annotations

import json
import threading
import time
import unittest
import urllib.error
import urllib.request
from typing import Any

from sync_core import (
    DeviceSigner,
    InMemoryKeyStore,
    OutboxManager,
    SyncClient,
    SyncDatabase,
    SyncScope,
    TransportError,
    build_client_seed_push,
    build_sync_table_ddl,
    uuidv7,
)
from sync_relay import RelayConfig, RelayStore, SyncRelayService, create_relay_server


def _http_post_json(url: str, body: dict[str, Any], headers: dict[str, str] | None = None) -> tuple[int, dict[str, Any]]:
    data = json.dumps(body).encode("utf-8")
    hdrs = {"Content-Type": "application/json"}
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(url, data=data, headers=hdrs, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode("utf-8"))


def _http_raw(method: str, url: str, body: bytes = b"", headers: dict[str, str] | None = None) -> tuple[int, dict[str, Any]]:
    req = urllib.request.Request(url, data=body if body else None, headers=headers or {}, method=method)
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode("utf-8"))


class LiveRelayFixture:
    def __init__(self, *, allowed_tables: frozenset[str] | None = None) -> None:
        self.cfg = RelayConfig(
            db_path=":memory:",
            host="127.0.0.1",
            port=0,
            require_verified_email=True,
            clock_skew_seconds=30,
            allowed_tables=allowed_tables,
        )
        self.store = RelayStore(":memory:")
        self.service = SyncRelayService(self.cfg, store=self.store)
        self.server = create_relay_server(self.service, host="127.0.0.1", port=0)
        self.port = self.server.server_address[1]
        self.base_url = f"http://127.0.0.1:{self.port}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)
        self.store.close()

    def onboard_user_and_device(
        self,
        *,
        tenant_id: str,
        email: str,
        password: str,
        device_id: str,
    ) -> tuple[str, str, str, DeviceSigner]:
        status, reg = _http_post_json(
            f"{self.base_url}/v1/auth/register",
            {"tenant_id": tenant_id, "email": email, "password": password},
        )
        assert status == 201, reg
        user_id = reg["user_id"]

        # Unverified login must fail closed
        unverified_status, _ = _http_post_json(
            f"{self.base_url}/v1/auth/login",
            {"email": email, "password": password},
        )
        assert unverified_status == 401

        status, _ = _http_post_json(
            f"{self.base_url}/v1/auth/verify-email",
            {"verification_token": reg["verification_token"]},
        )
        assert status == 200

        status, login = _http_post_json(
            f"{self.base_url}/v1/auth/login",
            {"email": email, "password": password, "device_id": device_id},
        )
        assert status == 200, login

        ks = InMemoryKeyStore()
        signer, pub_b64 = DeviceSigner.enroll(device_id, ks)
        status, _ = _http_post_json(
            f"{self.base_url}/v1/devices/enroll",
            {"device_id": device_id, "public_key_b64": pub_b64, "label": "test-device"},
            headers={"Authorization": f"Bearer {login['access_token']}"},
        )
        assert status == 201
        return user_id, login["access_token"], login["refresh_token"], signer

    def enroll_additional_device(
        self,
        *,
        access_token: str,
        device_id: str,
    ) -> DeviceSigner:
        ks = InMemoryKeyStore()
        signer, pub_b64 = DeviceSigner.enroll(device_id, ks)
        status, _ = _http_post_json(
            f"{self.base_url}/v1/devices/enroll",
            {"device_id": device_id, "public_key_b64": pub_b64},
            headers={"Authorization": f"Bearer {access_token}"},
        )
        assert status == 201
        return signer


class TestRelayIntegration(unittest.TestCase):
    def setUp(self) -> None:
        self.relay = LiveRelayFixture(allowed_tables=frozenset({"notes"}))

    def tearDown(self) -> None:
        self.relay.close()

    def _make_client_db(self) -> SyncDatabase:
        db = SyncDatabase(":memory:")
        db.conn.executescript(build_sync_table_ddl("notes", ["title TEXT", "body TEXT"]))
        return db

    def test_auth_refresh_rotation_and_reuse_detection(self) -> None:
        _, _, refresh_1, _ = self.relay.onboard_user_and_device(
            tenant_id="t1",
            email="alice@example.com",
            password="CorrectHorseBatteryStaple!",
            device_id="dev-a1",
        )
        # Normal rotation
        status, rot = _http_post_json(f"{self.relay.base_url}/v1/auth/refresh", {"refresh_token": refresh_1})
        self.assertEqual(status, 200)
        refresh_2 = rot["refresh_token"]
        self.assertNotEqual(refresh_1, refresh_2)

        # Replay of old refresh_1 triggers family revocation
        status, err = _http_post_json(f"{self.relay.base_url}/v1/auth/refresh", {"refresh_token": refresh_1})
        self.assertEqual(status, 401)
        self.assertIn("reuse", err["message"].lower())

        # Now even the newer refresh_2 must be rejected because family is revoked
        status, _ = _http_post_json(f"{self.relay.base_url}/v1/auth/refresh", {"refresh_token": refresh_2})
        self.assertEqual(status, 401)

    def test_two_device_sync_conflicts_and_no_re_enqueue(self) -> None:
        user_id, token, _, signer_1 = self.relay.onboard_user_and_device(
            tenant_id="t1",
            email="bob@example.com",
            password="StrongPassword12345!",
            device_id="dev-1",
        )
        signer_2 = self.relay.enroll_additional_device(access_token=token, device_id="dev-2")

        db1 = self._make_client_db()
        db2 = self._make_client_db()
        try:
            ob1 = OutboxManager(db1, SyncScope("t1", user_id, "dev-1"), allowed_tables=["notes"])
            ob2 = OutboxManager(db2, SyncScope("t1", user_id, "dev-2"), allowed_tables=["notes"])
            c1 = SyncClient(base_url=self.relay.base_url, outbox=ob1, signer=signer_1, access_token_provider=lambda: token)
            c2 = SyncClient(base_url=self.relay.base_url, outbox=ob2, signer=signer_2, access_token_provider=lambda: token)

            note_id = uuidv7()
            ob1.write_and_enqueue(
                table_name="notes",
                row_id=note_id,
                operation="INSERT",
                payload={"title": "v1", "body": "from dev-1"},
            )
            res1 = c1.sync_once()
            self.assertIsNone(res1.error)
            self.assertEqual(res1.pushed_batches, 1)

            # Device 2 pulls note_id; must NOT re-enqueue into dev-2's outbox
            pulled = c2.pull_deltas()
            self.assertEqual(pulled, 1)
            self.assertEqual(db2.query_one("SELECT title FROM notes WHERE id = ?", (note_id,))["title"], "v1")
            self.assertEqual(db2.query_one("SELECT COUNT(*) FROM sync_outbox")[0], 0)

            # Dev-1 updates to v2 and pushes first
            ob1.write_and_enqueue(
                table_name="notes",
                row_id=note_id,
                operation="UPDATE",
                payload={"title": "v2-server", "body": "winner"},
            )
            c1.push_pending()

            # Dev-2 edits stale v1 offline and pushes -> version conflict (server_wins)
            ob2.write_and_enqueue(
                table_name="notes",
                row_id=note_id,
                operation="UPDATE",
                payload={"title": "v2-stale", "body": "loser"},
            )
            c2.push_pending()

            conflict = db2.query_one("SELECT policy_applied, resolved FROM sync_conflicts WHERE row_id = ?", (note_id,))
            self.assertIsNotNone(conflict)
            self.assertEqual(conflict["policy_applied"], "server_wins")
            self.assertEqual(int(conflict["resolved"]), 1)
            # Server truth applied locally on dev-2
            self.assertEqual(db2.query_one("SELECT title FROM notes WHERE id = ?", (note_id,))["title"], "v2-server")
        finally:
            db1.close()
            db2.close()

    def test_duplicate_batch_id_idempotent_replay(self) -> None:
        _, token, _, signer = self.relay.onboard_user_and_device(
            tenant_id="t1",
            email="idem@example.com",
            password="StrongPassword12345!",
            device_id="dev-idem",
        )
        batch_id = uuidv7()
        body_obj = {
            "batch_id": batch_id,
            "device_id": "dev-idem",
            "schema_version": 1,
            "changes": [
                {
                    "op_id": uuidv7(),
                    "table_name": "notes",
                    "row_id": uuidv7(),
                    "operation": "INSERT",
                    "base_version": 0,
                    "client_timestamp": "2026-12-27T10:00:00.000Z",
                    "payload": {"title": "Once", "body": "Only once"},
                }
            ],
        }
        raw = json.dumps(body_obj, sort_keys=True, separators=(",", ":")).encode("utf-8")

        s1 = signer.sign_request(access_token=token, tenant_id="t1", method="POST", path_and_query="/v1/sync/push", body=raw)
        s1_hdrs = {**s1.headers, "Content-Type": "application/json"}
        code1, resp1 = _http_raw("POST", f"{self.relay.base_url}/v1/sync/push", raw, s1_hdrs)
        self.assertEqual(code1, 200)
        self.assertFalse(resp1["idempotent_replay"])

        # Re-send same batch_id with a fresh PoP nonce -> server replays cached response
        s2 = signer.sign_request(access_token=token, tenant_id="t1", method="POST", path_and_query="/v1/sync/push", body=raw)
        s2_hdrs = {**s2.headers, "Content-Type": "application/json"}
        code2, resp2 = _http_raw("POST", f"{self.relay.base_url}/v1/sync/push", raw, s2_hdrs)
        self.assertEqual(code2, 200)
        self.assertTrue(resp2["idempotent_replay"])
        self.assertEqual(resp2["server_cursor"], resp1["server_cursor"])

    def test_signature_replay_skew_and_tampering(self) -> None:
        _, token, _, signer = self.relay.onboard_user_and_device(
            tenant_id="t1",
            email="sec@example.com",
            password="StrongPassword12345!",
            device_id="dev-sec",
        )
        path = "/v1/sync/pull?since=0&limit=10"
        signed = signer.sign_request(access_token=token, tenant_id="t1", method="GET", path_and_query=path, body=b"")

        # First call succeeds
        code1, _ = _http_raw("GET", f"{self.relay.base_url}{path}", headers=signed.headers)
        self.assertEqual(code1, 200)

        # Exact replay of nonce fails
        code2, err2 = _http_raw("GET", f"{self.relay.base_url}{path}", headers=signed.headers)
        self.assertEqual(code2, 401)
        self.assertIn("nonce", err2["message"].lower())

        # Clock skew > ±30s fails
        stale = signer.sign_request(
            access_token=token,
            tenant_id="t1",
            method="GET",
            path_and_query=path,
            body=b"",
            timestamp=str(int(time.time()) - 120),
        )
        code3, err3 = _http_raw("GET", f"{self.relay.base_url}{path}", headers=stale.headers)
        self.assertEqual(code3, 401)
        self.assertIn("skew", err3["message"].lower())

        # Tampered body fails
        raw = json.dumps({"batch_id": "b1", "device_id": "dev-sec", "changes": []}).encode("utf-8")
        s_body = signer.sign_request(access_token=token, tenant_id="t1", method="POST", path_and_query="/v1/sync/push", body=raw)
        tampered = raw.replace(b"b1", b"b2")
        code4, _ = _http_raw("POST", f"{self.relay.base_url}/v1/sync/push", tampered, {**s_body.headers, "Content-Type": "application/json"})
        self.assertEqual(code4, 401)

    def test_tenant_isolation_and_pii_redacted_audit(self) -> None:
        ua, tok_a, _, sig_a = self.relay.onboard_user_and_device(
            tenant_id="tenant-a",
            email="a@tenant-a.example",
            password="StrongPassword12345!",
            device_id="dev-a",
        )
        ub, tok_b, _, sig_b = self.relay.onboard_user_and_device(
            tenant_id="tenant-b",
            email="b@tenant-b.example",
            password="StrongPassword12345!",
            device_id="dev-b",
        )
        db_a = self._make_client_db()
        db_b = self._make_client_db()
        try:
            ob_a = OutboxManager(db_a, SyncScope("tenant-a", ua, "dev-a"), allowed_tables=["notes"])
            ob_b = OutboxManager(db_b, SyncScope("tenant-b", ub, "dev-b"), allowed_tables=["notes"])
            c_a = SyncClient(base_url=self.relay.base_url, outbox=ob_a, signer=sig_a, access_token_provider=lambda: tok_a)
            c_b = SyncClient(base_url=self.relay.base_url, outbox=ob_b, signer=sig_b, access_token_provider=lambda: tok_b)

            secret_note = uuidv7()
            ob_a.write_and_enqueue(
                table_name="notes",
                row_id=secret_note,
                operation="INSERT",
                payload={"title": "TenantA-Secret", "body": "Private"},
            )
            c_a.push_pending()

            # Tenant B pulling sees ZERO rows from Tenant A
            self.assertEqual(c_b.pull_deltas(), 0)
            self.assertIsNone(db_b.query_one("SELECT id FROM notes WHERE id = ?", (secret_note,)))

            # Tenant B attempting to spoof X-Tenant-Id: tenant-a is rejected
            spoof = sig_b.sign_request(
                access_token=tok_b,
                tenant_id="tenant-a",
                method="GET",
                path_and_query="/v1/sync/pull?since=0&limit=10",
            )
            code, _ = _http_raw("GET", f"{self.relay.base_url}/v1/sync/pull?since=0&limit=10", headers=spoof.headers)
            self.assertEqual(code, 401)

            # Audit log contains no raw email addresses or note payloads
            audit_rows = self.relay.store.query_all("SELECT details_json FROM relay_audit_log")
            blob = " ".join(r["details_json"] for r in audit_rows)
            self.assertNotIn("a@tenant-a.example", blob)
            self.assertNotIn("TenantA-Secret", blob)
        finally:
            db_a.close()
            db_b.close()

    def test_disaster_recovery_client_seed_restore(self) -> None:
        ua, tok_a, _, sig_a = self.relay.onboard_user_and_device(
            tenant_id="t-dr",
            email="dr@example.com",
            password="StrongPassword12345!",
            device_id="dev-dr-1",
        )
        db = self._make_client_db()
        wiped_relay = LiveRelayFixture(allowed_tables=frozenset({"notes"}))
        try:
            ob = OutboxManager(db, SyncScope("t-dr", ua, "dev-dr-1"), allowed_tables=["notes"])
            rid = uuidv7()
            ob.write_and_enqueue(
                table_name="notes",
                row_id=rid,
                operation="INSERT",
                payload={"title": "Surviving", "body": "Seeded from client"},
            )
            c1 = SyncClient(base_url=self.relay.base_url, outbox=ob, signer=sig_a, access_token_provider=lambda: tok_a)
            c1.push_pending()

            # Wipe/replace relay completely
            _, new_tok, _, new_sig = wiped_relay.onboard_user_and_device(
                tenant_id="t-dr",
                email="dr@example.com",
                password="StrongPassword12345!",
                device_id="dev-dr-1",
            )
            seed_batch = build_client_seed_push(db, tenant_id="t-dr", device_id="dev-dr-1", tables=["notes"])
            raw = json.dumps(seed_batch, sort_keys=True, separators=(",", ":")).encode("utf-8")
            hdrs = new_sig.sign_request(
                access_token=new_tok,
                tenant_id="t-dr",
                method="POST",
                path_and_query="/v1/sync/push",
                body=raw,
            ).headers
            code, resp = _http_raw(
                "POST",
                f"{wiped_relay.base_url}/v1/sync/push",
                raw,
                {**hdrs, "Content-Type": "application/json"},
            )
            self.assertEqual(code, 200)
            self.assertEqual(len(resp["accepted_op_ids"]), 1)

            # A second device joins the new relay and pulls the recovered row cleanly
            tok_2_sig = wiped_relay.enroll_additional_device(access_token=new_tok, device_id="dev-dr-2")
            db2 = self._make_client_db()
            try:
                ob2 = OutboxManager(db2, SyncScope("t-dr", ua, "dev-dr-2"), allowed_tables=["notes"])
                c2 = SyncClient(base_url=wiped_relay.base_url, outbox=ob2, signer=tok_2_sig, access_token_provider=lambda: new_tok)
                self.assertEqual(c2.pull_deltas(), 1)
                self.assertEqual(db2.query_one("SELECT title FROM notes WHERE id = ?", (rid,))["title"], "Surviving")
            finally:
                db2.close()
        finally:
            wiped_relay.close()
            db.close()

    def test_transport_error_on_unreachable_relay(self) -> None:
        _, token, _, signer = self.relay.onboard_user_and_device(
            tenant_id="t1",
            email="err@example.com",
            password="StrongPassword12345!",
            device_id="dev-err",
        )
        db = self._make_client_db()
        try:
            ob = OutboxManager(db, SyncScope("t1", "u", "dev-err"), allowed_tables=["notes"])
            ob.write_and_enqueue(table_name="notes", row_id=uuidv7(), operation="INSERT", payload={"title": "x", "body": "y"})
            c = SyncClient(base_url="http://127.0.0.1:1", outbox=ob, signer=signer, access_token_provider=lambda: token, timeout_seconds=1.0)
            with self.assertRaises(TransportError):
                c.push_pending()
            self.assertEqual(ob.diagnostics()["outbox_counts"].get("FAILED"), 1)
        finally:
            db.close()


if __name__ == "__main__":
    unittest.main()
