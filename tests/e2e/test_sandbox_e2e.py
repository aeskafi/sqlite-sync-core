"""Automated E2E & security verification suite exercising apps/sync-sandbox + sync-core + sync-relay."""

from __future__ import annotations

import json
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from sync_core import DeviceSigner, InMemoryKeyStore, uuidv7
from sync_relay import RelayConfig, RelayStore, SyncRelayService, create_relay_server
from sync_sandbox import RelayURLError, SandboxManager, validate_relay_url
from sync_sandbox.server import create_sandbox_server


class LiveQuarantineRelay:
    """Ephemeral live sync-relay configured with quarantined conflict policy."""

    def __init__(self, *, port: int = 0) -> None:
        self.cfg = RelayConfig(
            db_path=":memory:",
            host="127.0.0.1",
            port=port,
            require_verified_email=True,
            clock_skew_seconds=30,
            default_conflict_policy="quarantined",
            allowed_tables=frozenset({"items"}),
        )
        self.store = RelayStore(":memory:")
        self.service = SyncRelayService(self.cfg, store=self.store)
        self.server = create_relay_server(self.service, host="127.0.0.1", port=port)
        self.port = self.server.server_address[1]
        self.base_url = f"http://127.0.0.1:{self.port}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)
        self.store.close()


def _raw_http(method: str, url: str, body: bytes = b"", headers: dict[str, str] | None = None) -> tuple[int, dict[str, Any]]:
    req = urllib.request.Request(url, data=body if body else None, headers=headers or {}, method=method)
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            raw = resp.read().decode("utf-8")
            return resp.status, (json.loads(raw) if raw.startswith("{") else {"raw": raw})
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        try:
            return exc.code, json.loads(raw)
        except json.JSONDecodeError:
            return exc.code, {"error": raw}


class TestSandboxE2E(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.relay = LiveQuarantineRelay()
        self.manager = SandboxManager(data_dir=Path(self.tmpdir.name) / "sandbox")

    def tearDown(self) -> None:
        self.manager.close()
        self.relay.close()
        self.tmpdir.cleanup()

    def _setup_two_clients(self, tenant_id: str = "e2e-tenant") -> tuple[Any, Any]:
        client_a = self.manager.get_or_create("client-a")
        client_b = self.manager.get_or_create("client-b")
        client_a.set_relay_url(self.relay.base_url)
        client_b.set_relay_url(self.relay.base_url)

        client_a.sign_up(
            tenant_id=tenant_id,
            email="e2e-user@example.com",
            password="VeryStrongPassword123!",
            auto_verify=True,
        )
        client_a.sign_in(email="e2e-user@example.com", password="VeryStrongPassword123!")
        client_b.sign_in(email="e2e-user@example.com", password="VeryStrongPassword123!")
        return client_a, client_b

    # --- Scenario 1: Two-Client Sync + Conflict Quarantine ---
    def test_scenario_1_two_client_sync_and_conflict_quarantine(self) -> None:
        client_a, client_b = self._setup_two_clients()

        # Client A creates, edits, tags, soft-deletes, restores
        item = client_a.create_item(title="Design Spec", body="Initial draft", tags=["arch", "v1"])
        item_id = item["id"]
        client_a.update_item(item_id, title="Design Spec v2", tags=["arch", "security"])
        client_a.soft_delete_item(item_id)
        self.assertEqual(len(client_a.list_items(status_filter="deleted")), 1)
        client_a.restore_item(item_id)
        self.assertEqual(len(client_a.list_items(status_filter="active")), 1)

        res_a = client_a.sync_now()
        self.assertTrue(res_a["ok"], res_a)
        self.assertEqual(res_a["status"], "Synced")

        # Client B pulls and verifies search + tag filter
        res_b = client_b.sync_now()
        self.assertTrue(res_b["ok"], res_b)
        found = client_b.list_items(query="design", tag="security")
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["title"], "Design Spec v2")

        # Concurrent edits on both clients -> quarantine conflict on Client B (zero data loss)
        client_a.update_item(item_id, title="Client A Winner", body="From A")
        self.assertTrue(client_a.sync_now()["ok"])

        client_b.update_item(item_id, title="Client B Edit", body="From B")
        res_conflict = client_b.sync_now()
        self.assertTrue(res_conflict["ok"])
        self.assertEqual(res_conflict["status"], "Conflict")
        self.assertGreaterEqual(res_conflict["unresolved_conflicts"], 1)

        conflicts = client_b.list_conflicts(only_unresolved=True)
        self.assertEqual(len(conflicts), 1)
        cid = conflicts[0]["conflict_id"]
        self.assertEqual(conflicts[0]["policy_applied"], "quarantined")
        self.assertEqual(conflicts[0]["local_payload"]["title"], "Client B Edit")
        self.assertEqual(conflicts[0]["remote_payload"]["title"], "Client A Winner")

        # Resolve with merge -> push merged resolution -> Client A sees merged item
        client_b.resolve_quarantined_conflict(
            cid,
            choice="merge",
            merged_payload={
                "title": "Merged Spec",
                "body": "From A + From B",
                "tags_json": json.dumps(["arch", "security", "merged"]),
            },
        )
        res_b2 = client_b.sync_now()
        self.assertTrue(res_b2["ok"])
        self.assertEqual(res_b2["status"], "Synced")

        self.assertTrue(client_a.sync_now()["ok"])
        merged_on_a = client_a.get_item(item_id)
        self.assertIsNotNone(merged_on_a)
        self.assertEqual(merged_on_a["title"], "Merged Spec")
        self.assertIn("merged", merged_on_a["tags"])

    # --- Scenario 2: Offline-to-Online Catch-Up & Batch Idempotency ---
    def test_scenario_2_offline_to_online_catchup_and_idempotency(self) -> None:
        client_a, client_b = self._setup_two_clients()

        # Simulate unreachable relay while editing offline
        orig_url = self.relay.base_url
        client_a.set_relay_url("http://127.0.0.1:1")
        health = client_a.check_relay_health()
        self.assertFalse(health["ok"])
        self.assertEqual(client_a.session.status, "Offline")

        it1 = client_a.create_item(title="Offline Note 1", body="queued", tags=["offline"])
        it2 = client_a.create_item(title="Offline Note 2", body="queued too", tags=["offline", "batch"])
        self.assertEqual(len(client_a.list_items(status_filter="pending")), 2)

        fail_sync = client_a.sync_now()
        self.assertFalse(fail_sync["ok"])
        self.assertEqual(fail_sync["status"], "Offline")

        # Reconnect relay and flush manually
        client_a.set_relay_url(orig_url)
        self.assertTrue(client_a.check_relay_health()["ok"])
        ok_sync = client_a.sync_now()
        self.assertTrue(ok_sync["ok"], ok_sync)
        self.assertEqual(len(client_a.list_items(status_filter="pending")), 0)

        # Client B pulls both offline items
        self.assertTrue(client_b.sync_now()["ok"])
        self.assertEqual(len(client_b.list_items(tag="offline")), 2)
        self.assertIsNotNone(client_b.get_item(it1["id"]))
        self.assertIsNotNone(client_b.get_item(it2["id"]))

        # Verify batch_id idempotency on manual retry of an already-pushed batch
        outbox_entries = client_a.list_outbox(limit=5)
        self.assertTrue(outbox_entries)
        batch_id = outbox_entries[0]["batch_id"]
        self.assertIsNotNone(batch_id)
        signer, _, _ = client_a._get_or_enroll_local_signer()
        replay_body = json.dumps(
            {"batch_id": batch_id, "device_id": signer.device_id, "schema_version": 1, "changes": []},
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        signed = signer.sign_request(
            access_token=client_a.session.access_token or "",
            tenant_id=client_a.session.tenant_id or "",
            method="POST",
            path_and_query="/v1/sync/push",
            body=replay_body,
        )
        code, resp = _raw_http(
            "POST",
            f"{orig_url}/v1/sync/push",
            replay_body,
            {**signed.headers, "Content-Type": "application/json"},
        )
        self.assertEqual(code, 200)
        self.assertTrue(resp["idempotent_replay"])

    # --- Scenario 3: Security & Negative Tests ---
    def test_scenario_3_security_url_validation_pop_and_revocation(self) -> None:
        # Relay URL validation rejects unsafe schemes, creds, queries, paths
        for bad in (
            "file:///etc/passwd",
            "ftp://127.0.0.1:8443",
            "javascript:alert(1)",
            "http://user:pass@127.0.0.1:8443",
            "http://127.0.0.1:8443/api?x=1",
            "",
        ):
            with self.assertRaises(RelayURLError, msg=f"Should reject {bad!r}"):
                validate_relay_url(bad)

        # Plain HTTP LAN IP emits explicit TLS warning
        lan = validate_relay_url("http://192.168.1.50:8443")
        self.assertTrue(lan.is_plaintext_http)
        self.assertTrue(lan.is_private_lan)
        self.assertTrue(any("TLS WARNING" in w for w in lan.warnings))

        # HTTPS has zero warnings
        secure = validate_relay_url("https://sync.example.com")
        self.assertFalse(secure.is_plaintext_http)
        self.assertEqual(len(secure.warnings), 0)

        # Unauthenticated /v1/sync/* fails closed
        code, _ = _raw_http("GET", f"{self.relay.base_url}/v1/sync/pull?since=0&limit=10")
        self.assertEqual(code, 401)

        client_a, _ = self._setup_two_clients(tenant_id="tenant-alpha")
        signer, _, _ = client_a._get_or_enroll_local_signer()
        tok = client_a.session.access_token or ""

        # Tampered payload rejected
        raw = json.dumps({"batch_id": uuidv7(), "device_id": signer.device_id, "changes": []}).encode("utf-8")
        s_ok = signer.sign_request(access_token=tok, tenant_id="tenant-alpha", method="POST", path_and_query="/v1/sync/push", body=raw)
        code, _ = _raw_http("POST", f"{self.relay.base_url}/v1/sync/push", raw + b" ", {**s_ok.headers, "Content-Type": "application/json"})
        self.assertEqual(code, 401)

        # Clock skew rejected
        s_skew = signer.sign_request(
            access_token=tok,
            tenant_id="tenant-alpha",
            method="GET",
            path_and_query="/v1/sync/pull?since=0&limit=10",
            timestamp=str(int(time.time()) - 90),
        )
        code, _ = _raw_http("GET", f"{self.relay.base_url}/v1/sync/pull?since=0&limit=10", headers=s_skew.headers)
        self.assertEqual(code, 401)

        # Nonce replay rejected
        s_once = signer.sign_request(access_token=tok, tenant_id="tenant-alpha", method="GET", path_and_query="/v1/sync/pull?since=0&limit=10")
        c1, _ = _raw_http("GET", f"{self.relay.base_url}/v1/sync/pull?since=0&limit=10", headers=s_once.headers)
        c2, _ = _raw_http("GET", f"{self.relay.base_url}/v1/sync/pull?since=0&limit=10", headers=s_once.headers)
        self.assertEqual(c1, 200)
        self.assertEqual(c2, 401)

        # Device revocation immediately blocks future PoP calls
        devices = client_a.list_devices()
        self.assertTrue(any(d["device_id"] == signer.device_id and not d["revoked"] for d in devices))
        client_a.revoke_device(signer.device_id)
        s_revoked = signer.sign_request(access_token=tok, tenant_id="tenant-alpha", method="GET", path_and_query="/v1/sync/pull?since=0&limit=10")
        c_rev, _ = _raw_http("GET", f"{self.relay.base_url}/v1/sync/pull?since=0&limit=10", headers=s_revoked.headers)
        self.assertEqual(c_rev, 401)

        # Cross-tenant isolation
        tenant_b = self.manager.get_or_create("tenant-b-client")
        tenant_b.set_relay_url(self.relay.base_url)
        tenant_b.sign_up(tenant_id="tenant-beta", email="beta@example.com", password="VeryStrongPassword123!", auto_verify=True)
        tenant_b.sign_in(email="beta@example.com", password="VeryStrongPassword123!")
        sig_b, _, _ = tenant_b._get_or_enroll_local_signer()
        spoof = sig_b.sign_request(
            access_token=tenant_b.session.access_token or "",
            tenant_id="tenant-alpha",
            method="GET",
            path_and_query="/v1/sync/pull?since=0&limit=10",
        )
        c_spoof, _ = _raw_http("GET", f"{self.relay.base_url}/v1/sync/pull?since=0&limit=10", headers=spoof.headers)
        self.assertEqual(c_spoof, 401)

    # --- Scenario 4: Disaster Recovery Seed & Encrypted Snapshot ---
    def test_scenario_4_disaster_recovery_snapshot_and_seed(self) -> None:
        client_a, _ = self._setup_two_clients(tenant_id="dr-tenant")
        kept = client_a.create_item(title="Critical Record", body="Must survive wipe", tags=["dr", "gold"])
        self.assertTrue(client_a.sync_now()["ok"])

        # Export encrypted snapshot and verify restore integrity
        snap = client_a.export_snapshot()
        restored = client_a.verify_and_restore_snapshot(bundle_path=snap["bundle_path"], key_hex=snap["key_hex"])
        self.assertTrue(Path(restored["restored_path"]).exists())

        # Simulate relay wipe/replacement with a brand-new empty relay
        fresh_relay = LiveQuarantineRelay()
        try:
            client_a.set_relay_url(fresh_relay.base_url)
            client_a.sign_up(tenant_id="dr-tenant", email="e2e-user@example.com", password="VeryStrongPassword123!", auto_verify=True)
            client_a.sign_in(email="e2e-user@example.com", password="VeryStrongPassword123!")

            seed_resp = client_a.push_client_seed()
            self.assertEqual(len(seed_resp["accepted_op_ids"]), 1)

            # Fresh recovery client pulls from wiped relay and recovers zero-loss record
            client_r = self.manager.get_or_create("client-recovery")
            client_r.set_relay_url(fresh_relay.base_url)
            client_r.sign_in(email="e2e-user@example.com", password="VeryStrongPassword123!")
            res_r = client_r.sync_now()
            self.assertTrue(res_r["ok"])
            recovered = client_r.get_item(kept["id"])
            self.assertIsNotNone(recovered)
            self.assertEqual(recovered["title"], "Critical Record")
            self.assertIn("gold", recovered["tags"])
        finally:
            fresh_relay.close()

    # --- UI & Local API Smoke Test ---
    def test_sandbox_http_ui_and_api_smoke(self) -> None:
        server = create_sandbox_server(self.manager, host="127.0.0.1", port=0)
        port = server.server_address[1]
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        try:
            code, html = _raw_http("GET", f"http://127.0.0.1:{port}/")
            self.assertEqual(code, 200)
            self.assertIn("sqlite-sync-core // SANDBOX", html["raw"])

            code, state = _raw_http("GET", f"http://127.0.0.1:{port}/api/state")
            self.assertEqual(code, 200)
            self.assertIn("client-a", state["profiles"])
            self.assertIn("client-b", state["profiles"])
        finally:
            server.shutdown()
            server.server_close()
            t.join(timeout=2)


if __name__ == "__main__":
    unittest.main()
