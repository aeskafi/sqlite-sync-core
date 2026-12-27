"""Headless HTTP sync client with Ed25519 PoP signing and polling heartbeat hooks."""

from __future__ import annotations

import json
import threading
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Any, Callable

from .crypto import DeviceSigner
from .errors import TransportError
from .outbox import OutboxManager


@dataclass
class SyncCycleResult:
    pushed_batches: int
    pulled_changes: int
    last_cursor: str
    error: str | None = None


class SyncClient:
    """Headless client coordinating signed push/pull delta sync with a sync-relay."""

    def __init__(
        self,
        *,
        base_url: str,
        outbox: OutboxManager,
        signer: DeviceSigner,
        access_token_provider: Callable[[], str],
        timeout_seconds: float = 15.0,
        pull_limit: int = 500,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.outbox = outbox
        self.signer = signer
        self._access_token_provider = access_token_provider
        self.timeout_seconds = timeout_seconds
        self.pull_limit = pull_limit
        self._heartbeat_stop = threading.Event()
        self._heartbeat_thread: threading.Thread | None = None

    def _signed_request(
        self,
        method: str,
        path_and_query: str,
        json_body: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        body_bytes = (
            json.dumps(json_body, separators=(",", ":"), sort_keys=True).encode("utf-8")
            if json_body is not None
            else b""
        )
        token = self._access_token_provider()
        signed = self.signer.sign_request(
            access_token=token,
            tenant_id=self.outbox.scope.tenant_id,
            method=method,
            path_and_query=path_and_query,
            body=body_bytes,
        )
        headers = dict(signed.headers)
        if json_body is not None:
            headers["Content-Type"] = "application/json"

        url = f"{self.base_url}{path_and_query}"
        req = urllib.request.Request(url, data=body_bytes if body_bytes else None, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout_seconds) as resp:
                raw = resp.read().decode("utf-8")
                return json.loads(raw) if raw else {}
        except urllib.error.HTTPError as exc:
            err_body = exc.read().decode("utf-8", errors="replace")
            raise TransportError(f"HTTP {exc.code} from sync-relay", status_code=exc.code, body=err_body) from exc
        except urllib.error.URLError as exc:
            raise TransportError(f"Network error contacting sync-relay: {exc.reason}") from exc

    def push_pending(self, batch_size: int = 100) -> int:
        """Push pending/retryable outbox batches until empty."""
        batches = 0
        while True:
            claimed = self.outbox.claim_batch(limit=batch_size)
            if claimed is None:
                break
            batch_id, entries = claimed
            payload = self.outbox.build_push_payload(batch_id, entries)
            try:
                resp = self._signed_request("POST", "/v1/sync/push", payload)
            except Exception as exc:
                self.outbox.mark_batch_failed(batch_id, str(exc))
                raise
            self.outbox.apply_push_response(resp)
            batches += 1
        return batches

    def pull_deltas(self, limit: int | None = None) -> int:
        """Pull remote deltas in pages and apply each page atomically."""
        page_limit = limit or self.pull_limit
        total_applied = 0
        while True:
            cursor = self.outbox.get_last_pulled_cursor()
            query = urllib.parse.urlencode({"since": cursor, "limit": page_limit})
            resp = self._signed_request("GET", f"/v1/sync/pull?{query}")
            total_applied += self.outbox.apply_pull_response(resp)
            if not resp.get("has_more"):
                break
        return total_applied

    def sync_once(self) -> SyncCycleResult:
        """Run one push-then-pull sync cycle."""
        try:
            pushed = self.push_pending()
            pulled = self.pull_deltas()
            return SyncCycleResult(
                pushed_batches=pushed,
                pulled_changes=pulled,
                last_cursor=self.outbox.get_last_pulled_cursor(),
            )
        except Exception as exc:
            return SyncCycleResult(
                pushed_batches=0,
                pulled_changes=0,
                last_cursor=self.outbox.get_last_pulled_cursor(),
                error=str(exc),
            )

    def start_heartbeat(self, interval_seconds: float = 300.0, on_cycle: Callable[[SyncCycleResult], None] | None = None) -> None:
        """Start optional background polling heartbeat (default 5 min)."""
        if self._heartbeat_thread and self._heartbeat_thread.is_alive():
            return
        self._heartbeat_stop.clear()

        def _loop() -> None:
            while not self._heartbeat_stop.wait(interval_seconds):
                result = self.sync_once()
                if on_cycle is not None:
                    on_cycle(result)

        self._heartbeat_thread = threading.Thread(target=_loop, daemon=True, name="sync-heartbeat")
        self._heartbeat_thread.start()

    def stop_heartbeat(self) -> None:
        self._heartbeat_stop.set()
        if self._heartbeat_thread is not None:
            self._heartbeat_thread.join(timeout=2.0)
            self._heartbeat_thread = None
