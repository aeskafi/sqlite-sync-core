"""Local HTTP server hosting the apps/sync-sandbox console UI and JSON API."""

from __future__ import annotations

import json
import os
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from .app import ALLOWED_SYNC_INTERVALS, SandboxManager
from .security import RelayURLError

STATIC_DIR = Path(__file__).resolve().parent.parent / "static"


def create_sandbox_server(
    manager: SandboxManager,
    *,
    host: str = "127.0.0.1",
    port: int = 8787,
) -> ThreadingHTTPServer:
    class SandboxHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:
            return

        def _send_json(self, status: int, data: dict[str, Any]) -> None:
            raw = json.dumps(data, sort_keys=True).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(raw)

        def _send_html(self, html: str) -> None:
            raw = html.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Cache-Control", "no-store")
            self.send_header(
                "Content-Security-Policy",
                "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; connect-src 'self'",
            )
            self.end_headers()
            self.wfile.write(raw)

        def _read_json(self) -> dict[str, Any]:
            length = int(self.headers.get("Content-Length", "0"))
            if length <= 0:
                return {}
            if length > 2 * 1024 * 1024:
                raise ValueError("Payload too large")
            return json.loads(self.rfile.read(length).decode("utf-8"))

        def do_GET(self) -> None:
            parsed = urllib.parse.urlsplit(self.path)
            path = parsed.path
            qs = urllib.parse.parse_qs(parsed.query)
            prof = manager.active

            try:
                if path in ("/", "/index.html"):
                    index_file = STATIC_DIR / "index.html"
                    self._send_html(index_file.read_text(encoding="utf-8"))
                    return

                if path == "/api/state":
                    self._send_json(
                        200,
                        {
                            "profiles": manager.list_profiles(),
                            "intervals": list(ALLOWED_SYNC_INTERVALS.keys()),
                            "active": prof.status_snapshot(),
                        },
                    )
                    return

                if path == "/api/items":
                    items = prof.list_items(
                        query=qs.get("q", [""])[0],
                        tag=qs.get("tag", [""])[0],
                        status_filter=qs.get("status", ["active"])[0],
                    )
                    self._send_json(200, {"items": items, "tags": prof.list_all_tags()})
                    return

                if path == "/api/outbox":
                    self._send_json(200, {"entries": prof.list_outbox()})
                    return

                if path == "/api/conflicts":
                    only_open = qs.get("open", ["0"])[0] == "1"
                    self._send_json(200, {"conflicts": prof.list_conflicts(only_unresolved=only_open)})
                    return

                if path == "/api/devices":
                    self._send_json(200, {"devices": prof.list_devices()})
                    return

                self._send_json(404, {"error": "not_found"})
            except PermissionError as exc:
                self._send_json(401, {"error": str(exc)})
            except Exception as exc:
                self._send_json(400, {"error": str(exc)})

        def do_POST(self) -> None:
            parsed = urllib.parse.urlsplit(self.path)
            path = parsed.path
            try:
                body = self._read_json()
                prof = manager.active

                if path == "/api/profile/switch":
                    switched = manager.switch_profile(str(body.get("profile_id", "client-a")))
                    self._send_json(200, {"active": switched.status_snapshot(), "profiles": manager.list_profiles()})
                    return

                if path == "/api/relay":
                    target = prof.set_relay_url(str(body.get("relay_url", "")))
                    self._send_json(
                        200,
                        {
                            "relay_url": target.normalized_url,
                            "is_plaintext_http": target.is_plaintext_http,
                            "warnings": list(target.warnings),
                        },
                    )
                    return

                if path == "/api/relay/health":
                    self._send_json(200, prof.check_relay_health())
                    return

                if path == "/api/auth/signup":
                    resp = prof.sign_up(
                        tenant_id=str(body.get("tenant_id", "")),
                        email=str(body.get("email", "")),
                        password=str(body.get("password", "")),
                        auto_verify=bool(body.get("auto_verify", False)),
                    )
                    self._send_json(201, resp)
                    return

                if path == "/api/auth/verify":
                    resp = prof.verify_email(str(body.get("verification_token", "")))
                    self._send_json(200, resp)
                    return

                if path == "/api/auth/signin":
                    resp = prof.sign_in(
                        email=str(body.get("email", "")),
                        password=str(body.get("password", "")),
                        auto_enroll_device=bool(body.get("auto_enroll_device", True)),
                    )
                    self._send_json(200, resp)
                    return

                if path == "/api/auth/refresh":
                    self._send_json(200, prof.refresh_tokens())
                    return

                if path == "/api/auth/signout":
                    prof.sign_out()
                    self._send_json(200, {"signed_out": True})
                    return

                if path == "/api/devices/enroll":
                    self._send_json(201, prof.enroll_device(label=body.get("label")))
                    return

                if path == "/api/devices/revoke":
                    self._send_json(200, prof.revoke_device(str(body.get("device_id", ""))))
                    return

                if path == "/api/items":
                    item = prof.create_item(
                        title=str(body.get("title", "")),
                        body=str(body.get("body", "")),
                        tags=body.get("tags", []),
                    )
                    self._send_json(201, {"item": item})
                    return

                if path == "/api/items/update":
                    item = prof.update_item(
                        str(body.get("id", "")),
                        title=body.get("title"),
                        body=body.get("body"),
                        tags=body.get("tags"),
                    )
                    self._send_json(200, {"item": item})
                    return

                if path == "/api/items/delete":
                    item = prof.soft_delete_item(str(body.get("id", "")))
                    self._send_json(200, {"item": item})
                    return

                if path == "/api/items/restore":
                    item = prof.restore_item(str(body.get("id", "")))
                    self._send_json(200, {"item": item})
                    return

                if path == "/api/sync/now":
                    self._send_json(200, prof.sync_now())
                    return

                if path == "/api/sync/auto":
                    resp = prof.set_auto_sync(
                        enabled=bool(body.get("enabled", False)),
                        interval_key=str(body.get("interval", "30s")),
                    )
                    self._send_json(200, resp)
                    return

                if path == "/api/conflicts/resolve":
                    resp = prof.resolve_quarantined_conflict(
                        str(body.get("conflict_id", "")),
                        choice=str(body.get("choice", "keep_remote")),
                        merged_payload=body.get("merged_payload"),
                    )
                    self._send_json(200, resp)
                    return

                if path == "/api/snapshot/export":
                    self._send_json(200, prof.export_snapshot(key_hex=body.get("key_hex")))
                    return

                if path == "/api/snapshot/restore":
                    self._send_json(
                        200,
                        prof.verify_and_restore_snapshot(
                            bundle_path=str(body.get("bundle_path", "")),
                            key_hex=str(body.get("key_hex", "")),
                        ),
                    )
                    return

                if path == "/api/dr/seed":
                    self._send_json(200, prof.push_client_seed())
                    return

                self._send_json(404, {"error": "not_found"})
            except (RelayURLError, ValueError, KeyError) as exc:
                self._send_json(400, {"error": str(exc)})
            except PermissionError as exc:
                self._send_json(401, {"error": str(exc)})
            except Exception as exc:
                self._send_json(500, {"error": str(exc)})

    return ThreadingHTTPServer((host, port), SandboxHandler)


def main() -> None:
    host = os.environ.get("SANDBOX_HOST", "127.0.0.1")
    port = int(os.environ.get("SANDBOX_PORT", "8787"))
    data_dir = os.environ.get("SANDBOX_DATA_DIR", "./sandbox-data")
    default_relay = os.environ.get("SANDBOX_DEFAULT_RELAY_URL", "").strip()

    manager = SandboxManager(data_dir=data_dir)
    if default_relay:
        for pid in manager.list_profiles():
            prof = manager.get_or_create(pid)
            if not prof.session.relay_url:
                try:
                    prof.set_relay_url(default_relay)
                except RelayURLError:
                    pass

    server = create_sandbox_server(manager, host=host, port=port)
    print(f"sqlite-sync-core sandbox listening on http://{host}:{port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        manager.close()


if __name__ == "__main__":
    main()
