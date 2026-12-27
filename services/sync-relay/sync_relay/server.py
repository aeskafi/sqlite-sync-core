"""HTTP/1.1 API server for sync-relay."""

from __future__ import annotations

import json
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from sync_core import AuthError, ReplayError, SignatureError

from .config import RelayConfig
from .service import SyncRelayService


def create_relay_server(service: SyncRelayService, host: str | None = None, port: int | None = None) -> ThreadingHTTPServer:
    """Build a ThreadingHTTPServer bound to the given SyncRelayService."""
    bind_host = host if host is not None else service.config.host
    bind_port = port if port is not None else service.config.port

    class RelayHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:
            # Suppress default unredacted stderr request logging.
            return

        def _send_json(self, status: int, data: dict[str, Any]) -> None:
            encoded = json.dumps(data, sort_keys=True).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(encoded)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(encoded)

        def _read_body(self) -> bytes:
            length = int(self.headers.get("Content-Length", "0"))
            if length > service.config.max_body_bytes:
                raise AuthError("Request body exceeds maximum allowed size")
            return self.rfile.read(length) if length > 0 else b""

        def _headers_dict(self) -> dict[str, str]:
            return {k: v for k, v in self.headers.items()}

        def do_GET(self) -> None:
            parsed = urllib.parse.urlsplit(self.path)
            path = parsed.path

            try:
                if path == "/healthz":
                    self._send_json(200, {"status": "ok"})
                    return

                if path == "/v1/devices":
                    resp = service.list_devices(headers=self._headers_dict())
                    self._send_json(200, resp)
                    return

                if path == "/v1/sync/pull":
                    claims = service.verify_sync_request(
                        method="GET",
                        path_and_query=self.path,
                        headers=self._headers_dict(),
                        body=b"",
                    )
                    qs = urllib.parse.parse_qs(parsed.query)
                    since = qs.get("since", ["0"])[0]
                    limit = int(qs.get("limit", ["500"])[0])
                    resp = service.handle_pull(claims, since=since, limit=limit)
                    self._send_json(200, resp)
                    return

                if path == "/v1/sync/events":
                    # Minimal SSE invalidation hint (one-shot ping/poll compatible).
                    claims = service.verify_sync_request(
                        method="GET",
                        path_and_query=self.path,
                        headers=self._headers_dict(),
                        body=b"",
                    )
                    latest = service.hub.latest(claims.tenant_id)
                    body = f"event: cursor\ndata: {json.dumps({'cursor': latest})}\n\n".encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "text/event-stream")
                    self.send_header("Cache-Control", "no-store")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return

                self._send_json(404, {"error": "not_found"})
            except (ReplayError, SignatureError) as exc:
                self._send_json(401, {"error": "pop_verification_failed", "message": str(exc)})
            except AuthError as exc:
                self._send_json(401, {"error": "unauthorized", "message": str(exc)})
            except Exception:
                self._send_json(500, {"error": "internal_error"})

        def do_POST(self) -> None:
            parsed = urllib.parse.urlsplit(self.path)
            path = parsed.path

            try:
                raw_body = self._read_body()
                body = json.loads(raw_body.decode("utf-8")) if raw_body else {}
                headers = self._headers_dict()
                client_key = self.client_address[0] if self.client_address else "unknown"

                if path == "/v1/auth/register":
                    resp = service.register_user(
                        tenant_id=str(body.get("tenant_id", "")),
                        email=str(body.get("email", "")),
                        password=str(body.get("password", "")),
                        client_key=client_key,
                    )
                    self._send_json(201, resp)
                    return

                if path == "/v1/auth/verify-email":
                    service.verify_email(verification_token=str(body.get("verification_token", "")))
                    self._send_json(200, {"verified": True})
                    return

                if path == "/v1/auth/login":
                    resp = service.login(
                        email=str(body.get("email", "")),
                        password=str(body.get("password", "")),
                        device_id=body.get("device_id"),
                        client_key=client_key,
                    )
                    self._send_json(200, resp)
                    return

                if path == "/v1/auth/refresh":
                    resp = service.refresh_session(refresh_token=str(body.get("refresh_token", "")))
                    self._send_json(200, resp)
                    return

                if path == "/v1/devices/enroll":
                    resp = service.enroll_device(
                        headers=headers,
                        device_id=str(body.get("device_id", "")),
                        public_key_b64=str(body.get("public_key_b64", "")),
                        label=body.get("label"),
                    )
                    self._send_json(201, resp)
                    return

                if path == "/v1/devices/revoke":
                    resp = service.revoke_device(
                        headers=headers,
                        device_id=str(body.get("device_id", "")),
                    )
                    self._send_json(200, resp)
                    return

                if path == "/v1/sync/push":
                    claims = service.verify_sync_request(
                        method="POST",
                        path_and_query=self.path,
                        headers=headers,
                        body=raw_body,
                    )
                    resp = service.handle_push(claims, body)
                    self._send_json(200, resp)
                    return

                self._send_json(404, {"error": "not_found"})
            except json.JSONDecodeError:
                self._send_json(400, {"error": "invalid_json"})
            except (ReplayError, SignatureError) as exc:
                self._send_json(401, {"error": "pop_verification_failed", "message": str(exc)})
            except AuthError as exc:
                self._send_json(401, {"error": "unauthorized", "message": str(exc)})
            except Exception:
                self._send_json(500, {"error": "internal_error"})

    return ThreadingHTTPServer((bind_host, bind_port), RelayHandler)


def main() -> None:
    cfg = RelayConfig.from_env()
    service = SyncRelayService(cfg)
    server = create_relay_server(service)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        service.store.close()


if __name__ == "__main__":
    main()
