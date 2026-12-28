#!/usr/bin/env python3
"""Authenticated ingestion and restricted read-only evidence API for SRV-TELEMETRY-1."""

import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import hmac
import json
import os
from pathlib import Path
import ssl
from urllib.parse import parse_qs, urlparse

from storage import TelemetryStore

MAX_BODY_BYTES = 2 * 1024 * 1024  # 2 MiB


def load_token(env_var: str, path: Path) -> str:
    val = os.environ.get(env_var, "").strip()
    if val:
        return val
    if path.exists():
        return path.read_text(encoding="utf-8").strip()
    raise RuntimeError(f"Missing required token ({env_var} or {path})")


class TelemetryHandler(BaseHTTPRequestHandler):
    server_version = "ag-telemetry/1"
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt: str, *args) -> None:
        # Avoid logging Authorization headers or sensitive payloads
        return

    def _send_json(self, status: int, payload: dict) -> None:
        body = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _authenticate(self, required_role: str) -> bool:
        auth = self.headers.get("Authorization", "")
        if not auth.startswith("Bearer "):
            self._send_json(401, {"error": "unauthorized", "detail": "Bearer token required"})
            return False
        token = auth[7:].strip()
        is_ingest = hmac.compare_digest(token, self.server.ingest_token)
        is_read = hmac.compare_digest(token, self.server.read_token)
        if not (is_ingest or is_read):
            self._send_json(401, {"error": "unauthorized", "detail": "Invalid token"})
            return False
        if required_role == "ingest" and not is_ingest:
            self._send_json(403, {"error": "forbidden", "detail": "Ingest role required"})
            return False
        if required_role == "read" and not is_read:
            self._send_json(403, {"error": "forbidden", "detail": "Read-only role required"})
            return False
        return True

    def do_GET(self) -> None:
        if not self._authenticate("read"):
            return
        parsed = urlparse(self.path)
        qs = parse_qs(parsed.query)
        store: TelemetryStore = self.server.store

        if parsed.path == "/api/v1/health":
            self._send_json(200, {"status": "ok", "service": "ag-telemetry"})
            return
        if parsed.path == "/api/v1/summary":
            self._send_json(200, store.summary())
            return
        if parsed.path == "/api/v1/sources":
            self._send_json(200, {"sources": store.sources()})
            return
        if parsed.path == "/api/v1/failures":
            limit = int(qs.get("limit", ["50"])[0])
            self._send_json(200, {"events": store.failures(limit=limit)})
            return
        if parsed.path == "/api/v1/retention":
            s = store.summary()
            self._send_json(200, s["storage"])
            return
        if parsed.path == "/api/v1/events":
            events = store.query_events(
                category=qs.get("category", [None])[0],
                device=qs.get("device", [None])[0],
                event_type=qs.get("event_type", [None])[0],
                epistemic_class=qs.get("epistemic_class", [None])[0],
                since=qs.get("since", [None])[0],
                until=qs.get("until", [None])[0],
                limit=int(qs.get("limit", ["100"])[0]),
                offset=int(qs.get("offset", ["0"])[0]),
            )
            self._send_json(200, {"count": len(events), "events": events})
            return

        self._send_json(404, {"error": "not_found"})

    def do_POST(self) -> None:
        if not self._authenticate("ingest"):
            return
        parsed = urlparse(self.path)
        if parsed.path != "/api/v1/ingest":
            self._send_json(404, {"error": "not_found"})
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self._send_json(400, {"error": "bad_request", "detail": "Invalid Content-Length"})
            return
        if length <= 0 or length > MAX_BODY_BYTES:
            self._send_json(413, {"error": "payload_too_large"})
            return
        raw = self.rfile.read(length)
        try:
            payload = json.loads(raw.decode("utf-8"))
        except Exception:
            self._send_json(400, {"error": "bad_request", "detail": "Invalid JSON"})
            return
        events = payload.get("events")
        run_meta = payload.get("run")
        if not isinstance(events, list):
            self._send_json(400, {"error": "bad_request", "detail": "events must be a list"})
            return
        try:
            result = self.server.store.ingest_batch(events, run_meta=run_meta)
        except ValueError as exc:
            self._send_json(422, {"error": "validation_error", "detail": str(exc)})
            return
        self._send_json(200, result)

    def do_PUT(self) -> None:
        self._send_json(405, {"error": "method_not_allowed"})

    def do_DELETE(self) -> None:
        self._send_json(405, {"error": "method_not_allowed"})

    def do_PATCH(self) -> None:
        self._send_json(405, {"error": "method_not_allowed"})


def create_server(
    host: str,
    port: int,
    db_path: Path,
    ingest_token: str,
    read_token: str,
    *,
    max_events: int = 50000,
    retention_days: int = 30,
    tls_cert: Path | None = None,
    tls_key: Path | None = None,
) -> ThreadingHTTPServer:
    store = TelemetryStore(db_path, max_events=max_events, retention_days=retention_days)
    srv = ThreadingHTTPServer((host, port), TelemetryHandler)
    srv.store = store
    srv.ingest_token = ingest_token
    srv.read_token = read_token
    if tls_cert and tls_key:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(certfile=str(tls_cert), keyfile=str(tls_key))
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    return srv


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default=os.environ.get("AG_TELEMETRY_HOST", "192.168.100.23"))
    parser.add_argument("--port", type=int, default=int(os.environ.get("AG_TELEMETRY_PORT", "8400")))
    parser.add_argument("--db", type=Path, default=Path(os.environ.get("AG_TELEMETRY_DB", "/var/lib/ag-telemetry/telemetry.db")))
    parser.add_argument("--ingest-token-file", type=Path, default=Path("/var/lib/ag-telemetry/ingest.token"))
    parser.add_argument("--read-token-file", type=Path, default=Path("/var/lib/ag-telemetry/read.token"))
    parser.add_argument("--tls-cert", type=Path, default=Path(os.environ.get("AG_TELEMETRY_TLS_CERT", "/var/lib/ag-telemetry/tls/telemetry.crt")))
    parser.add_argument("--tls-key", type=Path, default=Path(os.environ.get("AG_TELEMETRY_TLS_KEY", "/var/lib/ag-telemetry/tls/telemetry.key")))
    parser.add_argument("--require-tls", action="store_true", default=os.environ.get("AG_TELEMETRY_REQUIRE_TLS", "0") == "1")
    parser.add_argument("--max-events", type=int, default=int(os.environ.get("AG_TELEMETRY_MAX_EVENTS", "50000")))
    parser.add_argument("--retention-days", type=int, default=int(os.environ.get("AG_TELEMETRY_RETENTION_DAYS", "30")))
    args = parser.parse_args()

    ingest_token = load_token("AG_TELEMETRY_INGEST_TOKEN", args.ingest_token_file)
    read_token = load_token("AG_TELEMETRY_READ_TOKEN", args.read_token_file)
    tls_cert = args.tls_cert if args.tls_cert.exists() else None
    tls_key = args.tls_key if args.tls_key.exists() else None
    if args.require_tls and (not tls_cert or not tls_key):
        raise RuntimeError("TLS is required but certificate/key files are missing")
    srv = create_server(
        args.host, args.port, args.db, ingest_token, read_token,
        max_events=args.max_events, retention_days=args.retention_days,
        tls_cert=tls_cert, tls_key=tls_key,
    )
    try:
        srv.serve_forever()
    finally:
        srv.store.close()


if __name__ == "__main__":
    main()
