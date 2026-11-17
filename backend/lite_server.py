"""Dependency-free HONEYGUARD backend (Python standard library + pydantic).

Serves the same API and dashboard as the FastAPI app, without FastAPI or
uvicorn. Useful on a lab PC with no internet access, and used by the test
suite. It has no OpenAPI page; use the FastAPI app for /docs.

    python -m backend.lite_server --host 0.0.0.0 --port 8000
"""
from __future__ import annotations

import argparse
import json
import logging
import mimetypes
import socket
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

from backend.api import SECURITY_HEADERS, dispatch
from backend.config import (
    FRONTEND_DIR, Settings, load_dotenv_if_available, load_settings)
from backend.core.service import ApiError, HoneyguardService

log = logging.getLogger("honeyguard")


def make_handler(svc: HoneyguardService, frontend: Path):
    max_body = svc.settings.max_body_bytes
    origins = svc.settings.cors_origins

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        server_version = "HONEYGUARD"
        sys_version = ""

        def setup(self):
            super().setup()
            self.connection.settimeout(15)      # slow clients cannot pin a thread
            self.server.open_connections.add(self.connection)

        def finish(self):
            self.server.open_connections.discard(self.connection)
            super().finish()

        def log_message(self, fmt, *args):
            log.debug("%s %s", self.address_string(), fmt % args)

        # ------------------------------------------------------ responses

        def _send(self, status: int, body: bytes, content_type: str):
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            for name, value in SECURITY_HEADERS.items():
                self.send_header(name, value)
            origin = self.headers.get("Origin")
            if origin and (origin in origins or "*" in origins):
                self.send_header("Access-Control-Allow-Origin", origin)
                self.send_header("Vary", "Origin")
                self.send_header("Access-Control-Allow-Headers",
                                 "Authorization, Content-Type, X-Device-Token")
                self.send_header("Access-Control-Allow-Methods",
                                 "GET, POST, OPTIONS")
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def _json(self, status: int, payload):
            self._send(status, json.dumps(payload).encode("utf-8"),
                       "application/json")

        def _error(self, status, code, message):
            self.close_connection = True
            self._json(status, {"error": {"code": code, "message": message}})

        # --------------------------------------------------------- static

        def _static(self, path: str) -> bool:
            if path == "/ui":
                self.send_response(307)
                self.send_header("Location", "/ui/")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return True
            if not path.startswith("/ui/"):
                return False
            relative = path[4:] or "index.html"
            target = (frontend / relative).resolve()
            root = frontend.resolve()
            if root not in target.parents and target != root:
                self._error(404, "not_found", "no such file")
                return True
            if target.is_dir():
                target = target / "index.html"
            if not target.is_file():
                self._error(404, "not_found", "no such file")
                return True
            kind = mimetypes.guess_type(target.name)[0] or "application/octet-stream"
            if kind.startswith("text/") or kind.endswith("javascript"):
                kind += "; charset=utf-8"
            self._send(200, target.read_bytes(), kind)
            return True

        # ------------------------------------------------------- dispatch

        def _handle(self):
            parts = urlsplit(self.path)
            if self.command == "GET" and self._static(parts.path):
                return

            body = b""
            if self.command == "POST":
                length = self.headers.get("Content-Length")
                if length is None or not length.isdigit():
                    return self._error(411, "length_required",
                                       "Content-Length is required")
                if int(length) > max_body:
                    return self._error(413, "payload_too_large",
                                       f"body exceeds {max_body} bytes")
                body = self.rfile.read(int(length))

            query = dict(parse_qsl(parts.query, keep_blank_values=False))
            headers = {k.lower(): v for k, v in self.headers.items()}
            try:
                status, payload = dispatch(
                    svc, self.command, parts.path, query, headers, body)
            except ApiError as exc:
                return self._json(exc.status, exc.body())
            except Exception:                   # noqa: BLE001
                log.exception("unhandled error for %s %s",
                              self.command, parts.path)
                return self._error(500, "internal_error",
                                   "internal server error")
            self._json(status, payload)

        def do_GET(self):
            self._handle()

        def do_POST(self):
            self._handle()

        def do_OPTIONS(self):
            self._send(204, b"", "text/plain")

        def do_PUT(self):
            self._error(405, "method_not_allowed", "method not allowed")

        do_DELETE = do_PATCH = do_PUT

    return Handler


def create_server(settings: Settings, host: str = "127.0.0.1",
                  port: int = 8000) -> ThreadingHTTPServer:
    svc = HoneyguardService(settings)
    server = ThreadingHTTPServer((host, port), make_handler(svc, FRONTEND_DIR))
    server.daemon_threads = True
    server.service = svc
    server.open_connections = set()

    def stop() -> None:
        """Stop accepting and drop keep-alive connections, as a process
        exit would."""
        server.shutdown()
        server.server_close()
        for connection in list(server.open_connections):
            try:
                connection.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

    server.stop = stop
    return server


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8000)
    args = parser.parse_args()

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    load_dotenv_if_available()
    server = create_server(load_settings(), args.host, args.port)
    log.info("HONEYGUARD lite server on http://%s:%s (dashboard at /ui/)",
             args.host, args.port)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
