import socket
import sqlite3
import threading
import time

import pytest
import requests

from backend.config import Settings
from backend.core.service import HoneyguardService
from backend.schemas import EventIn


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def make_event(**overrides) -> dict:
    data = {"node_id": "TEST-NODE", "source_ip": "203.0.113.5",
            "protocol": "HTTP", "service": "http", "endpoint": "/",
            "method": "GET", "payload": None}
    data.update(overrides)
    return data


@pytest.fixture
def settings(tmp_path):
    return Settings(db_path=str(tmp_path / "test.db"), checkpoint_every=0)


@pytest.fixture
def svc(settings):
    return HoneyguardService(settings)


@pytest.fixture
def ingest(svc):
    def _ingest(**overrides):
        status, body = svc.ingest(EventIn(**make_event(**overrides)))
        assert status == 201, body
        return body
    return _ingest


@pytest.fixture
def raw(settings):
    """Direct SQL access to the database file, as an attacker would have."""
    def _run(sql, params=()):
        conn = sqlite3.connect(settings.db_path)
        try:
            cursor = conn.execute(sql, params)
            conn.commit()
            return cursor.fetchall()
        finally:
            conn.close()
    return _run


class Api:
    def __init__(self, base, kind):
        self.base, self.kind = base, kind

    def get(self, path, **kw):
        return requests.get(self.base + path, timeout=10, **kw)

    def post(self, path, **kw):
        return requests.post(self.base + path, timeout=10, **kw)


def start_server(kind: str, settings: Settings):
    """Start a real HTTP server for the given adapter. Returns (base, stop)."""
    port = free_port()
    if kind == "lite":
        from backend.lite_server import create_server
        server = create_server(settings, "127.0.0.1", port)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()

        def stop():
            server.shutdown()
            server.server_close()
    else:
        pytest.importorskip(
            "fastapi", reason="FastAPI is not installed in this environment")
        uvicorn = pytest.importorskip("uvicorn")
        import os
        os.environ["HONEYGUARD_DB_PATH"] = settings.db_path + ".import"
        from backend.main import create_app
        config = uvicorn.Config(create_app(settings), host="127.0.0.1",
                                port=port, log_level="warning")
        server = uvicorn.Server(config)
        thread = threading.Thread(target=server.run, daemon=True)
        thread.start()

        def stop():
            server.should_exit = True
            thread.join(timeout=10)

    base = f"http://127.0.0.1:{port}"
    for _ in range(100):
        try:
            requests.get(base + "/health", timeout=1)
            break
        except requests.ConnectionError:
            time.sleep(0.05)
    return base, stop


@pytest.fixture(params=["lite", "fastapi"])
def api(request, settings):
    base, stop = start_server(request.param, settings)
    yield Api(base, request.param)
    stop()
