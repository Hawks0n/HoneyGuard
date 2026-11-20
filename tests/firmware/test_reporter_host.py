"""Event reporter: queueing, rate limiting, retry, idempotent delivery and
heartbeats. Uses the real reporter code and, where a backend is needed, the
real backend over HTTP."""
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from backend.config import Settings
from backend.core.service import HoneyguardService
from backend.schemas import EventIn, EventQuery
from tests.conftest import free_port, start_server
from tests.firmware.conftest import MQTT_PORT, TELNET_PORT, Conn, Honeypot
from tests.firmware.test_mqtt_host import connect


def mqtt_session(client_id):
    c = Conn(MQTT_PORT)
    c.send(connect(client_id=client_id))
    assert c.recv(4) == b"\x20\x02\x00\x00"
    c.send(b"\xe0\x00")
    c.close()


def telnet_probe():
    c = Conn(TELNET_PORT)
    c.read_until(b"login: ")
    c.close()


def wait_for(predicate, timeout=10.0, step=0.1):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if predicate():
            return True
        time.sleep(step)
    return predicate()


def test_per_service_rate_limit_and_drop_counter(build):
    pot = Honeypot(build("limited"))                 # 3 events/min per service
    try:
        for i in range(6):
            mqtt_session(f"flood{i}")
        time.sleep(1.0)
        mqtt = pot.drain()
        assert len(mqtt) == 3 and {e["service"] for e in mqtt} == {"mqtt"}

        # MQTT used up its own share; Telnet is unaffected
        for _ in range(5):
            telnet_probe()
        time.sleep(1.0)
        telnet = pot.drain()
        assert len(telnet) == 3 and {e["service"] for e in telnet} == {"telnet"}

        # the device reports how many it dropped
        beats = []
        assert wait_for(lambda: (beats.append(pot.heartbeats.get(timeout=3))
                                 or beats[-1]["dropped_events"] >= 11), 8)
        beat = beats[-1]
        assert beat["node_id"] == "HOST-TEST-NODE" and beat["ip"] == "127.0.0.1"
        assert beat["services"] == "http,telnet,mqtt"
        assert beat["firmware"] == "2.0.0" and beat["uptime_s"] >= 1
        assert pot.sanitizer_findings() == []
    finally:
        pot.stop()


def test_services_stay_responsive_and_events_arrive_after_backend_returns(
        build, tmp_path):
    port = free_port()
    settings = Settings(db_path=str(tmp_path / "late.db"), checkpoint_every=0)
    pot = Honeypot(build("e2e"), env={"HG_BACKEND_PORT": str(port)})
    try:
        # Backend is down. Services must answer immediately regardless.
        t0 = time.time()
        for i in range(3):
            mqtt_session(f"while-down-{i}")
        telnet_probe()
        assert time.time() - t0 < 2.0, "services blocked on the backend"
        time.sleep(1.0)

        # Backend comes up: queued events are delivered by the retries.
        from backend.lite_server import create_server
        server = create_server(settings, "127.0.0.1", port)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        svc = server.service
        try:
            assert wait_for(lambda: svc.list_events(EventQuery())["total"] >= 7, 20)
            page = svc.list_events(EventQuery())
            assert page["total"] == 7           # 3x(CONNECT+DISCONNECT) + probe
            assert {e["protocol"] for e in page["items"]} == {"MQTT", "TELNET"}
            assert svc.verify()["valid"]
            assert wait_for(lambda: len(svc.nodes()) == 1, 5)
            assert svc.nodes()[0]["online"] is True
        finally:
            server.stop()
        assert pot.sanitizer_findings() == []
    finally:
        pot.stop()


def test_backend_permanently_down_drops_events_but_never_blocks(build):
    pot = Honeypot(build("limited"), env={"HG_BACKEND_PORT": str(free_port())})
    try:
        for i in range(3):
            mqtt_session(f"lost{i}")
        assert wait_for(lambda: any("dropped: backend unreachable" in l
                                    for l in pot.stderr), 12)
        retries = [l for l in pot.stderr if "not delivered (attempt" in l]
        assert any("attempt 3/3" in l for l in retries)
        # still serving after giving up
        c = Conn(TELNET_PORT)
        assert c.read_until(b"login: ").endswith(b"login: ")
        c.close()
        assert pot.sanitizer_findings() == []
    finally:
        pot.stop()


def test_rejected_events_are_not_retried(build, tmp_path):
    settings = Settings(db_path=str(tmp_path / "auth.db"), checkpoint_every=0,
                        device_token="right-token")
    base, stop = start_server("lite", settings)
    port = base.rsplit(":", 1)[1]
    pot = Honeypot(build("e2e"), env={"HG_BACKEND_PORT": port,
                                      "HG_DEVICE_TOKEN": "wrong-token"})
    try:
        telnet_probe()
        assert wait_for(lambda: any("rejected by backend (HTTP 401)" in l
                                    for l in pot.stderr), 6)
        time.sleep(1.0)
        assert not any("not delivered (attempt" in l for l in pot.stderr)
        assert HoneyguardService(settings).list_events(EventQuery())["total"] == 0
    finally:
        pot.stop()
        stop()


def test_retry_after_lost_response_does_not_duplicate(build, tmp_path):
    """The backend stores the event but the reply is lost (500). The device
    retries; the event id makes the second delivery a no-op."""
    svc = HoneyguardService(Settings(db_path=str(tmp_path / "dup.db"),
                                     checkpoint_every=0))
    seen, deliveries = set(), []

    class Flaky(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            if self.path != "/attacks":
                status = 200
            else:
                status, _ = svc.ingest(EventIn(**body))
                deliveries.append((body["event_id"], status))
                if body["event_id"] not in seen:
                    seen.add(body["event_id"])
                    status = 500                    # stored, but reply "lost"
            self.send_response(status)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"{}")

    port = free_port()
    server = ThreadingHTTPServer(("127.0.0.1", port), Flaky)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    pot = Honeypot(build("e2e"), env={"HG_BACKEND_PORT": str(port)})
    try:
        telnet_probe()
        mqtt_session("once")
        assert wait_for(lambda: len(deliveries) >= 6, 15)
        assert sorted(s for _, s in deliveries) == [200, 200, 200, 201, 201, 201]
        assert svc.list_events(EventQuery())["total"] == 3
        assert svc.verify()["valid"]
    finally:
        pot.stop()
        server.shutdown()
        server.server_close()


def test_events_wait_for_wifi_and_heartbeat_follows_connect(build, tmp_path):
    settings = Settings(db_path=str(tmp_path / "wifi.db"), checkpoint_every=0)
    base, stop = start_server("lite", settings)
    port = base.rsplit(":", 1)[1]
    pot = Honeypot(build("e2e"), env={"HG_BACKEND_PORT": port,
                                      "HG_NETWORK_UP_AFTER_MS": "3000"})
    svc = HoneyguardService(settings)
    try:
        # Wi-Fi not up yet: the event waits, no delivery attempt is used up
        # and no heartbeat is sent (so none can fail).
        mqtt_session("before-wifi")
        time.sleep(1.5)
        assert svc.list_events(EventQuery())["total"] == 0
        assert any("heartbeat waiting for Wi-Fi" in l for l in pot.stderr)
        assert svc.nodes() == []

        # Wi-Fi comes up: queued events go out, then the first heartbeat.
        assert wait_for(lambda: svc.list_events(EventQuery())["total"] == 2, 10)
        assert wait_for(lambda: len(svc.nodes()) == 1, 6)
        assert not any("not delivered (attempt" in l for l in pot.stderr)
        assert not any("heartbeat not accepted" in l for l in pot.stderr)
        assert pot.sanitizer_findings() == []
    finally:
        pot.stop()
        stop()
