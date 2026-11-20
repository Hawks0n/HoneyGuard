"""Builds the firmware's portable C modules for the PC and runs the real
Telnet / MQTT / reporter code against raw sockets. No ESP32 is involved;
anything that needs the board is listed as NOT RUN in docs/TEST_RESULTS.md.

Requires gcc with POSIX threads (Linux, macOS, or WSL on Windows)."""
import json
import os
import queue
import shutil
import socket
import subprocess
import threading
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
FW = ROOT / "esp32" / "firmware"
HOST = FW / "host_test"
MQTT_PORT = 18830
TELNET_PORT = 18230

CFLAGS = ["-std=gnu11", "-O1", "-Wall", "-Wextra", "-Werror",
          "-Wformat-truncation=2", "-Wshadow", "-Wconversion",
          "-Wno-sign-conversion", "-fsanitize=address,undefined",
          f"-DMQTT_HONEYPOT_PORT={MQTT_PORT}",
          f"-DTELNET_HONEYPOT_PORT={TELNET_PORT}",
          "-DMQTT_FIRST_BYTE_MS=1000", "-DMQTT_IDLE_MS=2000",
          "-DTELNET_IDLE_MS=2000", "-DTELNET_SESSION_MS=8000",
          f"-I{HOST / 'stubs'}", f"-I{FW / 'main'}"]
SOURCES = [HOST / "host_main.c"] + [FW / "main" / n for n in (
    "mqtt_honeypot.c", "telnet_honeypot.c", "honeyguard_report.c", "hg_util.c")]

VARIANTS = {
    # passwords captured, effectively no rate limit: protocol tests
    "capture": ["-DHONEYGUARD_CAPTURE_PASSWORDS=1",
                "-DHONEYGUARD_RATE_MAX_EVENTS=100000",
                "-DHONEYGUARD_QUEUE_LENGTH=64",
                "-DHONEYGUARD_HEARTBEAT_MS=3600000"],
    # shipping defaults for privacy: passwords redacted, short samples
    "default": ["-DHONEYGUARD_RATE_MAX_EVENTS=100000",
                "-DHONEYGUARD_QUEUE_LENGTH=64",
                "-DHONEYGUARD_PAYLOAD_SAMPLE_BYTES=16",
                "-DHONEYGUARD_HEARTBEAT_MS=3600000"],
    # tight limits: reporter queue / retry / rate-limit tests
    "limited": ["-DHONEYGUARD_RATE_MAX_EVENTS=3",
                "-DHONEYGUARD_QUEUE_LENGTH=4",
                "-DHONEYGUARD_REPORT_MAX_ATTEMPTS=3",
                "-DHONEYGUARD_REPORT_BACKOFF_MS=300",
                "-DHONEYGUARD_HEARTBEAT_MS=1000"],
    # generous rate, fast retry: end-to-end delivery tests
    "e2e": ["-DHONEYGUARD_RATE_MAX_EVENTS=100000",
            "-DHONEYGUARD_QUEUE_LENGTH=64",
            "-DHONEYGUARD_REPORT_MAX_ATTEMPTS=8",
            "-DHONEYGUARD_REPORT_BACKOFF_MS=300",
            "-DHONEYGUARD_HEARTBEAT_MS=1000"],
}


@pytest.fixture(scope="session")
def build(tmp_path_factory):
    if os.name == "nt":
        pytest.skip("firmware host tests need a POSIX system: run them in "
                    "WSL, Linux or macOS")
    if shutil.which("gcc") is None:
        pytest.skip("gcc is not installed; firmware host tests need it")
    out = tmp_path_factory.mktemp("fwbin")
    built = {}

    def _build(variant: str) -> str:
        if variant not in built:
            target = out / f"hg_host_{variant}"
            cmd = (["gcc"] + CFLAGS + VARIANTS[variant] +
                   [str(s) for s in SOURCES] + ["-o", str(target), "-lpthread"])
            result = subprocess.run(cmd, capture_output=True, text=True)
            assert result.returncode == 0, result.stderr
            assert result.stderr.strip() == "", "compiler warnings:\n" + result.stderr
            built[variant] = str(target)
        return built[variant]

    return _build


class Honeypot:
    """A running host build. Events it would POST are read from stdout."""

    def __init__(self, binary, env=None):
        self.events = queue.Queue()
        self.heartbeats = queue.Queue()
        self.stderr = []
        full_env = dict(os.environ, HG_BOOT_NONCE="777", **(env or {}))
        self.proc = subprocess.Popen(
            [binary], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, env=full_env)
        ready = threading.Event()

        def pump_out():
            for line in self.proc.stdout:
                line = line.rstrip("\n")
                if line == "READY":
                    ready.set()
                elif line.startswith("/attacks "):
                    self.events.put(json.loads(line[9:]))     # must be valid JSON
                elif line.startswith("/nodes/heartbeat "):
                    self.heartbeats.put(json.loads(line[17:]))

        def pump_err():
            for line in self.proc.stderr:
                self.stderr.append(line)

        threading.Thread(target=pump_out, daemon=True).start()
        threading.Thread(target=pump_err, daemon=True).start()
        assert ready.wait(10), "honeypot did not start:\n" + "".join(self.stderr)

    def next_event(self, timeout=4.0, summary=False):
        """Next reported event. MQTT session summaries (DISCONNECT) are
        skipped unless summary=True, which returns the next summary."""
        deadline = time.time() + timeout
        while True:
            event = self.events.get(timeout=max(0.01, deadline - time.time()))
            if (event["method"] == "DISCONNECT") == summary:
                return event

    def drain(self):
        out = []
        while True:
            try:
                out.append(self.events.get_nowait())
            except queue.Empty:
                return out

    def sanitizer_findings(self):
        return [l for l in self.stderr
                if "AddressSanitizer" in l or "runtime error" in l
                or "LeakSanitizer" in l]

    def stop(self):
        self.proc.kill()
        self.proc.wait(timeout=5)
        time.sleep(0.2)


@pytest.fixture(scope="module")
def hp(build):
    """Protocol-test honeypot: passwords captured, no rate limiting."""
    pot = Honeypot(build("capture"))
    yield pot
    findings = pot.sanitizer_findings()
    pot.stop()
    assert findings == [], "".join(findings)


@pytest.fixture(autouse=True)
def no_stray_events(request):
    """Every event a test causes must be consumed by that test. The only
    exception is the MQTT session summary sent when a session ends."""
    if "hp" not in request.fixturenames:
        yield
        return
    pot = request.getfixturevalue("hp")
    pot.drain()
    yield
    time.sleep(0.35)
    extra = [e for e in pot.drain() if e["method"] != "DISCONNECT"]
    assert extra == [], f"unexpected events: {extra}"


class Conn:
    def __init__(self, port):
        self.s = socket.create_connection(("127.0.0.1", port), 3)
        self.s.settimeout(4)

    def send(self, data):
        if isinstance(data, str):
            data = data.encode()
        self.s.sendall(data)

    def recv(self, n):
        buf = b""
        while len(buf) < n:
            chunk = self.s.recv(n - len(buf))
            if not chunk:
                break
            buf += chunk
        return buf

    def read_until(self, token: bytes, timeout=4.0):
        self.s.settimeout(timeout)
        buf = b""
        while token not in buf:
            chunk = self.s.recv(256)
            if not chunk:
                break
            buf += chunk
        return buf

    def closed(self, timeout=4.0):
        """True if the server closes without sending anything more."""
        self.s.settimeout(timeout)
        try:
            return self.s.recv(1) == b""
        except (ConnectionResetError, BrokenPipeError):
            return True
        except socket.timeout:
            return False

    def eventually_closed(self, timeout=4.0):
        """True if the server closes, whatever it sends first."""
        self.s.settimeout(timeout)
        try:
            while self.s.recv(256):
                pass
            return True
        except (ConnectionResetError, BrokenPipeError):
            return True
        except socket.timeout:
            return False

    def close(self):
        self.s.close()
