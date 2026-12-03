"""Checks on the firmware source tree that do not need a board: unit tests
of the HTTP reporting gate, a syntax/type check of the ESP-only files, and
configuration consistency."""
import os
import re
import shutil
import subprocess

import pytest

from tests.firmware.conftest import FW, HOST

MAIN = FW / "main"
gcc = pytest.mark.skipif(
    os.name == "nt" or shutil.which("gcc") is None,
    reason="needs gcc on a POSIX system (Linux, macOS or WSL)")


@gcc
def test_http_gate_and_redaction_unit_tests(tmp_path):
    binary = tmp_path / "http_detect"
    build = subprocess.run(
        ["gcc", "-std=gnu11", "-O1", "-Wall", "-Wextra", "-Werror", "-Wshadow",
         "-Wconversion", "-Wno-sign-conversion", "-fsanitize=address,undefined",
         f"-I{MAIN}", str(HOST / "test_http_detect.c"),
         str(MAIN / "http_detect.c"), "-o", str(binary)],
        capture_output=True, text=True)
    assert build.returncode == 0 and build.stderr == "", build.stderr
    run = subprocess.run([str(binary)], capture_output=True, text=True)
    assert run.returncode == 0, run.stdout + run.stderr
    assert "all checks passed" in run.stdout


@gcc
@pytest.mark.parametrize("defines", [
    [],
    ["-DHONEYGUARD_ENABLE_HTTP=0", "-DHONEYGUARD_ENABLE_TELNET=0",
     "-DHONEYGUARD_ENABLE_MQTT=0"],
    ["-DHONEYGUARD_CAPTURE_PASSWORDS=1", "-DHONEYGUARD_HTTP_REPORT_ALL=1",
     "-DHONEYGUARD_TELNET_FAKE_SHELL=0", '-DHONEYGUARD_DEVICE_TOKEN="t"',
     "-DHONEYGUARD_DEVICE_LED_GPIO=-1", "-DHONEYGUARD_ALERT_LED_GPIO=-1",
     "-DHONEYGUARD_EXTRA_LED1_GPIO=-1", "-DHONEYGUARD_EXTRA_LED2_GPIO=-1",
     "-DHONEYGUARD_EXTRA_LED3_GPIO=-1",
     "-DHONEYGUARD_EXTRA_LED4_GPIO=-1",
     "-DHONEYGUARD_EXTRA_LED5_GPIO=-1"],
])
def test_esp_only_files_pass_syntax_and_type_check(defines):
    """Against hand-written API declarations, not the real ESP-IDF. This
    catches typos and type errors; it does not replace `idf.py build`."""
    for name in ("honeyguard_main.c", "backend_client.c", "telnet_honeypot.c",
                 "mqtt_honeypot.c", "honeyguard_report.c", "hg_util.c",
                 "http_detect.c", "status_led.c"):
        result = subprocess.run(
            ["gcc", "-std=gnu11", "-fsyntax-only", "-Wall", "-Wextra",
             "-Werror", "-Wno-unused-parameter", "-Wformat-truncation=1",
             *defines, f"-I{HOST / 'idf_api_stubs'}", f"-I{HOST / 'stubs'}",
             f"-I{MAIN}", str(MAIN / name)],
            capture_output=True, text=True)
        assert result.returncode == 0, f"{name}:\n{result.stderr}"


def test_every_source_file_is_in_the_build():
    listed = set(re.findall(r'"([\w.]+\.c)"', (MAIN / "CMakeLists.txt").read_text()))
    present = {p.name for p in MAIN.glob("*.c")}
    assert listed == present


def test_all_three_services_are_started_and_on_their_ports():
    main = (MAIN / "honeyguard_main.c").read_text()
    for call in ("start_http_server()", "telnet_honeypot_start()",
                 "mqtt_honeypot_start()", "honeyguard_report_start()"):
        assert call in main, call
    assert "config.server_port = 80;" in main
    assert "#define TELNET_HONEYPOT_PORT 23" in (MAIN / "telnet_honeypot.c").read_text()
    assert "#define MQTT_HONEYPOT_PORT 1883" in (MAIN / "mqtt_honeypot.c").read_text()


def test_socket_budget_fits_the_configured_limit():
    sdkconfig = (FW / "sdkconfig").read_text()
    limit = int(re.search(r"CONFIG_LWIP_MAX_SOCKETS=(\d+)", sdkconfig).group(1))
    main = (MAIN / "honeyguard_main.c").read_text()
    telnet = (MAIN / "telnet_honeypot.c").read_text()
    http_clients = int(re.search(r"max_open_sockets = (\d+);", main).group(1))
    telnet_clients = int(re.search(r"#define TELNET_MAX_CLIENTS\s+(\d+)", telnet).group(1))
    # HTTP: clients + 3 internal; Telnet: listener + clients;
    # MQTT: listener + 1 client; reporter: 1 outgoing connection.
    needed = (http_clients + 3) + (1 + telnet_clients) + (1 + 1) + 1
    assert needed <= limit, f"{needed} sockets needed, limit {limit}"


def test_no_credentials_or_fixed_addresses_in_source():
    assert not (MAIN / "wifi_config.h").exists(), "local config must not ship"
    ip = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
    allowed = {"0.0.0.0", "192.168.1.100"}       # fallback / documented example
    for path in list(MAIN.glob("*.c")) + list(MAIN.glob("*.h")):
        text = path.read_text()
        found = set(ip.findall(text)) - allowed
        assert not found, f"{path.name} contains fixed address(es): {found}"
    example = (MAIN / "wifi_config.example.h").read_text()
    assert '"YOUR_WIFI_PASSWORD"' in example
    gitignore = (FW.parent.parent / ".gitignore").read_text()
    assert "esp32/firmware/main/wifi_config.h" in gitignore


def test_passwords_are_not_captured_by_default():
    config = (MAIN / "honeyguard_config.h").read_text()
    assert re.search(r"#define HONEYGUARD_CAPTURE_PASSWORDS 0\b", config)
