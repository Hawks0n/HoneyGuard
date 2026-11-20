# HONEYGUARD test results

PC test suite run on 17 November 2026, on a Linux PC (no ESP32 attached).
Board tests on 18-19 November 2026: see "Board tests" below.

| Tool | Version |
|---|---|
| Python | 3.13.18 |
| pytest | 9.1.1 |
| gcc | 13.3.0 (Ubuntu 24.04) |
| pydantic | 2.13.5 |
| Browser | Google Chrome for Testing 153, driven by Playwright 1.63.0 |
| FastAPI / uvicorn | **not installed** (package installs were blocked in this environment) |
| ESP-IDF | **not installed** |

## Command

```bash
python -m pytest -rs
```

## Result

**229 passed, 41 skipped, 0 failed** (98 s). The suite was run twice in full
with the same result. After the Wi-Fi wait change (19 November) it gives
**230 passed, 41 skipped, 0 failed**: one reporter test was added (events
wait for Wi-Fi, heartbeat follows the connection).

| File | What it covers | Passed | Skipped |
|---|---|---:|---:|
| `tests/test_canonical.py` | HG-CANON-1 serialisation: key order, ASCII, floats rejected, timestamps | 6 | |
| `tests/test_chain.py` | genesis; tampering with every committed field; deleted, inserted, reordered and altered blocks; orphans; tail truncation; full rewrite (not detected without checkpoint, detected with signed checkpoint or anchor file); forged checkpoints | 40 | |
| `tests/test_store.py` | restart persistence, concurrent writers, duplicates, rollback, per-source history, backup/restore, legacy DB refusal and migration, settings | 8 | |
| `tests/test_detection.py` | every rule, encoded payloads, thresholds, severity bands, benign input stays `unknown` | 32 | |
| `tests/test_api.py` | every endpoint over real HTTP: validation, errors, size limit, idempotency, filters and paging, SQL in filters, dashboard routes, heartbeats, verify with tamper detail, 60 concurrent submissions, security headers, tokens, CORS | 41 (lite server) | 41 (FastAPI) |
| `tests/test_dashboard_ui.py` | headless Chrome against the real backend: empty state, real events and totals, script payloads shown as text, filters/search/paging, detail view, live refresh, tamper shown then cleared after restore, checkpoint button, backend outage and recovery, admin token flow, no third-party requests, phone width | 12 | |
| `tests/firmware/test_firmware_sources.py` | HTTP detection and redaction unit tests (C, ASan/UBSan); syntax/type check of every firmware file in 3 configurations; build list; ports; socket budget; no fixed IPs or credentials; privacy default | 9 | |
| `tests/firmware/test_telnet_host.py` | Telnet decoy built from the real C source: prompts, login events, password redaction, decoy prompt, option negotiation, overlong lines, idle/session limits, client cap, no stray events | 17 | |
| `tests/firmware/test_mqtt_host.py` | MQTT decoy from the real C source: CONNECT variants and validation, v5 refusal, QoS 0/1/2 flows, SUBSCRIBE/UNSUBSCRIBE, wildcards, UTF-8, oversized and truncated packets, slow drip, idle, caps, non-MQTT traffic | 57 | |
| `tests/firmware/test_privacy_defaults_host.py` | default build reports no passwords and samples payloads | 1 | |
| `tests/firmware/test_reporter_host.py` | reporter against a real backend: JSON accepted, retry and idempotency, backend outage (services stay responsive, events arrive after restart), rate limit and queue-full counters, heartbeats | 5 | |
| `tests/test_e2e.py` | full pipeline, below | 1 | |

All C test builds use `-Wall -Wextra -Werror -Wshadow -Wconversion
-Wformat-truncation=2 -fsanitize=address,undefined`; every firmware test
also asserts that the sanitizers reported nothing.

### Skipped tests

All 41 skips are the FastAPI copy of `tests/test_api.py` (the API suite is
parametrised to run against both servers). FastAPI could not be installed
here. Both servers call the same service layer, so the logic is covered by
the lite-server run, but the FastAPI-specific code in `backend/main.py`
(route declarations, exception handlers, body-size middleware, OpenAPI) has
**not been executed**. To close this gap on any machine with the
requirements installed:

```bash
pip install -r requirements-dev.txt
python -m pytest tests/test_api.py -k fastapi
```

## End-to-end test (`tests/test_e2e.py`)

| Step | How | Result |
|---|---|---|
| 1-2 | Start backend (lite server) with device token, admin token, signed checkpoints every 5 blocks and an anchor file; dashboard served at `/ui/` | PASS |
| 3 | 3 HTTP events posted in the firmware's JSON format (login, SQL injection, traversal) | PASS: classified `credential_attempt`, `sql_injection_attempt`, `path_traversal_attempt` |
| 4 | Telnet: real C Telnet decoy + real reporter, two logins, three commands | PASS: 2 `LOGIN` + 3 `COMMAND` events, `wget` classified `command_injection_attempt`, password not stored |
| 5 | MQTT: real C MQTT decoy, CONNECT with credentials, QoS 1 PUBLISH, `#` SUBSCRIBE, DISCONNECT | PASS: correct CONNACK/PUBACK/SUBACK bytes; 4 events incl. `mqtt_wildcard_subscription` |
| 6 | All 12 events in SQLite with expected types; node heartbeat shows online | PASS |
| 7 | Dashboard in headless Chrome lists 12 events, all three protocols, "Hash chain intact", node id | PASS |
| 8 | `/blockchain/verify`: valid, 12 events, 13 blocks, 4 signed checkpoints checked (2 in DB, 2 in anchor file) | PASS |
| 9-10 | Payload of event 7 edited directly in SQLite; verify returns exactly `EVENT_CONTENT_MISMATCH` for event 7; dashboard switches to the breach state and lists it | PASS |
| 11 | Backup restored; verify valid again with 12 events; dashboard back to intact | PASS |

The HTTP honeypot itself uses the ESP-IDF web server and cannot run on a PC,
so step 3 submits its events directly. Its reporting rules (`http_detect.c`)
are unit-tested in C.

## Board tests (ESP32, 18-19 November 2026)

| Item | Value |
|---|---|
| Board | ESP32 DevKit V1, ESP32-D0WD-V3 rev 3.1, 4 MB flash, CP210x on COM4 |
| Firmware | ESP-IDF v6.1, branch `honeyguard-v2` (commit c6f2e7a) |
| Backend | FastAPI (`uvicorn backend.main:app`) on a Windows 11 laptop |
| Network | phone hotspot, 2.4 GHz, WPA2-PSK; laptop 172.21.188.169, ESP32 172.21.188.56 |
| Demo LEDs | device LED on GPIO 23 (D23) through a resistor; alert LED = on-board blue LED, GPIO 2 |

All checks H1-H16 in HARDWARE_GUIDE.md §8 passed; the evidence is listed there.
Highlights:

- **Attacks on all three services** (HTTP, Telnet, MQTT with Mosquitto 2.1.4)
  were stored, classified and shown on the dashboard. MQTT v5 is refused
  (CONNACK 132).
- **Hash chain** valid after the tests (30 events, 31 blocks, 12 signed
  checkpoints); an edited copy of the database was reported as
  `EVENT_CONTENT_MISMATCH` at event 15.
- **Recovery:** with the backend stopped the honeypot and LEDs kept working;
  with the hotspot switched off the board reconnected with the same IP and
  no reboot.
- **1-hour run:** 62 minutes without reset, free heap flat at about 179.5 KB
  (lowest 169.6 KB), 57 heartbeats in a row accepted, nothing dropped. The
  board then kept running to 87 minutes for the flood test.
- **Port flood:** 50 MQTT connections in about 1 s, all accepted, no reset.
  15 events reported, 15 dropped (queue full), 20 dropped (rate limit),
  50 in total. MQTT worked normally afterwards; free heap dipped to 176.4 KB
  and was back at 179.4 KB within 3 minutes.

The FastAPI backend served the board for all of these tests, so
`backend/main.py` has now run in practice. On Windows the test suite
reported 82 passed; the firmware C tests skip on Windows because they need
gcc with sanitizers.

### Problems found on the board and fixed

| Problem | Fix |
|---|---|
| HTTP events stored with source 0.0.0.0 (the web server's IPv6 socket returned an IPv4-mapped address) | address converted correctly (`hg_http_peer_to_text`); 3 early events keep 0.0.0.0 |
| Occasional heartbeat timeouts | Wi-Fi modem sleep switched off; backend timeout 5 s; none failed afterwards except during network changes |
| First heartbeat after boot failed (sent before Wi-Fi was up) | reporter waits for Wi-Fi; first heartbeat 2 s after connecting. On the board: `heartbeat waiting for Wi-Fi`, then the first heartbeat accepted (`200 OK`) |
| A few garbled characters in the serial monitor | Windows power saving switched off for the CP210x and USB root hubs; boot logs clean afterwards |
| Demo LED wired to D23, firmware used GPIO 2 | device LED on GPIO 23, blue on-board LED as the attack indicator |

### Known limitations seen on the board

- If the backend is unreachable for more than about 45 s, an event is
  dropped after 5 attempts (it is counted in the health log).
- A flood of connections is rate-limited: at most 30 events per service
  per minute are reported; the rest are counted as dropped, not stored.

## Not run

| Item | Reason | Next action |
|---|---|---|
| FastAPI copy of `tests/test_api.py` with full results recorded | run on Windows, per-file numbers not recorded | `python -m pytest tests/test_api.py -k fastapi` |

## Changes since the handover baseline that these results cover

Backend v2 (content-committing chain, detection rules, validated API, lite
server), firmware (Telnet, MQTT, queued reporter, HTTP detection gate,
configuration header), new dashboard, and in this round: WPA2-minimum Wi-Fi,
larger MQTT stack, heap/drop health log, 1.5 MB app partition and
`sdkconfig.defaults`, startup warnings for unset secrets, clean skips on
Windows, the end-to-end test fixture fix, and documentation.
