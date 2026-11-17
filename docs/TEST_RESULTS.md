# HONEYGUARD test results

Run on 17 November 2026, on a Linux PC (no ESP32 attached).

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
with the same result.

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

## Not run

| Item | Reason | Next action |
|---|---|---|
| `idf.py build` (firmware compile and link, app size) | ESP-IDF not available here | run HARDWARE_GUIDE.md §4; record warnings and size |
| `honeyguard_main.c`, `backend_client.c` against real ESP-IDF headers | same; they were only syntax-checked against hand-written declarations | same |
| Flashing, boot, Wi-Fi, ports on the board | no ESP32 attached | HARDWARE_GUIDE.md §5-8, checklist H1-H14 (all NOT RUN) |
| HTTP honeypot on the board (esp_http_server behaviour, limits) | needs the board | checklist H7 |
| Real MQTT clients (Mosquitto) | not installed here; MQTT tested with raw protocol bytes | HARDWARE_GUIDE.md §6 |
| FastAPI app | not installable here | command above |
| Long-run stability, heap, watchdog | needs the board | checklist H14 |

## Changes since the handover baseline that these results cover

Backend v2 (content-committing chain, detection rules, validated API, lite
server), firmware (Telnet, MQTT, queued reporter, HTTP detection gate,
configuration header), new dashboard, and in this round: WPA2-minimum Wi-Fi,
larger MQTT stack, heap/drop health log, 1.5 MB app partition and
`sdkconfig.defaults`, startup warnings for unset secrets, clean skips on
Windows, the end-to-end test fixture fix, and documentation.
