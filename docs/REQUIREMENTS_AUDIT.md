# HONEYGUARD requirements audit

Baseline: `honeypot-blockchain-main_1.zip` as received from the previous team
(git commit `d19cd5a`, "Baseline: project as received"). The handover report
(4 November 2026) was checked against that source, not taken on trust.

Status values: **Done** (implemented and covered by automated tests on a PC),
**Done, not on hardware** (implemented and tested on a PC, needs the board to
confirm), **Partial**, **Not done**. No hardware test has been run; see
TEST_RESULTS.md.

## 1. Handover report vs. the received source

| Report claim | Found in the source | Verdict |
|---|---|---|
| HTTP honeypot on port 80 with suspicious-request detection | yes, `honeyguard_main.c` | accurate |
| Telnet honeypot on port 23, events 13-16 recorded | no Telnet code anywhere; no port 23 listener | **not in this snapshot** (records may have come from a different build) |
| MQTT developed, isolated build succeeded | no MQTT code; report itself notes the conflict | **not in this snapshot** |
| SQL-pattern decoding functions exist | none in the firmware | **not in this snapshot** |
| `.pre-mqtt` backup | not in the archive | missing |
| ESP-IDF v6.0.3 | `sdkconfig` and `dependencies.lock` say 6.0.2 | minor mismatch |
| Blockchain validity demonstrated | yes, but the block hash covered only attack id, timestamp and previous hash | **verification could not detect edits to attack content** |
| Dashboard | existed (`frontend/`, Chart.js from a CDN, real API routes, no fake data) | accurate; no auth, no tamper display |

The previous team may hold a newer snapshot with Telnet. This project does
not depend on it: Telnet was implemented here.

## 2. Requirements matrix

### A. Firmware

| Requirement | Originally | Missing / defective | Change made | Test method | Status |
|---|---|---|---|---|---|
| Wi-Fi with configurable credentials | `wifi_config.h` (git-ignored) | accepted open networks (`threshold = OPEN`) even with a password set | WPA2 minimum when a password is set | source check; hardware H5 | Done, not on hardware |
| HTTP service | yes | reporter blocked the HTTP task on the network; no oversize event; passwords reported in clear | queued reporter; `MALFORMED` event on 413; password redaction | host unit tests of `http_detect.c`; syntax check of `honeyguard_main.c` | Done, not on hardware |
| Telnet on 23 | absent | everything | `telnet_honeypot.c` | 17 host protocol tests | Done, not on hardware |
| MQTT on 1883 | absent | everything | `mqtt_honeypot.c` | 57 host protocol tests | Done, not on hardware |
| Isolated service handling | single task | one slow backend call stalled HTTP | each service in its own task(s); reporter task with a queue | host test: services answer while backend is down | Done, not on hardware |
| Configurable backend IP and port | IP hard-coded in source | | `HONEYGUARD_BACKEND_HOST/PORT` in `wifi_config.h` | test: no fixed IPs in source | Done |
| Reliable reporting | one POST, no retry | lost on any failure | retry with backoff, idempotent `event_id`, drop counters, heartbeat | host reporter tests against a real backend | Done, not on hardware |
| Timeouts and bounded resources | HTTP body cap only | | per-service idle and session deadlines, input caps, client caps, queue cap, socket budget 13/16 | host tests (slow drip, idle, flood, caps); budget test | Done, not on hardware |
| Malformed input, disconnects, excess input | partial | | validated framing; violations reported and connection closed | host tests | Done |
| Clear serial logs | partial | | startup config, per-service listening lines, delivery results, periodic health with heap and drop counters | hardware H4 | Done, not on hardware |
| Recovery from Wi-Fi / backend failure | Wi-Fi reconnect only | backend outage lost events | queue + retry; Wi-Fi reconnect kept | host test (backend outage); hardware H12, H13 | Done, not on hardware |
| Configurable service enablement | no | | `HONEYGUARD_ENABLE_HTTP/TELNET/MQTT` | syntax check with all disabled | Done |
| No hard-coded secrets | Wi-Fi ok; backend IP in source | | IP moved to config; device token in config | source test | Done |
| Fits flash | 1 MB app partition, ~119 KB free (report) | risk of overflow with more services | 1.5 MB single-app partition, `sdkconfig.defaults` | needs `idf.py build` | Not verified (no ESP-IDF here) |
| Compiles with ESP-IDF | | | | `idf.py build` | **Not run**: toolchain unavailable here |

### B-D. Services

| Requirement | Status | Notes |
|---|---|---|
| HTTP: methods, suspicious paths, payloads, malformed, limits, timeouts | Done, not on hardware | rules listed in ARCHITECTURE.md; headers are not inspected (httpd parses them); detection limits in SECURITY_LIMITATIONS.md |
| Telnet: login prompt, attempts logged, line/idle/connection limits, commands detected, protocol TELNET, no execution | Done, not on hardware | decoy prompt is a string; passwords recorded as length unless `HONEYGUARD_CAPTURE_PASSWORDS=1` |
| MQTT 3.1/3.1.1: CONNECT validation, any credentials, PUBLISH QoS 0-2, SUBSCRIBE, UNSUBSCRIBE, PING, DISCONNECT, UTF-8 and topic validation, v5 refused, rate limits, disconnect summaries | Done, not on hardware | tested with raw-socket protocol tests; not tested with Mosquitto clients (not installed here) and not certified against the specification |

### E. Backend

| Requirement | Originally | Change made | Test method | Status |
|---|---|---|---|---|
| Structured FastAPI app | routers + SQLAlchemy | FastAPI app over a framework-neutral service; stdlib lite server with the same routes | API suite runs against both | Done (FastAPI path **not executed here**, see TEST_RESULTS) |
| Environment settings | hard-coded DB URL | `backend/config.py`, `.env.example`, validated ranges | `test_settings_from_environment` | Done |
| Validated schemas, unknown fields rejected | partial | strict pydantic models, IP validation, NUL rejection, size caps | API validation tests | Done |
| One event model for all protocols | yes | kept; protocol/service normalised | `test_all_three_protocols_share_one_schema` | Done |
| Unique ids, reliable timestamps | int id, server time | + `event_uid` (UUID), fixed-width UTC text | store tests | Done |
| Severity, rule ids, reasons | type + risk only | added | detection tests | Done |
| Consistent errors and logging | FastAPI defaults | one error shape; startup warnings for unset secrets | API tests | Done |
| Pagination and filtering | skip/limit, protocol, type, risk | + severity, service, IP, time range, text search; page object with total | `test_filtering_and_pagination` | Done |
| OpenAPI | yes | kept (`/docs`) | needs FastAPI | Done, not executed here |
| Duplicates and retries | none | `(node_id, event_id)` idempotency | store and API tests | Done |
| Health and readiness | `/health` | + `/ready` | API test | Done |
| Device and admin authentication | none; CORS `*` | tokens; CORS only for configured origins | API tests | Done |
| Request size limits | none | 16 KB, `Content-Length` required | API test | Done |
| Concurrency safety | separate commits for attack and block | one `BEGIN IMMEDIATE` transaction per event | 60 concurrent submissions over HTTP (6 threads); threaded store test; rollback test | Done |

### F. Hash chain

| Requirement | Originally | Status |
|---|---|---|
| Deterministic, specified serialisation | `json.dumps(sort_keys)` of 4 fields | Done: HG-CANON-1 (ARCHITECTURE.md §5) |
| Block commits to full event content | **no** (id, timestamp, previous hash only) | Done: event hash over all 16 stored fields |
| Genesis defined, never silently recreated | recreated on demand | Done |
| Detects modified fields, deleted/inserted/reordered/altered blocks, orphans, tail truncation | only hash links | Done: 40 chain tests (parametrised over every committed field), each tamper case asserts the exact failure code |
| Verification API with details | boolean | Done: codes, block index, event id |
| Persistent, transactional, concurrency-safe | partly | Done |
| Signed checkpoints / external anchors | none | Done: HMAC checkpoints and append-only file; external publication left to the operator |
| Honest description | "blockchain" | Done: documented as a local hash chain; full-rewrite limitation tested and documented |

### G. Dashboard

| Requirement | Status | Notes |
|---|---|---|
| System/service status | Done | from node heartbeats; the backend cannot probe ports itself |
| Events with filters (protocol, severity, type, time, text) and detail | Done | |
| Statistics | Done | totals, by protocol, severity, source, type |
| Chain status and integrity failures | Done | seal, block strip with the failing block marked, findings table |
| Real backend data only | Done | demo data only via `scripts/seed_demo_data.py`, labelled `DEMO-SEED` |
| Loading, empty, error and outage states; no request pile-up | Done | browser tests |
| Untrusted content never rendered as HTML | Done | no `innerHTML`; browser test with script payloads |
| Access control | Done | bearer token when `HONEYGUARD_ADMIN_TOKEN` is set |

### H. Detection

| Requirement | Status | Notes |
|---|---|---|
| Rule ids, severities, reasons | Done | 13 rules, ARCHITECTURE.md §4 |
| Repeated Telnet/MQTT logins | Done | HG-BRUTE-001 (credential events per source) |
| Suspicious HTTP paths, malformed requests | Done | HG-HTTP-PATH-001, HG-PROTO-001 |
| Unusual subscribe activity | Done | HG-MQTT-SUB-001 (wildcard subscriptions) |
| Connection-rate anomalies, repeated violations | Done | HG-RATE-001, HG-VIOL-001 |
| Configurable thresholds | Done | environment variables |
| No ML claims | Done | documented as pattern and threshold rules |

### Reproducibility

| Item | Status | Notes |
|---|---|---|
| Python dependencies | Done | `requirements.txt` (runtime, previous team's pins minus unused SQLAlchemy/greenlet/uvloop) and `requirements-dev.txt` |
| Database migration | Done | legacy DB refused untouched; `scripts/migrate_legacy_db.py` |
| Frontend build | n/a | no build step, no third-party scripts |
| Docker | Not done | not needed for a lab PC; uvicorn or the lite server run directly |
| `.env.example`, README, docs | Done | |
