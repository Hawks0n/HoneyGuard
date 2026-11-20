# HONEYGUARD architecture

## 1. Event flow

```text
 attacker / tester
        |
        v
+----------------------------- ESP32 (honeyguard_main.c) -------------------+
|  HTTP :80          Telnet :23            MQTT :1883                       |
|  esp_http_server   telnet_honeypot.c     mqtt_honeypot.c                  |
|  + http_detect.c   (decoy login/prompt)  (MQTT 3.1 / 3.1.1 decoy broker)  |
|        \                 |                   /                            |
|         +--> honeyguard_report_event()  <--+   (never blocks a service)   |
|                     |  fixed queue (12), per-service rate limit           |
|                     v                                                      |
|              hg_report task --> backend_client.c (HTTP POST, retry)       |
+---------------------------------|------------------------------------------+
                                  |  POST /attacks   (X-Device-Token)
                                  |  POST /nodes/heartbeat  every 60 s
                                  v
+------------------------- backend (Python) --------------------------------+
|  backend/main.py (FastAPI)   or   backend/lite_server.py (stdlib)          |
|        \__________________ same routes ___________________/                |
|                            |                                                |
|  backend/core/service.py   validate -> detect -> store -> chain           |
|  backend/core/detection.py  rules HG-*  (content + per-source thresholds) |
|  backend/core/store.py      SQLite, one transaction per event             |
|  backend/core/chain.py      SHA-256 hash chain over canonical records     |
+----------------------------|-----------------------------------------------+
                             v
                 honeyguard.db  (events, chain_blocks, checkpoints, nodes)
                             |                 \
                             v                  +--> checkpoint file (optional,
              dashboard  /ui/  (frontend/)            separate storage)
```

Every event goes through the same path whichever service produced it, so
HTTP, Telnet and MQTT records have one schema, one detection pass and one
place in the chain.

## 2. Firmware

| File | Role |
|---|---|
| `honeyguard_main.c` | NVS, Wi-Fi (scan, connect, reconnect), HTTP honeypot, starts the other services |
| `honeyguard_config.h` | Defaults for every option; local values come from `wifi_config.h` |
| `honeyguard_report.c` | Event queue, rate limiting, JSON, delivery task with retry, heartbeat |
| `backend_client.c` | ESP32 transport: `esp_http_client` POST, random number, heap figures |
| `http_detect.c` | Which HTTP requests are reported; password redaction |
| `telnet_honeypot.c` | Telnet decoy |
| `mqtt_honeypot.c` | MQTT decoy |
| `hg_util.c` | Bounded string builder, escaping, socket helpers with deadlines |
| `status_led.c` | Demo LEDs: device LED (D23) on normally, off until 5 s after the last detected event; alert LED (D2) blinks during that time |

All three services share one rule: received bytes are copied (bounded),
escaped to printable ASCII (`\xNN` for anything else) and reported. Nothing
received is executed, looked up, or used to choose code paths beyond protocol
framing.

### Concurrency and resources (ESP32-WROOM-32, 520 KB SRAM, 4 MB flash)

| Task | Stack | Clients at once |
|---|---:|---:|
| HTTP server (ESP-IDF httpd) | 6144 | 4, least-recently-used purged |
| Telnet listener / per-client | 3072 / 4096 | 2 (more are told "Too many connections") |
| MQTT | 5120 | 1 (others wait in a backlog of 2) |
| Reporter | 6144 | 1 outgoing connection |

Sockets: HTTP 4 + 3 internal, Telnet 1 + 2, MQTT 1 + 1, reporter 1 = 13 of
`CONFIG_LWIP_MAX_SOCKETS=16`. The test `test_socket_budget_fits_the_configured_limit`
recomputes this from the sources. Raising the socket limit alone would not
help if a service could hold sockets indefinitely, which is why every service
also has deadlines:

| Service | Idle | Whole connection | Input cap |
|---|---|---|---|
| HTTP | 5 s receive/send (httpd) | httpd LRU purge | body 512 B, URI 512 B, headers 1024 B |
| Telnet | 15 s | 60 s | line 128 B, 3 logins, 8 commands |
| MQTT | 5 s to start, 15 s between packets | 60 s | packet 1024 B, 16 filters |

The reporter queue holds 12 events (about 12 KB). Each service may queue at
most 30 events per minute; per session Telnet reports at most 10 and MQTT 8
plus one disconnect summary. When the backend is unreachable an event is
retried 5 times (1, 2, 4, 8 s backoff, 5 s timeout each) and then dropped;
the queue fills and further events are counted as dropped. Services never wait
on the network, so a dead backend cannot stall them. While Wi-Fi is down the
reporter does not try at all: events wait in the queue (without using up
their attempts) and heartbeats are skipped; after Wi-Fi connects, the first
heartbeat goes out after 2 s. Drop counters go to the backend in every
heartbeat and appear in the serial log with heap figures.

### Per-service behaviour

**HTTP (port 80).** One catch-all handler for every method and path. It
answers a fixed generic page. A request is reported if its path is a commonly
probed one (`/login`, `/admin`, `/wp-login.php`, `/cgi-bin`, `/.env`, ...)
or the path or query/body contains one of the indicators in `http_detect.c`
(traversal, shell metacharacters, download commands, SQL and script
injection, credential field names), checked raw and percent-decoded twice.
`HONEYGUARD_HTTP_REPORT_ALL=1` reports every request. A body over 512 bytes
gets `413` and a `MALFORMED` event. Ordinary-looking password values are
replaced with `*` before reporting unless `HONEYGUARD_CAPTURE_PASSWORDS=1`.

**Telnet (port 23).** `login:` / `Password:` (with the echo-off option),
up to 3 attempts, each reported as a `LOGIN` event with the username and,
by default, only the password length. With `HONEYGUARD_TELNET_FAKE_SHELL=1`
the second attempt is "accepted" and a `# ` prompt appears; each line is
reported as `COMMAND` and answered with `sh: <first word>: not found`.
`exit`, `quit` and `logout` end the session. Telnet option negotiation is
consumed and ignored. There is no shell, no command table and no file
system: the prompt is a string.

**MQTT (port 1883).** Accepts MQTT 3.1 (`MQIsdp`, level 3) and 3.1.1
(`MQTT`, level 4) with any credentials. MQTT 5 CONNECT is parsed so the
client id and username are recorded, then refused with a v5 CONNACK, reason
`0x84` (unsupported protocol version). Handles PUBLISH (QoS 0, 1 with PUBACK,
2 with PUBREC/PUBREL/PUBCOMP), SUBSCRIBE/SUBACK (grants the requested QoS),
UNSUBSCRIBE/UNSUBACK, PINGREQ/PINGRESP and DISCONNECT. Nothing is stored or
forwarded to subscribers. Validated: fixed-header flags, remaining length,
protocol name and level, CONNECT flags, UTF-8 strings, topic names (no
wildcards) and filters (`+` and `#` placement), packet ids, QoS 0 with DUP.
Anything else closes the connection with a `MALFORMED` event. Non-MQTT
traffic on the port is reported with a sample of its first bytes.

### Event shapes sent to `POST /attacks`

All events carry `node_id`, `event_id` (`<boot nonce>-<sequence>`, used by the
backend to discard retried duplicates), `source_ip`, `protocol`, `service`,
and where relevant `endpoint`, `method`, `payload`.

| protocol | method | endpoint | payload (examples) |
|---|---|---|---|
| HTTP | GET, POST, ... | request path | `query=...&body=...` |
| HTTP | MALFORMED | request path | `reason=oversized_body&declared_len=N` |
| TELNET | LOGIN | `telnet/login` | `attempt=1&result=rejected&username=root&password_len=4` |
| TELNET | COMMAND | `telnet/command` | the typed line, escaped |
| TELNET | MALFORMED | `telnet/violation` | `reason=line_too_long&stage=...` |
| TELNET | TCP | `telnet/connection` | `reason=no_login` |
| MQTT | CONNECT | `mqtt/connect` | `result=accepted&level=4&clean=1&keepalive=60&client_id=...&username=...&password_len=N` |
| MQTT | PUBLISH | topic | `qos=1&retain=0&len=6&data=unlock` |
| MQTT | SUBSCRIBE | first filter | `filters=#,home/+/temp` |
| MQTT | MALFORMED | `mqtt/violation` | `reason=publish_flags&packet_type=3` |
| MQTT | TCP | `mqtt/connection` | `reason=no_data` |
| MQTT | DISCONNECT | `mqtt/disconnect` | `reason=client_disconnect&packets=4&duration_ms=812` |

Fields are joined with `&`, never `;`, because `;` is a command-injection
indicator for the detection rules.

## 3. Backend

Two front doors, one implementation. `backend/main.py` is the FastAPI app
(OpenAPI docs at `/docs`). `backend/lite_server.py` serves the same routes
with only the Python standard library and pydantic, for a lab PC without
FastAPI. Both call `backend/core/service.py`, and the API test suite runs
every test against both.

Storage is SQLite through Python's `sqlite3`. Each write opens a short
connection and takes the write lock up front (`BEGIN IMMEDIATE`), so
"insert event, compute detection from stored history, append block, set the
event's block hash, maybe checkpoint" is one atomic step and concurrent
submissions are serialised. If any step fails the whole event is rolled back,
so there is never an event without a block or the reverse.

Timestamps are assigned by the backend (`received_at`, UTC, fixed-width
`YYYY-MM-DDTHH:MM:SS.ffffffZ`). The ESP32 has no trusted clock.

## 4. Detection rules

Rules are patterns and per-source counters, not machine learning. Each match
records a rule id and a reason; the event's type and risk come from the
highest-risk match. Severity bands: critical >= 90, high 70-89, medium
40-69, low < 40.

| Rule | Type | Risk | Fires on |
|---|---|---:|---|
| HG-CMD-001 | command_injection_attempt | 90 | `wget`/`curl`/`busybox`/`nc`, `/bin/sh`, `rm -rf`, `\| sh`, `&&`, `\|\|`, `$(`, backticks, `; <command>` |
| HG-BRUTE-001 | brute_force_attempt | 85 | 5th credential event from one IP within 60 s |
| HG-SQL-001 | sql_injection_attempt | 80 | `' or '`, `or 1=1`, `union select`, `; drop`, `sleep(`, `information_schema`, `'--`, `waitfor delay` |
| HG-TRAV-001 | path_traversal_attempt | 75 | `../`, `..\`, `/etc/passwd`, `/etc/shadow`, `boot.ini` |
| HG-RATE-001 | high_event_rate | 70 | 20th event from one IP within 60 s |
| HG-VIOL-001 | repeated_protocol_violations | 65 | 3rd malformed event from one IP within 300 s |
| HG-CRED-001 | credential_attempt | 60 | `username=`, `password=`, `password_len=`, `admin:admin`, `root:root` in the payload |
| HG-MQTT-SUB-001 | mqtt_wildcard_subscription | 55 | MQTT SUBSCRIBE to `#`, `$SYS/#` or `+/#` |
| HG-TELNET-CMD-001 | telnet_command | 50 | any command typed in the decoy prompt |
| HG-XSS-001 | xss_attempt | 50 | `<script`, `javascript:`, `onerror=`/`onload=` |
| HG-HTTP-PATH-001 | suspicious_login_activity | 40 | HTTP request for a commonly probed path |
| HG-PROTO-001 | protocol_violation | 30 | any `MALFORMED` event |
| HG-SCAN-001 | connection_probe | 10 | connection with no protocol interaction |

Content rules look at the endpoint and payload raw, percent-decoded (twice)
and `\xNN`-decoded. Thresholds are set by `HONEYGUARD_*_THRESHOLD` and
`*_WINDOW_S`. A request that matches nothing is stored as `unknown`, risk 10;
that is not a finding that it was harmless. `GET /detection/rules` returns the
live rule list and thresholds.

## 5. Hash chain (tamper-evident log)

This is a local hash chain, not a distributed blockchain: there is one copy,
held by one party, with no consensus between independent participants.

**Canonical form (HG-CANON-1).** JSON with keys sorted by code point, no
whitespace, `,` and `:` separators, every non-ASCII character written as
`\uXXXX` (so the bytes are pure ASCII), no floats, timestamps as fixed-width
UTC strings. Hash: lowercase hex SHA-256 of those bytes.

**Event hash** covers every stored field of the event: `id, event_uid,
node_id, source_ip, protocol, service, endpoint, method, payload,
client_event_id, received_at, attack_type, risk_score, severity, rule_ids,
reasons`. Only `block_hash` (the back-reference) is excluded, because it
cannot be an input to itself.

**Block hash** = SHA-256(canonical `{canon, index, event_id, event_hash,
previous_hash, created_at}`).

**Genesis** is block 0: event id 0, previous hash 64 zeros, event hash
SHA-256(`HONEYGUARD-GENESIS|HG-CANON-1`). It is written once when the
database is created and never recreated; if it disappears, verification
reports it and ingestion refuses to append.

**Verification** (`GET /blockchain/verify`, `python -m scripts.verify_chain`)
recomputes everything and reports each problem with a code, block index and
event id:

| Code | Meaning |
|---|---|
| GENESIS_MISSING / GENESIS_INVALID | block 0 absent or not the defined genesis |
| BLOCK_INDEX_GAP | block(s) deleted from the middle |
| PREVIOUS_HASH_MISMATCH | a block does not link to the one before |
| BLOCK_HASH_MISMATCH | a block's fields were changed |
| EVENT_CONTENT_MISMATCH | an event's stored fields differ from what its block committed to |
| EVENT_MISSING | a block's event was deleted |
| EVENT_BLOCK_REF_MISMATCH | an event points at a different block |
| DUPLICATE_EVENT_REFERENCE / EVENT_ORDER | blocks inserted, duplicated or reordered |
| ORPHAN_EVENT | an event no block commits to (inserted directly) |
| TAIL_TRUNCATED | the newest events and blocks were deleted (SQLite's id counter is ahead) |
| CHECKPOINT_MISMATCH / CHECKPOINT_BEYOND_CHAIN | the chain was rewritten or cut after a checkpoint |
| CHECKPOINT_SIGNATURE_INVALID / CHECKPOINT_UNREADABLE | a checkpoint was forged or damaged |

**Checkpoints.** Every `HONEYGUARD_CHECKPOINT_EVERY` blocks (and on
`POST /blockchain/checkpoint`) the current head is recorded, signed with
HMAC-SHA256 under `HONEYGUARD_CHECKPOINT_KEY` if set, and appended to
`HONEYGUARD_CHECKPOINT_FILE` if set.

**What this does and does not protect against.** Anyone who edits, deletes,
inserts or reorders records without recomputing hashes is detected. Someone
who can write the database and recompute the entire chain is *not* detected
by the chain alone (`test_full_rewrite_without_checkpoint_is_not_detected`
asserts this). A signed checkpoint exposes such a rewrite unless the attacker
also has the key; a checkpoint file on separate storage exposes it unless the
attacker can also alter that file. See SECURITY_LIMITATIONS.md.

## 6. Dashboard

`frontend/` is plain HTML, CSS and JavaScript with no build step and no
third-party scripts, served by the backend at `/ui/`. It shows the chain seal
(intact, or every finding with block and event), the last blocks, recorded
events with filters (protocol, severity, type, time window, text search) and
paging, event detail (rules, reasons, hashes, per-event integrity), node and
service status from heartbeats, totals, and counts by protocol, severity,
source and type.

It refreshes every 15 s (never while a previous refresh is in flight or the
tab is hidden), reports an unreachable backend and keeps the last data, and
renders all event content with `textContent`, never as HTML. If
`HONEYGUARD_ADMIN_TOKEN` is set it asks for the token and keeps it in session
storage for that tab only.
