# HONEYGUARD backend API

Base URL: `http://<backend-pc>:8000`. With the FastAPI app, interactive
OpenAPI docs are at `/docs` and the schema at `/openapi.json`. The lite server
serves the same routes without `/docs`.

The examples below are real responses captured from the backend.

## Authentication

| Header | Used by | Required when |
|---|---|---|
| `X-Device-Token: <token>` | ESP32: `POST /attacks`, `POST /nodes/heartbeat` | `HONEYGUARD_DEVICE_TOKEN` is set |
| `Authorization: Bearer <token>` | dashboard: every other route except `/`, `/health`, `/ready` | `HONEYGUARD_ADMIN_TOKEN` is set |

Tokens are compared in constant time. With a token unset that check is off and
the backend logs a warning at startup.

## Errors

Every error has the same shape:

```json
{"error": {"code": "validation_error", "message": "request validation failed",
           "details": [{"field": "source_ip",
                        "message": "Value error, source_ip must be an IPv4 or IPv6 address"}]}}
```

| Status | code | When |
|---|---|---|
| 400 | `invalid_json` | body is not JSON |
| 401 | `unauthorized` | token missing or wrong |
| 404 | `not_found` | unknown route or event id |
| 405 | `method_not_allowed` | wrong method on a known route |
| 411 | `length_required` | POST without `Content-Length` |
| 413 | `payload_too_large` | body over `HONEYGUARD_MAX_BODY_BYTES` (16 KB) |
| 422 | `validation_error` | a field is missing, too long, of the wrong type, or an unknown field was sent |
| 500 | `internal_error` | unexpected server error (details are logged, not returned) |
| 503 | `not_ready` | `/ready` only: database unusable or genesis block missing |

## System

| Method and path | Result |
|---|---|
| `GET /` | `{"message", "status", "dashboard": "/ui/", "docs": "/docs"}` |
| `GET /health` | `{"status": "healthy"}`: the process is up |
| `GET /ready` | `{"status": "ready", "schema_version": "2"}` or 503 |
| `GET /ui/` | the dashboard |

## Events

### `POST /attacks`: submit one event (device)

| Field | Type | Rules |
|---|---|---|
| `node_id` | string | required, 1-100, `[A-Za-z0-9._:-]` |
| `source_ip` | string | required, IPv4 or IPv6 |
| `protocol` | string | required, 1-20, `[A-Za-z0-9_-]`, stored upper-case |
| `service` | string | required, 1-50, `[A-Za-z0-9_-]`, stored lower-case |
| `endpoint` | string | optional, up to 255, no NUL |
| `method` | string | optional, up to 20, `[A-Za-z0-9_-]` |
| `payload` | string | optional, up to 4096, no NUL |
| `event_id` | string | optional, 1-64, `[A-Za-z0-9._:-]`: device's own id for de-duplication |

Unknown fields are rejected.

```http
POST /attacks
X-Device-Token: dev-token
Content-Type: application/json

{"node_id": "HONEYGUARD-ESP32-01", "event_id": "3735928559-17",
 "source_ip": "192.168.1.50", "protocol": "MQTT", "service": "mqtt",
 "endpoint": "mqtt/connect", "method": "CONNECT",
 "payload": "result=accepted&level=4&clean=1&keepalive=60&client_id=sensor-7&username=admin&password_len=5"}
```

`201 Created`:

```json
{
  "id": 1,
  "event_uid": "fdc97f46-0da2-4652-951c-6a11d3134fc0",
  "node_id": "HONEYGUARD-ESP32-01",
  "source_ip": "192.168.1.50",
  "protocol": "MQTT",
  "service": "mqtt",
  "endpoint": "mqtt/connect",
  "method": "CONNECT",
  "payload": "result=accepted&level=4&clean=1&keepalive=60&client_id=sensor-7&username=admin&password_len=5",
  "client_event_id": "3735928559-17",
  "received_at": "2026-11-17T17:18:32.886435Z",
  "timestamp": "2026-11-17T17:18:32.886435Z",
  "attack_type": "credential_attempt",
  "risk_score": 60,
  "severity": "medium",
  "rule_ids": ["HG-CRED-001"],
  "reasons": ["credentials were submitted to the decoy service"],
  "block_hash": "c2c06b88b75c8d7d3ca8438c859d0a2ab5384b0d6a26023f7f7c93cd856cd783",
  "duplicate": false
}
```

Sending the same `node_id` + `event_id` again returns `200` with the stored
event and `"duplicate": true`; nothing new is stored or chained. This is what
makes the firmware's retries safe. `timestamp` repeats `received_at` for
clients of the previous API.

### `GET /attacks`: list events, newest first (admin)

Query parameters, all optional:

| Parameter | Meaning |
|---|---|
| `skip` (default 0), `limit` (default 50, max 500) | paging |
| `protocol` | `HTTP`, `TELNET`, `MQTT` (case-insensitive) |
| `service`, `attack_type`, `source_ip` | exact match |
| `severity` | `low`, `medium`, `high`, `critical` |
| `min_risk` | 0-100 |
| `since`, `until` | ISO 8601 date-time; `Z` or offset; no zone means UTC |
| `q` | substring of payload, endpoint or source IP (up to 100 chars) |

Response: `{"items": [event, ...], "total": <matching>, "skip": 0, "limit": 50}`.

### `GET /attacks/{id}`: one event with its block (admin)

The event plus `"block": {block row}` and
`"integrity": {"valid": true, "detail": "event matches the content committed in its block"}`.

## Nodes

### `POST /nodes/heartbeat` (device)

```json
{"node_id": "HONEYGUARD-ESP32-01", "uptime_s": 3600, "ip": "192.168.1.77",
 "services": "http,telnet,mqtt", "dropped_events": 0, "firmware": "2.0.0"}
```

Heartbeats are status, not evidence: they are not part of the hash chain.

### `GET /nodes` (admin)

The node list from `/dashboard/status`.

## Hash chain

### `GET /blockchain/verify` (admin)

```json
{
  "valid": true,
  "message": "Hash chain integrity verified",
  "total_blocks": 2,
  "total_events": 1,
  "head": {"block_index": 1, "block_hash": "c2c06b88..."},
  "checkpoints_checked": 0,
  "checkpoints_signed": false,
  "external_anchor_file": false,
  "failures": [],
  "failures_truncated": false,
  "canonicalization": "HG-CANON-1",
  "hash_algorithm": "SHA-256",
  "checked_at": "2026-11-17T17:18:32.896758Z"
}
```

After the payload of event 1 was edited directly in the database:

```json
"valid": false,
"message": "Hash chain integrity check failed",
"failures": [{"code": "EVENT_CONTENT_MISMATCH",
              "message": "stored event differs from the content committed in its block",
              "block_index": 1, "event_id": 1}]
```

Failure codes are listed in ARCHITECTURE.md, section 5. At most 100 failures
are returned (`failures_truncated` says if more were found). The same check
runs offline with `python -m scripts.verify_chain --db honeyguard.db`.

### `GET /blockchain/blocks?skip=&limit=` (admin)

`{"items": [{"block_index", "event_id", "event_hash", "previous_hash", "created_at", "block_hash"}, ...], "total", "skip", "limit"}`, oldest first.

### `GET /blockchain/checkpoints` (admin)

The 200 most recent checkpoints: `{"id", "block_index", "block_hash", "created_at", "signature"}`.

### `POST /blockchain/checkpoint` (admin)

Records the current head now. `201` with the checkpoint.

## Dashboard and detection (admin)

| Path | Response |
|---|---|
| `/dashboard/stats` | `{"total_attacks", "high_risk_attacks", "average_risk_score", "blockchain_valid", "integrity_failures", "total_blocks", "last_event_at"}` |
| `/dashboard/status` | `{"backend": {"status", "uptime_s"}, "nodes": [...], "services": [{"protocol", "reported_enabled", "events", "last_event_at"}], "node_online_window_s": 180}` |
| `/dashboard/protocols` | `[{"protocol", "count"}]` |
| `/dashboard/attack-types` | `[{"attack_type", "count"}]` |
| `/dashboard/severity-distribution` | `{"low", "medium", "high", "critical"}` |
| `/dashboard/risk-distribution` | `{"low", "medium", "high"}` (< 30, 30-69, >= 70) |
| `/dashboard/recent-attacks?limit=10` | `[event, ...]` |
| `/dashboard/attack-timeline?bucket=day\|hour` | `[{"date", "count"}]` |
| `/dashboard/top-sources?limit=10` | `[{"source_ip", "count", "max_risk", "last_seen"}]` |
| `/detection/rules` | rule list, thresholds and severity bands |

A node counts as online if its last heartbeat is under 180 s old. A service
is `reported_enabled` only when an online node's heartbeat lists it. The
backend cannot probe the ESP32's ports itself.

## Compatibility with the previous backend

The firmware's endpoint (`POST /attacks`) and the original field names are
unchanged; `event_id` is new and optional. The previous dashboard routes
(`/dashboard/stats`, `/protocols`, `/attack-types`, `/risk-distribution`,
`/recent-attacks`, `/attack-timeline`, `/blockchain/verify`,
`/blockchain/blocks`) still exist. Changes: `GET /attacks` and
`GET /blockchain/blocks` now return a page object (`items`, `total`, ...)
instead of a bare list, blocks carry `event_id` and `event_hash` instead of
`attack_id`, and `/blockchain/verify` adds `failures` and the other fields
above.
