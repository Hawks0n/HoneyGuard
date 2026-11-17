# HONEYGUARD

An ESP32 IoT honeypot with hash-chained, tamper-evident attack logging.

An ESP32-WROOM-32 exposes decoy **HTTP (80)**, **Telnet (23)** and **MQTT
(1883)** services. Every suspicious interaction is sent to a Python backend
that classifies it with explicit detection rules, stores it in SQLite, and
seals it into a SHA-256 hash chain that commits to the full content of every
event. A web dashboard shows the events and whether the chain is intact.

```text
ESP32 (HTTP / Telnet / MQTT) --POST /attacks--> backend --> SQLite + hash chain --> dashboard /ui/
```

The hash chain makes tampering *evident*, not impossible. Read
[docs/SECURITY_LIMITATIONS.md](docs/SECURITY_LIMITATIONS.md) before relying
on the records as evidence.

## Documentation

| Document | Contents |
|---|---|
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | Event flow, firmware services and limits, event formats, detection rules, hash-chain design |
| [docs/API.md](docs/API.md) | Every endpoint with real request and response examples, error codes |
| [docs/HARDWARE_GUIDE.md](docs/HARDWARE_GUIDE.md) | ESP-IDF setup, configuration, flashing, network and recovery tests, validation checklist |
| [docs/SECURITY_LIMITATIONS.md](docs/SECURITY_LIMITATIONS.md) | What the chain does not prove, detection limits, sensitive data, deployment precautions |
| [docs/REQUIREMENTS_AUDIT.md](docs/REQUIREMENTS_AUDIT.md) | What the handed-over project contained, what was missing, what was built |
| [docs/TEST_RESULTS.md](docs/TEST_RESULTS.md) | Commands, results and what was not run |

## Project layout

```text
backend/            FastAPI app (main.py), stdlib lite server, shared core
  core/             canonical form, hash chain, detection, storage, service
frontend/           dashboard (plain HTML/CSS/JS, served at /ui/)
esp32/firmware/     ESP-IDF project
  main/             honeyguard_main.c, telnet_honeypot.c, mqtt_honeypot.c, ...
  host_test/        PC build harness for the firmware's portable modules
scripts/            backup, offline verification, legacy import, demo seed
tests/              pytest suite: backend, chain, API, dashboard, firmware, end-to-end
docs/
```

## Quick start: backend and dashboard

Requires Python 3.10+.

```powershell
python -m venv .venv
.venv\Scripts\activate              # Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt
copy .env.example .env              # then set the tokens (see below)
uvicorn backend.main:app --host 0.0.0.0 --port 8000
```

* Dashboard: <http://127.0.0.1:8000/ui/> (enter `HONEYGUARD_ADMIN_TOKEN`)
* API docs: <http://127.0.0.1:8000/docs>

No FastAPI available (offline lab PC)? The lite server serves the same API
and dashboard with only the standard library and pydantic:

```powershell
pip install pydantic
python -m backend.lite_server --host 0.0.0.0 --port 8000
```

Use `--host 0.0.0.0` so the ESP32 can reach the backend, and allow TCP 8000
through the PC's firewall (HARDWARE_GUIDE.md, section 3).

## Configuration

Backend settings come from environment variables or `.env`
(see [.env.example](.env.example)). The important ones:

| Variable | Purpose |
|---|---|
| `HONEYGUARD_DEVICE_TOKEN` | ESP32 must send this as `X-Device-Token` |
| `HONEYGUARD_ADMIN_TOKEN` | dashboard and read endpoints require `Authorization: Bearer` |
| `HONEYGUARD_CHECKPOINT_KEY` | HMAC key that signs chain checkpoints |
| `HONEYGUARD_CHECKPOINT_FILE` | append-only checkpoint copy; put it on separate storage |
| `HONEYGUARD_DB_PATH` | SQLite file (default `honeyguard.db`) |

Generate tokens with `python -c "import secrets; print(secrets.token_urlsafe(24))"`.

Firmware settings live in `esp32/firmware/main/wifi_config.h` (copy
`wifi_config.example.h`; the real file is git-ignored): Wi-Fi SSID and
password, backend IP and port, device token, and optional switches for each
service and for password capture.

## Firmware

```powershell
cd esp32\firmware
idf.py build
idf.py -p COM5 flash monitor
```

ESP-IDF 6.0.x. Full procedure, expected boot log and test traffic:
[docs/HARDWARE_GUIDE.md](docs/HARDWARE_GUIDE.md).

## Tests

```bash
pip install -r requirements-dev.txt
python -m playwright install chromium     # optional: dashboard tests
python -m pytest
```

| Part | Needs | Without it |
|---|---|---|
| backend, chain, detection, API (lite server) | Python | always run |
| API against FastAPI | `fastapi`, `uvicorn` | skipped |
| firmware host tests (Telnet, MQTT, reporter, HTTP detection) | `gcc` on Linux, macOS or WSL | skipped |
| dashboard and end-to-end browser steps | Playwright + Chromium or Chrome | skipped |

The firmware host tests compile the real Telnet, MQTT and reporter C code for
the PC with `-Werror` and AddressSanitizer/UBSan, and drive it over sockets.
They do not replace `idf.py build` or tests on the board.

## Everyday operations

```bash
python -m scripts.verify_chain --db honeyguard.db          # offline integrity check
python -m scripts.backup_db --dest backups/honeyguard.db   # consistent copy while running
python -m scripts.seed_demo_data --url http://127.0.0.1:8000   # DEMO data, labelled DEMO-SEED
python -m scripts.migrate_legacy_db --source honeypot.db --dest honeyguard.db
```

The backend refuses to open a database from the previous version
(`honeypot.db`) and tells you to import it with the last command. The source
file is never modified.

## Troubleshooting

| Symptom | Likely cause |
|---|---|
| Serial log: `not delivered (attempt n/5, result -1)` | backend not running, wrong `HONEYGUARD_BACKEND_HOST`, backend started without `--host 0.0.0.0`, or firewall blocking 8000 |
| Serial log: `rejected by backend (HTTP 401)` | device token in `wifi_config.h` differs from `.env` |
| Serial log: `rejected by backend (HTTP 422)` | firmware and backend versions differ; rebuild both from this tree |
| Wi-Fi never connects | wrong SSID/password; 5 GHz-only network (ESP32 is 2.4 GHz only); network weaker than WPA2 while a password is set |
| `#error "Define HONEYGUARD_WIFI_SSID..."` at build | `main/wifi_config.h` is missing: copy the example |
| Dashboard asks for a token | `HONEYGUARD_ADMIN_TOKEN` is set: enter it |
| Dashboard: "Cannot reach the backend" | backend stopped; the page keeps the last data and retries |
| Backend exits: "database from the previous backend version" | import it with `scripts.migrate_legacy_db` |
| `/ready` returns 503 | database file unreadable or its genesis block was removed |
| Seal shows "Integrity check failed" | records were changed outside the backend; the findings list says which block and event. Restore from a backup to compare. |
