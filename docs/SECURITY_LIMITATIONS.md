# HONEYGUARD security limitations and precautions

Read this before deploying the board or presenting its records as evidence.

## 1. What the hash chain proves, and what it does not

HONEYGUARD stores events in **one SQLite file** and links them with SHA-256
hashes. This is blockchain-inspired, hash-chained, tamper-evident logging. It
is **not** a decentralised blockchain: there is a single copy, kept by a
single party, with no consensus between independent participants, and
nothing is published anywhere else unless you configure the checkpoint file.

It detects:

* any change to any stored field of any event (source IP, payload, endpoint,
  method, timestamps, classification, rule ids, ...);
* any change to a block, and broken links between blocks;
* deleted, inserted, duplicated or reordered events or blocks;
* deletion of the newest events (via SQLite's id counter);
* with checkpoints: a chain rewritten or cut after the checkpoint was taken.

It does **not** detect:

* **A complete rewrite.** Someone who can write the database can change
  records and recompute every hash. The chain alone cannot tell
  (`test_full_rewrite_without_checkpoint_is_not_detected` demonstrates this).
  Countermeasures, in increasing strength:
  1. `HONEYGUARD_CHECKPOINT_KEY`: checkpoints are HMAC-signed, so a rewrite is
     detected unless the attacker also has the key. Do not keep the key in a
     file on the backend PC if you can avoid it.
  2. `HONEYGUARD_CHECKPOINT_FILE` on **separate storage** (USB stick, another
     machine's share): the attacker must also alter that file.
  3. Copy chain heads somewhere you don't control alone: print
     `GET /blockchain/checkpoints`, email the head hash to a supervisor, or
     commit it to a repository. HONEYGUARD does not do this automatically.
* **Lies before storage.** The chain protects records from the moment they
  are stored. A compromised ESP32, or anyone holding the device token, can
  submit false events; they will be chained like real ones.
* **Events that were never stored**: dropped by the ESP32's rate limit or
  full queue, lost while the backend was down, or never sent.
* **Wrong clocks.** `received_at` is the backend PC's clock. If that clock is
  wrong, every timestamp is wrong, consistently.
* **Rollback of the whole file** to an older backup, unless a checkpoint
  newer than the backup exists elsewhere.
* **Migrated legacy records.** `scripts/migrate_legacy_db.py` chains them at
  import time; the previous backend's chain did not cover event content, so
  nothing shows whether they were altered before the import.

## 2. What the honeypot can and cannot see

* Detection is a fixed set of patterns and thresholds
  (ARCHITECTURE.md section 4). It is not machine learning and does not
  claim to recognise every attack. An `unknown` event is one that matched no
  rule, not one shown to be harmless. Encodings other than percent and
  `\xNN` (for example base64, or SQL comments inside keywords) are not
  decoded.
* The ESP32 reports HTTP requests only when they look suspicious, unless
  `HONEYGUARD_HTTP_REPORT_ALL=1`. Benign-looking reconnaissance (for example
  `GET /`) is answered but not recorded.
* Input is truncated: HTTP body 512 bytes, Telnet lines 128 bytes, MQTT
  packets 1024 bytes, payload samples 96 bytes (configurable). Long attacks
  are recorded in part.
* Rate limits (30 events per service per minute, 10 per Telnet session, 8+1
  per MQTT session) mean a flood is recorded in part. Drops are counted and
  sent in heartbeats.
* MQTT: version 3.1 and 3.1.1 only; MQTT 5 is refused. The decoy does not
  deliver messages, keep sessions or retained messages, so a careful client
  can tell it is not a real broker. Behaviour has been tested with raw
  protocol tests, not certified against the MQTT specification.
* Telnet: a fixed prompt that answers `not found` to everything. An
  attacker will quickly see it is a decoy. That is a deliberate safety
  trade-off: there is no emulated shell to escape from.
* Source addresses are whatever the TCP connection shows. Behind NAT, all
  clients share one address.

## 3. Sensitive data

The records are attacker telemetry, but they can still contain personal data:
real passwords that people reuse, IP addresses, MQTT messages.

* **Passwords are not stored by default.** Telnet and MQTT report only the
  password's length; HTTP replaces ordinary-looking password values with `*`
  (values that look like attack strings, with quotes or shell punctuation,
  are kept because the backend needs them to classify the request).
* `HONEYGUARD_CAPTURE_PASSWORDS=1` stores submitted passwords in clear. Use it
  only on an isolated lab network, only if your demonstration needs it,
  and treat the database as sensitive. Note that the hash chain makes stored
  records hard to edit, so removing a captured password later breaks
  verification for that event by design.
* MQTT message bodies are sampled to 96 bytes.
* Usernames, client ids, topics and HTTP query strings are stored as sent.
* The database, backups and checkpoint file should be stored with the same
  care as any log containing credentials.

## 4. Backend and dashboard

* Set `HONEYGUARD_DEVICE_TOKEN` and `HONEYGUARD_ADMIN_TOKEN`. Without them,
  anyone who can reach port 8000 can submit fake events or read all records.
  The backend warns at startup when they are unset.
* The backend speaks **plain HTTP**. Tokens and records cross the lab network
  unencrypted. Keep it on an isolated network, or put it behind a TLS reverse
  proxy. The ESP32 client would then need an HTTPS URL and a CA certificate,
  which this firmware does not configure.
* The device token is compiled into the firmware. Anyone with the board can
  read it from flash (flash encryption is not enabled).
* There is no rate limiting on the backend itself, beyond the 16 KB body
  limit. A host on the lab network could fill the disk with submissions if it
  has the device token.
* The dashboard token is kept in the browser tab's session storage and sent
  as a bearer token. There are no user accounts or roles.
* Verification reads the whole chain. It takes about 0.12 s for 5,000 events
  on a laptop and grows linearly; the dashboard runs it on each 15 s refresh.

## 5. Firmware

* There is no over-the-air update, secure boot or flash encryption. Physical
  access to the board means full access.
* The ESP32 has no trusted clock; events carry no device timestamp.
* The services are decoys and run no attacker input, but they run on the
  same chip as the Wi-Fi stack. A memory-safety bug in the parsers would
  matter. The portable parts (Telnet, MQTT, reporter, HTTP detection) are
  tested on a PC under AddressSanitizer and UndefinedBehaviorSanitizer; the
  ESP-IDF integration (`honeyguard_main.c`, `backend_client.c`) has only been
  syntax-checked against hand-written declarations, not compiled with ESP-IDF
  or run on a board (see TEST_RESULTS.md).
* Wi-Fi credentials are compiled in from `wifi_config.h`, which is
  git-ignored. Check before sharing a build or a zip.

## 6. Deployment precautions

1. Isolated network only. Do not port-forward 23, 80 or 1883 from the
   internet. An internet-facing honeypot will be found within minutes and may
   carry traffic you are not permitted to collect.
2. Tell the network owner what the device is.
3. Keep the backend PC off the honeypot's network segment where possible,
   reachable only on port 8000.
4. Set all three secrets in `.env` (device token, admin token, checkpoint
   key) and keep `.env` out of version control (it is git-ignored).
5. Configure a checkpoint file on separate storage before collecting
   anything you intend to present as evidence, and back up the database with
   `python -m scripts.backup_db --dest <file>` (a consistent copy, safe
   while the backend runs).
6. Do not run `scripts/seed_demo_data.py` against a database holding real
   captures. Its events are labelled `DEMO-SEED` and use documentation
   address ranges, but they are chained alongside real ones.
