"""SQLite storage. One short-lived connection per operation, so it is safe
to call from any thread. Writers take the database write lock up front
(BEGIN IMMEDIATE), which makes "insert event + append block" atomic and
serialises concurrent submissions."""
from __future__ import annotations

import json
import sqlite3
import uuid
from contextlib import contextmanager

from backend.core import chain
from backend.core.canonical import utc_now_text

SCHEMA_VERSION = "2"

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS events (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    event_uid       TEXT NOT NULL UNIQUE,
    node_id         TEXT NOT NULL,
    source_ip       TEXT NOT NULL,
    protocol        TEXT NOT NULL,
    service         TEXT NOT NULL,
    endpoint        TEXT,
    method          TEXT,
    payload         TEXT,
    client_event_id TEXT,
    received_at     TEXT NOT NULL,
    attack_type     TEXT NOT NULL,
    risk_score      INTEGER NOT NULL,
    severity        TEXT NOT NULL,
    rule_ids        TEXT NOT NULL,
    reasons         TEXT NOT NULL,
    block_hash      TEXT
);
CREATE UNIQUE INDEX IF NOT EXISTS ux_events_client
    ON events(node_id, client_event_id) WHERE client_event_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS ix_events_received ON events(received_at);
CREATE INDEX IF NOT EXISTS ix_events_source ON events(source_ip, received_at);
CREATE INDEX IF NOT EXISTS ix_events_protocol ON events(protocol);
CREATE INDEX IF NOT EXISTS ix_events_type ON events(attack_type);
CREATE TABLE IF NOT EXISTS chain_blocks (
    block_index   INTEGER PRIMARY KEY,
    event_id      INTEGER NOT NULL,
    event_hash    TEXT NOT NULL,
    previous_hash TEXT NOT NULL,
    created_at    TEXT NOT NULL,
    block_hash    TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS nodes (
    node_id        TEXT PRIMARY KEY,
    last_seen      TEXT NOT NULL,
    ip             TEXT,
    uptime_s       INTEGER,
    services       TEXT,
    dropped_events INTEGER,
    firmware       TEXT
);
CREATE TABLE IF NOT EXISTS checkpoints (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    block_index INTEGER NOT NULL,
    block_hash  TEXT NOT NULL,
    created_at  TEXT NOT NULL,
    signature   TEXT
);
"""


class LegacyDatabaseError(RuntimeError):
    pass


class Store:
    def __init__(self, db_path: str):
        self.db_path = str(db_path)
        self._initialize()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=20, isolation_level=None)
        conn.row_factory = sqlite3.Row
        return conn

    @contextmanager
    def read(self):
        conn = self._connect()
        try:
            yield conn
        finally:
            conn.close()

    @contextmanager
    def write(self):
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            yield conn
            conn.execute("COMMIT")
        except BaseException:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()

    def _initialize(self) -> None:
        with self.read() as conn:
            tables = {r["name"] for r in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table'")}
        if "attacks" in tables and "meta" not in tables:
            raise LegacyDatabaseError(
                f"{self.db_path} is a database from the previous backend "
                f"version. It has not been changed. Import it into a new "
                f"database with: python -m scripts.migrate_legacy_db "
                f"--source {self.db_path} --dest honeyguard.db")

        with self.write() as conn:
            for statement in SCHEMA.split(";"):
                if statement.strip():
                    conn.execute(statement)
            row = conn.execute(
                "SELECT value FROM meta WHERE key='schema_version'").fetchone()
            if row is None:
                # Brand-new database: record the version and seal genesis.
                # An initialised database is never given a second genesis;
                # a missing one is reported by verification instead.
                now = utc_now_text()
                conn.execute("INSERT INTO meta VALUES ('schema_version', ?)",
                             (SCHEMA_VERSION,))
                conn.execute("INSERT INTO meta VALUES ('created_at', ?)", (now,))
                conn.execute(
                    "INSERT INTO chain_blocks VALUES (0, 0, ?, ?, ?, ?)",
                    (chain.GENESIS_EVENT_HASH, chain.GENESIS_PREVIOUS, now,
                     chain.block_hash(0, 0, chain.GENESIS_EVENT_HASH,
                                      chain.GENESIS_PREVIOUS, now)))
            elif row["value"] != SCHEMA_VERSION:
                raise RuntimeError(
                    f"database schema {row['value']} is not supported "
                    f"(expected {SCHEMA_VERSION})")

    # ------------------------------------------------------------ writing

    def find_duplicate(self, conn, node_id: str, client_event_id: str | None):
        if not client_event_id:
            return None
        return conn.execute(
            "SELECT * FROM events WHERE node_id=? AND client_event_id=?",
            (node_id, client_event_id)).fetchone()

    def recent_counts(self, conn, source_ip: str, now_text: str, settings):
        """Counts for the correlation rules, from the same source IP."""
        from backend.core.canonical import format_timestamp, parse_timestamp
        from backend.core.detection import History
        from datetime import timedelta

        now = parse_timestamp(now_text)

        def since(seconds: int) -> str:
            return format_timestamp(now - timedelta(seconds=seconds))

        def count(extra: str, window: int) -> int:
            return conn.execute(
                "SELECT COUNT(*) FROM events WHERE source_ip=? AND "
                "received_at>=? " + extra, (source_ip, since(window))
            ).fetchone()[0]

        return History(
            credential_events=count(
                "AND rule_ids LIKE '%HG-CRED-001%'", settings.brute_window_s),
            events=count("", settings.rate_window_s),
            violations=count(
                "AND rule_ids LIKE '%HG-PROTO-001%'", settings.violation_window_s),
        )

    def append_event(self, conn, fields: dict) -> sqlite3.Row:
        """Insert one event and its block. Must run inside write()."""
        cursor = conn.execute(
            "INSERT INTO events (event_uid, node_id, source_ip, protocol, "
            "service, endpoint, method, payload, client_event_id, received_at, "
            "attack_type, risk_score, severity, rule_ids, reasons) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (fields.get("event_uid") or str(uuid.uuid4()),
             fields["node_id"], fields["source_ip"], fields["protocol"],
             fields["service"], fields.get("endpoint"), fields.get("method"),
             fields.get("payload"), fields.get("client_event_id"),
             fields["received_at"], fields["attack_type"],
             int(fields["risk_score"]), fields["severity"],
             json.dumps(fields["rule_ids"]), json.dumps(fields["reasons"])))
        event_id = cursor.lastrowid
        row = conn.execute(
            "SELECT * FROM events WHERE id=?", (event_id,)).fetchone()

        head = conn.execute(
            "SELECT * FROM chain_blocks ORDER BY block_index DESC LIMIT 1"
        ).fetchone()
        if head is None:
            raise RuntimeError(
                "hash chain has no genesis block; refusing to append")

        index = head["block_index"] + 1
        created_at = utc_now_text()
        ev_hash = chain.event_hash(row)
        b_hash = chain.block_hash(
            index, event_id, ev_hash, head["block_hash"], created_at)
        conn.execute("INSERT INTO chain_blocks VALUES (?,?,?,?,?,?)",
                     (index, event_id, ev_hash, head["block_hash"],
                      created_at, b_hash))
        conn.execute("UPDATE events SET block_hash=? WHERE id=?",
                     (b_hash, event_id))
        return conn.execute(
            "SELECT * FROM events WHERE id=?", (event_id,)).fetchone()

    def add_checkpoint(self, conn, key: str, anchor_file: str = "") -> dict:
        head = conn.execute(
            "SELECT * FROM chain_blocks ORDER BY block_index DESC LIMIT 1"
        ).fetchone()
        if head is None:
            raise RuntimeError("hash chain has no blocks to checkpoint")
        created_at = utc_now_text()
        signature = chain.checkpoint_signature(
            key, head["block_index"], head["block_hash"], created_at)
        cursor = conn.execute(
            "INSERT INTO checkpoints (block_index, block_hash, created_at, "
            "signature) VALUES (?,?,?,?)",
            (head["block_index"], head["block_hash"], created_at, signature))
        record = {"id": cursor.lastrowid, "block_index": head["block_index"],
                  "block_hash": head["block_hash"], "created_at": created_at,
                  "signature": signature}
        if anchor_file:
            with open(anchor_file, "a", encoding="utf-8") as handle:
                handle.write(json.dumps(record, sort_keys=True) + "\n")
        return record


def event_to_dict(row) -> dict:
    data = dict(row)
    for name in ("rule_ids", "reasons"):
        try:
            data[name] = json.loads(data[name])
        except (ValueError, TypeError):
            data[name] = []
    return data
