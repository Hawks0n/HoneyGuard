"""Hash-chained, tamper-evident event log.

Each block commits to the complete canonical event record:

    event_hash = SHA-256(HG-CANON-1(event record))
    block_hash = SHA-256(HG-CANON-1({index, event_id, event_hash,
                                     previous_hash, created_at, canon}))

This is a local hash chain in one SQLite file. It makes modification
evident; it does not make it impossible. Someone who can rewrite the whole
database can also recompute every hash. Signed checkpoints, and above all a
checkpoint file kept on separate storage, are what expose such a rewrite.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os

from backend.core.canonical import CANON_VERSION, canonical_bytes, canonical_hash

GENESIS_PREVIOUS = "0" * 64
GENESIS_EVENT_HASH = hashlib.sha256(
    f"HONEYGUARD-GENESIS|{CANON_VERSION}".encode("ascii")).hexdigest()

# Columns of `events` that the event hash commits to (everything except the
# back-reference to the block, which cannot be part of its own input).
COMMITTED_FIELDS = (
    "id", "event_uid", "node_id", "source_ip", "protocol", "service",
    "endpoint", "method", "payload", "client_event_id", "received_at",
    "attack_type", "risk_score", "severity", "rule_ids", "reasons",
)

MAX_FAILURES = 100


def event_record(row) -> dict:
    """Canonical record for one `events` row (sqlite3.Row or dict)."""
    record = {name: row[name] for name in COMMITTED_FIELDS}
    for name in ("rule_ids", "reasons"):
        value = record[name]
        if isinstance(value, str):
            try:
                value = json.loads(value)
            except ValueError:
                value = {"unparseable": value}
        record[name] = value
    return record


def event_hash(row) -> str:
    try:
        return canonical_hash(event_record(row))
    except TypeError:
        # A tampered row can hold a value canonical form forbids (a float).
        return "uncanonical"


def block_hash(index: int, event_id: int, ev_hash: str, previous_hash: str,
               created_at: str) -> str:
    return canonical_hash({
        "canon": CANON_VERSION,
        "index": index,
        "event_id": event_id,
        "event_hash": ev_hash,
        "previous_hash": previous_hash,
        "created_at": created_at,
    })


def checkpoint_signature(key: str, index: int, b_hash: str,
                         created_at: str) -> str | None:
    if not key:
        return None
    message = canonical_bytes({
        "block_index": index, "block_hash": b_hash, "created_at": created_at})
    return hmac.new(key.encode("utf-8"), message, hashlib.sha256).hexdigest()


def read_anchor_file(path: str) -> list[dict]:
    """External checkpoint file: one JSON object per line."""
    anchors: list[dict] = []
    if not path or not os.path.exists(path):
        return anchors
    with open(path, "r", encoding="utf-8") as handle:
        for line_no, line in enumerate(handle, 1):
            line = line.strip()
            if not line:
                continue
            try:
                item = json.loads(line)
                anchors.append({
                    "block_index": int(item["block_index"]),
                    "block_hash": str(item["block_hash"]),
                    "created_at": str(item["created_at"]),
                    "signature": item.get("signature"),
                    "source": f"anchor file line {line_no}",
                })
            except (ValueError, KeyError, TypeError):
                anchors.append({"invalid": True,
                                "source": f"anchor file line {line_no}"})
    return anchors


def verify_chain(conn, checkpoint_key: str = "",
                 anchor_file: str = "") -> dict:
    """Check every block, every event, and every checkpoint.

    Returns {"valid": bool, "failures": [...], ...}. Each failure has a
    machine-readable code plus the block index / event id it concerns.
    """
    failures: list[dict] = []
    truncated = False

    def fail(code: str, message: str, block_index=None, event_id=None):
        nonlocal truncated
        if len(failures) >= MAX_FAILURES:
            truncated = True
            return
        failures.append({"code": code, "message": message,
                         "block_index": block_index, "event_id": event_id})

    blocks = conn.execute(
        "SELECT * FROM chain_blocks ORDER BY block_index").fetchall()
    events = {row["id"]: row for row in conn.execute("SELECT * FROM events")}

    referenced: set[int] = set()
    hash_at: dict[int, str] = {}
    previous = None
    last_event_id = 0

    if not blocks:
        fail("GENESIS_MISSING", "the chain has no blocks at all")

    for position, block in enumerate(blocks):
        index = block["block_index"]
        hash_at[index] = block["block_hash"]

        if position == 0:
            if (index != 0 or block["event_id"] != 0
                    or block["previous_hash"] != GENESIS_PREVIOUS
                    or block["event_hash"] != GENESIS_EVENT_HASH):
                fail("GENESIS_INVALID",
                     "first block is not the defined genesis block", index)
        else:
            expected_index = previous["block_index"] + 1
            if index != expected_index:
                fail("BLOCK_INDEX_GAP",
                     f"expected block {expected_index}, found {index}: "
                     f"{index - expected_index} block(s) missing", index)
            if block["previous_hash"] != previous["block_hash"]:
                fail("PREVIOUS_HASH_MISMATCH",
                     "block does not link to the block before it", index)

        recomputed = block_hash(index, block["event_id"], block["event_hash"],
                                block["previous_hash"], block["created_at"])
        if recomputed != block["block_hash"]:
            fail("BLOCK_HASH_MISMATCH",
                 "block contents do not match the stored block hash", index)

        if position > 0:
            event_id = block["event_id"]
            if event_id in referenced:
                fail("DUPLICATE_EVENT_REFERENCE",
                     "more than one block refers to this event", index, event_id)
            referenced.add(event_id)

            if event_id <= last_event_id:
                fail("EVENT_ORDER",
                     "event ids do not increase along the chain "
                     "(blocks reordered or inserted)", index, event_id)
            last_event_id = max(last_event_id, event_id)

            row = events.get(event_id)
            if row is None:
                fail("EVENT_MISSING",
                     "the event this block commits to has been deleted",
                     index, event_id)
            else:
                if event_hash(row) != block["event_hash"]:
                    fail("EVENT_CONTENT_MISMATCH",
                         "stored event differs from the content committed "
                         "in its block", index, event_id)
                if row["block_hash"] != block["block_hash"]:
                    fail("EVENT_BLOCK_REF_MISMATCH",
                         "event points to a different block hash",
                         index, event_id)

        previous = block

    for event_id in sorted(set(events) - referenced):
        fail("ORPHAN_EVENT", "event exists but no block commits to it",
             None, event_id)

    # AUTOINCREMENT remembers the highest id ever issued. If it is ahead of
    # the newest event, the most recent events (and their blocks) were removed.
    seq_row = conn.execute(
        "SELECT seq FROM sqlite_sequence WHERE name='events'").fetchone()
    issued = seq_row["seq"] if seq_row else 0
    newest = max(events) if events else 0
    if issued > newest:
        fail("TAIL_TRUNCATED",
             f"event ids up to {issued} were issued but the newest stored "
             f"event is {newest}: recent events were deleted")

    # Checkpoints: stored in the DB, and optionally in an external file.
    checkpoints = [dict(row, source=f"checkpoint {row['id']}") for row in
                   conn.execute("SELECT * FROM checkpoints ORDER BY id")]
    anchors = read_anchor_file(anchor_file)
    checked = 0
    for cp in checkpoints + anchors:
        source = cp["source"]
        if cp.get("invalid"):
            fail("CHECKPOINT_UNREADABLE", f"{source} could not be parsed")
            continue
        checked += 1
        index = cp["block_index"]
        if checkpoint_key:
            expected = checkpoint_signature(
                checkpoint_key, index, cp["block_hash"], cp["created_at"])
            if not cp.get("signature") or not hmac.compare_digest(
                    expected, str(cp["signature"])):
                fail("CHECKPOINT_SIGNATURE_INVALID",
                     f"{source} is unsigned or its signature does not verify",
                     index)
                continue
        if index not in hash_at:
            fail("CHECKPOINT_BEYOND_CHAIN",
                 f"{source} records block {index}, which no longer exists "
                 f"(chain truncated)", index)
        elif hash_at[index] != cp["block_hash"]:
            fail("CHECKPOINT_MISMATCH",
                 f"{source} recorded a different hash for block {index} "
                 f"(chain rewritten after the checkpoint)", index)

    head = blocks[-1] if blocks else None
    return {
        "valid": not failures,
        "total_blocks": len(blocks),
        "total_events": len(events),
        "head": ({"block_index": head["block_index"],
                  "block_hash": head["block_hash"]} if head else None),
        "checkpoints_checked": checked,
        "checkpoints_signed": bool(checkpoint_key),
        "external_anchor_file": bool(anchor_file),
        "failures": failures,
        "failures_truncated": truncated,
        "canonicalization": CANON_VERSION,
        "hash_algorithm": "SHA-256",
    }
