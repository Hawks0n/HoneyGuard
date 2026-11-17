"""Tamper-evidence tests. Each test edits the database file directly with
SQL, the way someone with access to the server would, and checks that
verification reports it."""
import json
import sqlite3

import pytest

from backend.config import Settings
from backend.core import chain
from backend.core.service import HoneyguardService
from backend.schemas import EventIn
from tests.conftest import make_event


def codes(svc):
    verdict = svc.verify()
    return verdict["valid"], sorted({f["code"] for f in verdict["failures"]})


@pytest.fixture
def chain3(svc, ingest):
    ingest(source_ip="203.0.113.1", payload="one")
    ingest(source_ip="203.0.113.2", protocol="TELNET", service="telnet",
           endpoint="telnet/login", method="LOGIN", payload="username=root")
    ingest(source_ip="203.0.113.3", protocol="MQTT", service="mqtt",
           endpoint="home/x", method="PUBLISH", payload="data=hi")
    assert codes(svc) == (True, [])
    return svc


def test_fresh_database_has_valid_genesis(svc):
    verdict = svc.verify()
    assert verdict["valid"] and verdict["total_blocks"] == 1
    assert verdict["head"]["block_index"] == 0
    blocks = svc.blocks(0, 10)["items"]
    assert blocks[0]["previous_hash"] == "0" * 64
    assert blocks[0]["event_hash"] == chain.GENESIS_EVENT_HASH


def test_blocks_link_and_reference_their_events(chain3):
    blocks = chain3.blocks(0, 10)["items"]
    assert [b["block_index"] for b in blocks] == [0, 1, 2, 3]
    for before, after in zip(blocks, blocks[1:]):
        assert after["previous_hash"] == before["block_hash"]
    for block in blocks[1:]:
        event = chain3.get_event(block["event_id"])
        assert event["block_hash"] == block["block_hash"]
        assert event["integrity"]["valid"] is True


@pytest.mark.parametrize("column,value", [
    ("payload", "rewritten"),
    ("source_ip", "10.0.0.99"),
    ("received_at", "2020-01-01T00:00:00.000000Z"),
    ("node_id", "OTHER-NODE"),
    ("protocol", "HTTP"),
    ("service", "other"),
    ("endpoint", "/changed"),
    ("method", "PUT"),
    ("attack_type", "unknown"),
    ("risk_score", 1),
    ("severity", "low"),
    ("rule_ids", "[]"),
    ("reasons", '["nothing to see"]'),
    ("event_uid", "00000000-0000-0000-0000-000000000000"),
    ("client_event_id", "forged"),
    ("payload", None),
    ("risk_score", 1.5),
])
def test_modifying_any_committed_field_is_detected(chain3, raw, column, value):
    raw(f"UPDATE events SET {column}=? WHERE id=2", (value,))
    valid, found = codes(chain3)
    assert not valid and found == ["EVENT_CONTENT_MISMATCH"]
    failure = chain3.verify()["failures"][0]
    assert failure["event_id"] == 2 and failure["block_index"] == 2
    assert chain3.get_event(2)["integrity"]["valid"] is False
    assert chain3.get_event(1)["integrity"]["valid"] is True
    assert chain3.stats()["blockchain_valid"] is False


def test_modifying_event_and_recomputing_only_its_event_hash_is_detected(
        chain3, raw):
    raw("UPDATE events SET payload='rewritten' WHERE id=2")
    conn = sqlite3.connect(chain3.settings.db_path)
    conn.row_factory = sqlite3.Row
    forged = chain.event_hash(conn.execute("SELECT * FROM events WHERE id=2").fetchone())
    conn.close()
    raw("UPDATE chain_blocks SET event_hash=? WHERE block_index=2", (forged,))
    assert codes(chain3) == (False, ["BLOCK_HASH_MISMATCH"])


def test_event_block_reference_change_is_detected(chain3, raw):
    raw("UPDATE events SET block_hash=? WHERE id=1", ("f" * 64,))
    assert codes(chain3) == (False, ["EVENT_BLOCK_REF_MISMATCH"])


def test_deleted_event_is_detected(chain3, raw):
    raw("DELETE FROM events WHERE id=2")
    valid, found = codes(chain3)
    assert not valid and found == ["EVENT_MISSING"]


def test_deleted_block_is_detected(chain3, raw):
    raw("DELETE FROM chain_blocks WHERE block_index=2")
    valid, found = codes(chain3)
    assert not valid
    assert {"BLOCK_INDEX_GAP", "PREVIOUS_HASH_MISMATCH", "ORPHAN_EVENT"} <= set(found)


def test_deleted_event_and_block_with_renumbering_is_detected(chain3, raw):
    raw("DELETE FROM events WHERE id=2")
    raw("DELETE FROM chain_blocks WHERE block_index=2")
    raw("UPDATE chain_blocks SET block_index=2 WHERE block_index=3")
    valid, found = codes(chain3)
    assert not valid
    assert "BLOCK_HASH_MISMATCH" in found and "PREVIOUS_HASH_MISMATCH" in found


def test_deleting_the_newest_event_and_block_is_detected(chain3, raw):
    raw("DELETE FROM events WHERE id=3")
    raw("DELETE FROM chain_blocks WHERE block_index=3")
    assert codes(chain3) == (False, ["TAIL_TRUNCATED"])


def test_inserted_event_without_block_is_detected(chain3, raw):
    raw("INSERT INTO events (event_uid,node_id,source_ip,protocol,service,"
        "received_at,attack_type,risk_score,severity,rule_ids,reasons) VALUES "
        "('x','N','1.2.3.4','HTTP','http','2026-01-01T00:00:00.000000Z',"
        "'unknown',10,'low','[]','[]')")
    assert codes(chain3) == (False, ["ORPHAN_EVENT"])


def test_inserted_block_is_detected(chain3, raw):
    raw("INSERT INTO chain_blocks VALUES (4, 2, ?, ?, "
        "'2026-01-01T00:00:00.000000Z', ?)", ("a" * 64, "b" * 64, "c" * 64))
    valid, found = codes(chain3)
    assert not valid
    assert {"BLOCK_HASH_MISMATCH", "PREVIOUS_HASH_MISMATCH",
            "DUPLICATE_EVENT_REFERENCE", "EVENT_ORDER"} <= set(found)


def test_reordered_blocks_are_detected(chain3, raw):
    raw("UPDATE chain_blocks SET block_index=99 WHERE block_index=1")
    raw("UPDATE chain_blocks SET block_index=1 WHERE block_index=2")
    raw("UPDATE chain_blocks SET block_index=2 WHERE block_index=99")
    valid, found = codes(chain3)
    assert not valid
    assert "BLOCK_HASH_MISMATCH" in found and "EVENT_ORDER" in found


@pytest.mark.parametrize("column,value", [
    ("block_hash", "d" * 64),
    ("previous_hash", "d" * 64),
    ("event_hash", "d" * 64),
    ("created_at", "2020-01-01T00:00:00.000000Z"),
    ("event_id", 3),
])
def test_altered_block_fields_are_detected(chain3, raw, column, value):
    raw(f"UPDATE chain_blocks SET {column}=? WHERE block_index=2", (value,))
    valid, found = codes(chain3)
    assert not valid and found


def test_genesis_tampering_and_removal(chain3, raw):
    raw("UPDATE chain_blocks SET previous_hash=? WHERE block_index=0", ("1" * 64,))
    valid, found = codes(chain3)
    assert not valid and "GENESIS_INVALID" in found
    raw("DELETE FROM chain_blocks")
    valid, found = codes(chain3)
    assert not valid and "GENESIS_MISSING" in found


def test_missing_genesis_is_not_silently_recreated_and_blocks_ingest(
        chain3, raw, settings):
    raw("DELETE FROM chain_blocks")
    reopened = HoneyguardService(settings)              # backend restart
    assert reopened.blocks(0, 10)["total"] == 0
    with pytest.raises(RuntimeError):
        reopened.ingest(EventIn(**make_event()))
    with reopened.store.read() as conn:                 # nothing half-written
        assert conn.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 3


def full_rewrite(db_path):
    """Attacker with full DB access: change an event, then recompute every
    hash so the chain is internally consistent again."""
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    conn.execute("UPDATE events SET payload='rewritten' WHERE id=1")
    previous = None
    for block in conn.execute(
            "SELECT * FROM chain_blocks ORDER BY block_index").fetchall():
        if block["block_index"] == 0:
            previous = block["block_hash"]
            continue
        row = conn.execute("SELECT * FROM events WHERE id=?",
                           (block["event_id"],)).fetchone()
        e_hash = chain.event_hash(row)
        b_hash = chain.block_hash(block["block_index"], block["event_id"],
                                  e_hash, previous, block["created_at"])
        conn.execute("UPDATE chain_blocks SET event_hash=?, previous_hash=?, "
                     "block_hash=? WHERE block_index=?",
                     (e_hash, previous, b_hash, block["block_index"]))
        conn.execute("UPDATE events SET block_hash=? WHERE id=?",
                     (b_hash, block["event_id"]))
        previous = b_hash
    conn.commit()
    conn.close()


def test_full_rewrite_without_checkpoint_is_not_detected(chain3):
    """Documents the limit of a hash chain held in a single database."""
    full_rewrite(chain3.settings.db_path)
    assert codes(chain3) == (True, [])


def test_full_rewrite_is_detected_by_signed_checkpoint(tmp_path):
    settings = Settings(db_path=str(tmp_path / "cp.db"), checkpoint_every=0,
                        checkpoint_key="lab-secret")
    svc = HoneyguardService(settings)
    for i in range(3):
        svc.ingest(EventIn(**make_event(payload=f"e{i}")))
    checkpoint = svc.create_checkpoint()
    assert checkpoint["block_index"] == 3 and len(checkpoint["signature"]) == 64
    assert svc.verify()["valid"] and svc.verify()["checkpoints_checked"] == 1

    full_rewrite(settings.db_path)
    assert codes(svc) == (False, ["CHECKPOINT_MISMATCH"])


def test_forged_or_unsigned_checkpoint_is_rejected_when_key_is_set(tmp_path):
    settings = Settings(db_path=str(tmp_path / "cp.db"), checkpoint_every=0,
                        checkpoint_key="lab-secret")
    svc = HoneyguardService(settings)
    svc.ingest(EventIn(**make_event()))
    svc.create_checkpoint()
    full_rewrite(settings.db_path)
    conn = sqlite3.connect(settings.db_path)
    head = conn.execute("SELECT block_hash FROM chain_blocks WHERE block_index=1").fetchone()[0]
    conn.execute("UPDATE checkpoints SET block_hash=?", (head,))   # no key => stale signature
    conn.commit()
    conn.close()
    assert codes(svc) == (False, ["CHECKPOINT_SIGNATURE_INVALID"])


def test_external_anchor_file_detects_rewrite_and_truncation(tmp_path):
    anchors = tmp_path / "offsite" / "anchors.jsonl"
    anchors.parent.mkdir()
    settings = Settings(db_path=str(tmp_path / "a.db"), checkpoint_every=2,
                        checkpoint_file=str(anchors))
    svc = HoneyguardService(settings)
    for i in range(4):
        svc.ingest(EventIn(**make_event(payload=f"e{i}")))
    lines = [json.loads(line) for line in anchors.read_text().splitlines()]
    assert [line["block_index"] for line in lines] == [2, 4]     # automatic
    assert svc.verify()["valid"]

    # Attacker rewrites the database and wipes the in-database checkpoints,
    # but cannot reach the anchor file.
    full_rewrite(settings.db_path)
    conn = sqlite3.connect(settings.db_path)
    conn.execute("DELETE FROM checkpoints")
    conn.commit()
    conn.close()
    assert codes(svc) == (False, ["CHECKPOINT_MISMATCH"])

    conn = sqlite3.connect(settings.db_path)
    conn.execute("DELETE FROM events WHERE id>=3")
    conn.execute("DELETE FROM chain_blocks WHERE block_index>=3")
    conn.execute("UPDATE sqlite_sequence SET seq=2 WHERE name='events'")
    conn.commit()
    conn.close()
    assert "CHECKPOINT_BEYOND_CHAIN" in codes(svc)[1]


def test_failure_list_is_capped(svc, ingest, raw):
    for i in range(130):
        ingest(payload=f"e{i}")
    raw("UPDATE events SET payload='x'")
    verdict = svc.verify()
    assert len(verdict["failures"]) == 100 and verdict["failures_truncated"]
