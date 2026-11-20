import sqlite3
import threading

import pytest

from backend.config import Settings, load_settings
from backend.core.service import HoneyguardService
from backend.core.store import LegacyDatabaseError
from backend.schemas import EventIn, EventQuery
from scripts.backup_db import backup
from scripts.migrate_legacy_db import migrate
from tests.conftest import make_event


def test_events_and_chain_survive_restart(settings):
    first = HoneyguardService(settings)
    ids = [first.ingest(EventIn(**make_event(payload=f"p{i}")))[1]["id"]
           for i in range(5)]
    head = first.verify()["head"]

    second = HoneyguardService(settings)                 # new process, same file
    assert second.verify()["valid"] and second.verify()["head"] == head
    listed = second.list_events(EventQuery())["items"]
    assert [e["id"] for e in listed] == ids[::-1]
    status, body = second.ingest(EventIn(**make_event(payload="after")))
    assert status == 201 and body["id"] == 6
    assert second.verify()["total_blocks"] == 7 and second.verify()["valid"]


def test_concurrent_submissions_produce_one_consistent_chain(settings):
    svc = HoneyguardService(settings)
    errors, per_thread, threads = [], 25, 8

    def worker(n):
        try:
            for i in range(per_thread):
                status, _ = svc.ingest(EventIn(**make_event(
                    source_ip=f"203.0.113.{n + 1}", payload=f"t{n}-{i}",
                    event_id=f"t{n}-{i}")))
                assert status == 201
        except Exception as exc:                         # noqa: BLE001
            errors.append(exc)

    pool = [threading.Thread(target=worker, args=(n,)) for n in range(threads)]
    for t in pool:
        t.start()
    for t in pool:
        t.join()

    assert errors == []
    verdict = svc.verify()
    assert verdict["valid"], verdict["failures"][:3]
    assert verdict["total_events"] == 200 and verdict["total_blocks"] == 201
    blocks = svc.blocks(0, 500)["items"]
    assert [b["block_index"] for b in blocks] == list(range(201))
    assert len({b["event_id"] for b in blocks[1:]}) == 200


def test_duplicate_event_id_is_stored_once(svc):
    event = EventIn(**make_event(event_id="boot1-42", payload="x"))
    status1, first = svc.ingest(event)
    status2, second = svc.ingest(event)
    assert (status1, status2) == (201, 200)
    assert second["id"] == first["id"] and second["duplicate"] is True
    assert svc.verify()["total_events"] == 1
    # same id from a different node is a different event
    other = EventIn(**make_event(event_id="boot1-42", node_id="NODE-2"))
    assert svc.ingest(other)[0] == 201
    # events without an id are never deduplicated
    assert svc.ingest(EventIn(**make_event()))[0] == 201
    assert svc.ingest(EventIn(**make_event()))[0] == 201
    assert svc.verify()["valid"]


def test_failed_block_append_rolls_back_the_event(svc, monkeypatch):
    from backend.core import chain
    svc.ingest(EventIn(**make_event()))

    def boom(*args, **kwargs):
        raise RuntimeError("disk full")

    monkeypatch.setattr(chain, "block_hash", boom)
    with pytest.raises(RuntimeError):
        svc.ingest(EventIn(**make_event(payload="lost")))
    monkeypatch.undo()
    verdict = svc.verify()
    assert verdict["valid"] and verdict["total_events"] == 1     # no orphan
    assert svc.ingest(EventIn(**make_event()))[1]["id"] == 2


def test_correlation_uses_stored_history_per_source(svc):
    login = dict(protocol="TELNET", service="telnet", endpoint="telnet/login",
                 method="LOGIN", payload="username=root&password_len=4")
    types = [svc.ingest(EventIn(**make_event(**login)))[1]["attack_type"]
             for _ in range(6)]
    assert types == ["credential_attempt"] * 4 + ["brute_force_attempt"] * 2
    other = svc.ingest(EventIn(**make_event(source_ip="203.0.113.77", **login)))[1]
    assert other["attack_type"] == "credential_attempt"


def test_backup_and_restore_round_trip(svc, settings, tmp_path, raw):
    for i in range(3):
        svc.ingest(EventIn(**make_event(payload=f"p{i}")))
    copy = str(tmp_path / "backup.db")
    backup(settings.db_path, copy)

    raw("UPDATE events SET payload='tampered' WHERE id=2")
    assert svc.verify()["valid"] is False

    import shutil
    shutil.copyfile(copy, settings.db_path)              # restore
    assert svc.verify()["valid"] is True
    assert svc.get_event(2)["payload"] == "p1"


def legacy_db(path):
    conn = sqlite3.connect(path)
    conn.executescript("""
        CREATE TABLE attacks (id INTEGER PRIMARY KEY, node_id VARCHAR(100),
            source_ip VARCHAR(45), protocol VARCHAR(20), service VARCHAR(50),
            endpoint VARCHAR(255), method VARCHAR(20), payload TEXT,
            attack_type VARCHAR(100), risk_score INTEGER, timestamp DATETIME,
            block_hash VARCHAR(64));
        CREATE TABLE blocks (id INTEGER PRIMARY KEY, block_index INTEGER,
            attack_id INTEGER, previous_hash VARCHAR(64), block_hash VARCHAR(64),
            timestamp DATETIME);
        INSERT INTO attacks VALUES (11,'HONEYGUARD-ESP32-01','10.226.27.50',
            'HTTP','http','/admin','GET',NULL,'suspicious_login_activity',40,
            '2026-10-20 09:15:02.123456','aa');
        INSERT INTO attacks VALUES (13,'HONEYGUARD-ESP32-01','10.226.27.51',
            'TELNET','telnet',NULL,NULL,NULL,'unknown',10,
            '2026-10-20 09:20:00.000000','bb');
    """)
    conn.commit()
    conn.close()


def test_legacy_database_is_refused_untouched_then_migrated(tmp_path):
    old = str(tmp_path / "honeypot.db")
    legacy_db(old)
    before = open(old, "rb").read()

    with pytest.raises(LegacyDatabaseError, match="migrate_legacy_db"):
        HoneyguardService(Settings(db_path=old))
    assert open(old, "rb").read() == before

    new = str(tmp_path / "honeyguard.db")
    result = migrate(old, new)
    assert result == {"imported": 2, "valid": True, "total_blocks": 3}
    assert open(old, "rb").read() == before

    svc = HoneyguardService(Settings(db_path=new))
    telnet = svc.get_event(2)
    assert telnet["protocol"] == "TELNET" and telnet["attack_type"] == "unknown"
    assert telnet["received_at"] == "2026-10-20T09:20:00.000000Z"
    assert telnet["rule_ids"] == ["LEGACY-IMPORT"]
    assert "legacy id 13" in telnet["reasons"][0]
    assert svc.ingest(EventIn(**make_event()))[1]["id"] == 3
    assert svc.verify()["valid"]

    with pytest.raises(SystemExit):
        migrate(old, new)                               # never overwrites


def test_settings_from_environment():
    s = load_settings({"HONEYGUARD_DB_PATH": "x.db",
                       "HONEYGUARD_BRUTE_THRESHOLD": "3",
                       "HONEYGUARD_CORS_ORIGINS": "http://a, http://b"})
    assert (s.db_path, s.brute_threshold) == ("x.db", 3)
    assert s.cors_origins == ("http://a", "http://b")
    assert load_settings({}).device_token == ""
    with pytest.raises(ValueError):
        load_settings({"HONEYGUARD_BRUTE_THRESHOLD": "many"})
    with pytest.raises(ValueError):
        load_settings({"HONEYGUARD_RATE_THRESHOLD": "1"})
