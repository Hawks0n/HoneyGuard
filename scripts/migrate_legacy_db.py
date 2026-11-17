"""Import events from the previous backend's database into a new one.

The source file is opened read-only and never modified. Every legacy record
is appended to a fresh hash chain in the destination file.

What this does and does not prove: the new chain protects the imported
records from the moment of import. It says nothing about whether they were
altered before that; the old chain did not commit to event content.

    python -m scripts.migrate_legacy_db --source honeypot.db --dest honeyguard.db
"""
from __future__ import annotations

import argparse
import os
import sqlite3
import sys

from backend.core import chain
from backend.core.canonical import format_timestamp, parse_timestamp, utc_now_text
from backend.core.detection import severity_for
from backend.core.store import Store


def migrate(source: str, dest: str, checkpoint_key: str = "") -> dict:
    if not os.path.exists(source):
        raise SystemExit(f"source database not found: {source}")
    if os.path.exists(dest):
        raise SystemExit(f"destination already exists, refusing to overwrite: {dest}")

    legacy = sqlite3.connect(f"file:{source}?mode=ro", uri=True)
    legacy.row_factory = sqlite3.Row
    try:
        rows = legacy.execute("SELECT * FROM attacks ORDER BY id").fetchall()
    except sqlite3.OperationalError as exc:
        raise SystemExit(f"{source} has no legacy 'attacks' table: {exc}")
    finally:
        legacy.close()

    store = Store(dest)
    imported = 0
    with store.write() as conn:
        for row in rows:
            try:
                received = format_timestamp(parse_timestamp(str(row["timestamp"])))
            except (ValueError, TypeError):
                received = utc_now_text()
            risk = int(row["risk_score"] or 0)
            store.append_event(conn, {
                "node_id": row["node_id"], "source_ip": row["source_ip"],
                "protocol": str(row["protocol"]).upper(),
                "service": str(row["service"]).lower(),
                "endpoint": row["endpoint"], "method": row["method"],
                "payload": row["payload"], "client_event_id": None,
                "received_at": received,
                "attack_type": row["attack_type"] or "unknown",
                "risk_score": risk, "severity": severity_for(risk),
                "rule_ids": ["LEGACY-IMPORT"],
                "reasons": [
                    f"imported from legacy database (legacy id {row['id']}, "
                    f"legacy block hash {row['block_hash']}); classified by "
                    f"the previous analyzer; integrity before import is not "
                    f"attested"],
            })
            imported += 1
        store.add_checkpoint(conn, checkpoint_key)

    with store.read() as conn:
        verdict = chain.verify_chain(conn, checkpoint_key)
    return {"imported": imported, "valid": verdict["valid"],
            "total_blocks": verdict["total_blocks"]}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--source", required=True)
    parser.add_argument("--dest", required=True)
    args = parser.parse_args()
    result = migrate(args.source, args.dest,
                     os.environ.get("HONEYGUARD_CHECKPOINT_KEY", ""))
    print(f"Imported {result['imported']} event(s) into {args.dest}")
    print(f"Blocks: {result['total_blocks']}  chain valid: {result['valid']}")
    print(f"{args.source} was not modified.")
    sys.exit(0 if result["valid"] else 1)


if __name__ == "__main__":
    main()
