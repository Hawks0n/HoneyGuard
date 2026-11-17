"""Verify the hash chain of a HONEYGUARD database from the command line.

    python -m scripts.verify_chain                       # uses HONEYGUARD_DB_PATH
    python -m scripts.verify_chain --db honeyguard.db --anchor-file E:\\anchors.jsonl

Exit status 0 = valid, 1 = integrity failure.
"""
from __future__ import annotations

import argparse
import json
import sqlite3
import sys

from backend.config import load_dotenv_if_available, load_settings
from backend.core import chain


def main() -> None:
    load_dotenv_if_available()
    settings = load_settings()
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--db", default=settings.db_path)
    parser.add_argument("--anchor-file", default=settings.checkpoint_file)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()

    conn = sqlite3.connect(f"file:{args.db}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    try:
        verdict = chain.verify_chain(
            conn, settings.checkpoint_key, args.anchor_file)
    finally:
        conn.close()

    if args.json:
        print(json.dumps(verdict, indent=2))
    else:
        print(f"Database: {args.db}")
        print(f"Events: {verdict['total_events']}  "
              f"Blocks: {verdict['total_blocks']}  "
              f"Checkpoints checked: {verdict['checkpoints_checked']}")
        if verdict["valid"]:
            print("RESULT: VALID - every event matches its block and the "
                  "chain is intact")
        else:
            print(f"RESULT: INTEGRITY FAILURE ({len(verdict['failures'])} finding(s))")
            for item in verdict["failures"]:
                where = []
                if item["block_index"] is not None:
                    where.append(f"block {item['block_index']}")
                if item["event_id"] is not None:
                    where.append(f"event {item['event_id']}")
                print(f"  {item['code']:<28} {', '.join(where):<22} {item['message']}")
    sys.exit(0 if verdict["valid"] else 1)


if __name__ == "__main__":
    main()
