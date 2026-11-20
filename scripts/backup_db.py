"""Consistent copy of the HONEYGUARD database, safe while the backend runs.

    python -m scripts.backup_db --dest backups/honeyguard-2026-11-17.db
"""
from __future__ import annotations

import argparse
import os
import sqlite3

from backend.config import load_dotenv_if_available, load_settings


def backup(source: str, dest: str) -> None:
    if os.path.exists(dest):
        raise SystemExit(f"destination already exists: {dest}")
    os.makedirs(os.path.dirname(os.path.abspath(dest)), exist_ok=True)
    src = sqlite3.connect(f"file:{source}?mode=ro", uri=True)
    dst = sqlite3.connect(dest)
    try:
        src.backup(dst)
    finally:
        dst.close()
        src.close()


def main() -> None:
    load_dotenv_if_available()
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--db", default=load_settings().db_path)
    parser.add_argument("--dest", required=True)
    args = parser.parse_args()
    backup(args.db, args.dest)
    print(f"Copied {args.db} -> {args.dest}")


if __name__ == "__main__":
    main()
