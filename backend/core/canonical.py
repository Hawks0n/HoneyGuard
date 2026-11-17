"""HG-CANON-1: the one serialization every hash in this project is taken over.

Rules:
  * Values are only: str, int, bool, None, list, dict with str keys.
    Floats are rejected (their text form is not stable across platforms).
  * Output is JSON with keys sorted by Unicode code point, no whitespace,
    separators "," and ":", and every non-ASCII character written as \\uXXXX.
    The result is therefore pure ASCII and encoded as such.
  * Timestamps are strings in UTC, fixed width: YYYY-MM-DDTHH:MM:SS.ffffffZ.
  * Hash = lowercase hex SHA-256 of those bytes.
"""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone

CANON_VERSION = "HG-CANON-1"
TIMESTAMP_FORMAT = "%Y-%m-%dT%H:%M:%S.%fZ"


def _check(value, path: str) -> None:
    if value is None or isinstance(value, (str, bool, int)):
        return
    if isinstance(value, float):
        raise TypeError(f"float not allowed in canonical data at {path}")
    if isinstance(value, list):
        for i, item in enumerate(value):
            _check(item, f"{path}[{i}]")
        return
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                raise TypeError(f"non-string key at {path}")
            _check(item, f"{path}.{key}")
        return
    raise TypeError(f"unsupported type {type(value).__name__} at {path}")


def canonical_bytes(value) -> bytes:
    _check(value, "$")
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode("ascii")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical_hash(value) -> str:
    return sha256_hex(canonical_bytes(value))


def format_timestamp(moment: datetime) -> str:
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(timezone.utc).strftime(TIMESTAMP_FORMAT)


def utc_now_text() -> str:
    return format_timestamp(datetime.now(timezone.utc))


def parse_timestamp(text: str) -> datetime:
    """Accept ISO 8601 (with Z or an offset; naive means UTC)."""
    cleaned = text.strip()
    if cleaned.endswith(("Z", "z")):
        cleaned = cleaned[:-1] + "+00:00"
    moment = datetime.fromisoformat(cleaned)
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(timezone.utc)
