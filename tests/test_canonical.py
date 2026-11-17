import pytest

from backend.core.canonical import (
    canonical_bytes, canonical_hash, format_timestamp, parse_timestamp)
from backend.core import chain


def test_key_order_and_whitespace_do_not_matter():
    a = canonical_bytes({"b": 1, "a": [1, {"y": None, "x": "q"}]})
    b = canonical_bytes({"a": [1, {"x": "q", "y": None}], "b": 1})
    assert a == b == b'{"a":[1,{"x":"q","y":null}],"b":1}'


def test_output_is_ascii_with_unicode_escaped():
    assert canonical_bytes({"k": "caf\u00e9 \u2603"}) == b'{"k":"caf\\u00e9 \\u2603"}'


def test_known_hash_vector_is_stable():
    # Pins the format: if this changes, every stored hash stops verifying.
    # Independently checkable: sha256 of the ASCII bytes {"a":1,"b":"x"}
    assert canonical_hash({"a": 1, "b": "x"}) == (
        "ecf9e98ec0641e23113ff3ce8bdc78d0ddd249886517fd4a7f68cc83d4e65667")


def test_floats_and_unknown_types_rejected():
    with pytest.raises(TypeError):
        canonical_bytes({"risk": 1.5})
    with pytest.raises(TypeError):
        canonical_bytes({"when": object()})
    with pytest.raises(TypeError):
        canonical_bytes({1: "non-string key"})


def test_timestamp_round_trip_is_fixed_width_utc():
    text = format_timestamp(parse_timestamp("2026-11-17T12:00:00+05:30"))
    assert text == "2026-11-17T06:30:00.000000Z"
    assert format_timestamp(parse_timestamp(text)) == text
    assert format_timestamp(parse_timestamp("2026-11-17 06:30:00")) == text


def test_every_event_column_except_backreference_is_committed(svc):
    with svc.store.read() as conn:
        columns = {r["name"] for r in conn.execute("PRAGMA table_info(events)")}
    assert columns - set(chain.COMMITTED_FIELDS) == {"block_hash"}
