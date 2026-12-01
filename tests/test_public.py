"""Public contract tests for CXL IDE streams."""

from __future__ import annotations

import hashlib
import hmac

import pytest

from cxlide import (
    advance_stream,
    check_counter,
    derive_iv,
    install_key,
    open_stream,
    open_tlp,
    parse_stream_id,
    seal_tlp,
    verify_stream,
)

PREFIX = "0011223344556677"
STREAM = 7
K1 = "aa" * 32
K2 = "bb" * 32
IV1 = PREFIX + "07" + "000001"
PAYLOAD = "deadbeef"


def make_spec():
    return {
        "stream_id": 7,
        "prefix": PREFIX,
        "keys": [
            {"key_id": 1, "key": K1},
            {"key_id": 2, "key": K2},
        ],
        "tpls": [
            {"counter": 1, "payload": PAYLOAD, "key_id": 1},
            {"counter": 2, "payload": "cafebabe", "key_id": 1},
            {"counter": 3, "payload": "0102", "key_id": 2},
            {"counter": 4, "payload": "0304", "key_id": 2},
        ],
    }


def test_stream_ids_and_ivs_are_canonical() -> None:
    assert parse_stream_id(7) == 7
    assert parse_stream_id("7") == 7
    assert parse_stream_id("255") == 255
    for bad in ("07", "+7", "256", "", 256, -1, True, 7.0):
        with pytest.raises(ValueError):
            parse_stream_id(bad)
    assert derive_iv(PREFIX, 7, 1) == IV1
    assert derive_iv(PREFIX, 0, 0xFFFFFF) == PREFIX + "00" + "ffffff"
    with pytest.raises(ValueError):
        derive_iv(PREFIX, 7, 0)
    with pytest.raises(ValueError):
        derive_iv(PREFIX, 7, 2 ** 24)
    with pytest.raises(ValueError):
        derive_iv("00", 7, 1)


def test_sealing_and_opening_round_trip() -> None:
    sealed = seal_tlp(K1, PREFIX, STREAM, 1, PAYLOAD)
    assert sealed["iv"] == IV1
    expected_tag = hmac.new(
        bytes.fromhex(K1), bytes.fromhex(IV1) + bytes.fromhex(PAYLOAD), hashlib.sha256
    ).hexdigest()[:32]
    assert sealed["tag"] == expected_tag
    assert sealed["ciphertext"] != PAYLOAD
    assert open_tlp(K1, PREFIX, STREAM, sealed) == PAYLOAD
    with pytest.raises(ValueError):
        open_tlp(K2, PREFIX, STREAM, sealed)
    tampered = {**sealed, "tag": "00" * 16}
    with pytest.raises(ValueError):
        open_tlp(K1, PREFIX, STREAM, tampered)
    shifted = {**sealed, "iv": PREFIX + "07" + "000002"}
    with pytest.raises(ValueError):
        open_tlp(K1, PREFIX, STREAM, shifted)


def test_counters_must_be_consecutive() -> None:
    assert check_counter(0, 1) == 1
    assert check_counter(5, 6) == 6
    with pytest.raises(ValueError):
        check_counter(5, 5)
    with pytest.raises(ValueError):
        check_counter(5, 7)
    with pytest.raises(ValueError):
        check_counter(5, 4)
    with pytest.raises(ValueError):
        check_counter(0, 0)
    with pytest.raises(ValueError):
        check_counter(0, True)


def test_keys_rotate_forward_only() -> None:
    keyset = {"current": None, "keys": {}}
    keyset = install_key(keyset, 1, K1)
    assert keyset["current"] == 1
    keyset = install_key(keyset, 2, K2)
    assert sorted(keyset["keys"]) == [1, 2]
    with pytest.raises(ValueError):
        install_key(keyset, 2, K1)
    with pytest.raises(ValueError):
        install_key(keyset, 1, K1)
    with pytest.raises(ValueError):
        install_key(keyset, 3, K1)
    with pytest.raises(ValueError):
        install_key(keyset, 3, "aa")


def test_stream_pipeline_is_ordered_and_atomic() -> None:
    spec = make_spec()
    session = open_stream(spec)
    with pytest.raises(ValueError):
        advance_stream(session, "keyed")
    negotiated = advance_stream(session, "negotiated")
    assert negotiated["stream_id"] == STREAM
    with pytest.raises(ValueError):
        advance_stream(negotiated, "sealed")
    keyed = advance_stream(negotiated, "keyed")
    sealed = advance_stream(keyed, "sealed")
    assert len(sealed["sealed"]) == 4
    verified = advance_stream(sealed, "verified")
    assert verified["verified"] is True
    assert verified["payloads"] == [PAYLOAD, "cafebabe", "0102", "0304"]
    assert session["stage"] == "requested"
    assert session["keyset"] is None
    result = verify_stream(spec)
    assert result == {
        "verified": True,
        "stream_id": 7,
        "tpls": 4,
        "keys": 2,
        "payloads": [PAYLOAD, "cafebabe", "0102", "0304"],
    }
    gap = make_spec()
    gap["tpls"][1]["counter"] = 3
    gap["tpls"][2]["counter"] = 4
    gap["tpls"][3]["counter"] = 5
    with pytest.raises(ValueError):
        verify_stream(gap)
    descending = make_spec()
    descending["keys"] = [
        {"key_id": 2, "key": K2},
        {"key_id": 1, "key": K1},
    ]
    with pytest.raises(ValueError):
        verify_stream(descending)