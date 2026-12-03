"""CXL IDE streams: stream identifiers, IV construction, TLP sealing, replay
counters, key installation and the stream stage machine.

A stream walks ``requested -> negotiated -> keyed -> sealed -> verified`` and a
failed stage leaves the session at the stage it already reached.
"""

from __future__ import annotations

import copy
import hashlib
import hmac
import re

STAGES = ("requested", "negotiated", "keyed", "sealed", "verified")
KEY_LEN = 32
TAG_LEN = 16
MAX_COUNTER = 2 ** 24 - 1
MAX_STREAM_ID = 2 ** 8 - 1
SPEC_KEYS = {"stream_id", "prefix", "keys", "tpls"}
SEALED_KEYS = {"counter", "iv", "ciphertext", "tag", "key_id"}

_DECIMAL = re.compile(r"(?:0|[1-9][0-9]*)\Z")
_HEX = re.compile(r"[0-9a-f]+\Z")


def _hex_bytes(value, what, size=None):
    if not isinstance(value, str) or not value or not _HEX.match(value):
        raise ValueError("%s must be lowercase hex" % what)
    if len(value) % 2:
        raise ValueError("%s must contain whole bytes" % what)
    if size is not None and len(value) != size * 2:
        raise ValueError("%s must be %d bytes" % (what, size))
    return bytes.fromhex(value)


def _counter(value, what, allow_zero=False):
    if not isinstance(value, int) or isinstance(value, bool):
        raise ValueError("%s must be an integer" % what)
    lower = 1 if not allow_zero else 0
    if not lower <= value <= MAX_COUNTER:
        raise ValueError("%s is out of range" % what)
    return value


def parse_stream_id(value):
    """Validate a CXL IDE stream identifier."""
    if isinstance(value, str):
        if not _DECIMAL.match(value):
            raise ValueError("stream id must be a canonical decimal integer")
        value = int(value)
    if not isinstance(value, int) or isinstance(value, bool):
        raise ValueError("stream id must be an integer")
    if not 0 <= value <= MAX_STREAM_ID:
        raise ValueError("stream id is out of range")
    return value


def derive_iv(prefix, stream_id, counter):
    """Derive the per-TLP IV from prefix, stream id and counter.

    The IV is exactly 12 bytes: 8-byte prefix, 1-byte stream id, and a
    3-byte big-endian counter.
    """
    prefix_bytes = _hex_bytes(prefix, "IV prefix", 8)
    identifier = parse_stream_id(stream_id)
    _counter(counter, "IDE counter")
    return (prefix_bytes + bytes([identifier]) + counter.to_bytes(3, "big")).hex()


def _keystream(key_bytes, iv_bytes, length):
    stream = b""
    block = 0
    while len(stream) < length:
        stream += hashlib.sha256(key_bytes + iv_bytes + block.to_bytes(4, "big")).digest()
        block += 1
    return stream[:length]


def seal_tlp(key, prefix, stream_id, counter, payload):
    """Seal one TLP and return its IV, ciphertext and MAC tag.

    The tag authenticates the IV together with the plaintext, so a receiver
    can reject a payload that was altered in transit.
    """
    key_bytes = _hex_bytes(key, "IDE key", KEY_LEN)
    data = _hex_bytes(payload, "TLP payload")
    iv = derive_iv(prefix, stream_id, counter)
    iv_bytes = bytes.fromhex(iv)
    stream = _keystream(key_bytes, iv_bytes, len(data))
    ciphertext = bytes(left ^ right for left, right in zip(data, stream)).hex()
    tag = hmac.new(key_bytes, iv_bytes + data, hashlib.sha256).hexdigest()[: TAG_LEN * 2]
    return {"counter": counter, "iv": iv, "ciphertext": ciphertext, "tag": tag}


def open_tlp(key, prefix, stream_id, tlp):
    """Open one sealed TLP and verify its MAC tag before releasing data."""
    key_bytes = _hex_bytes(key, "IDE key", KEY_LEN)
    if not isinstance(tlp, dict) or set(tlp) - SEALED_KEYS:
        raise ValueError("sealed TLP has an unexpected shape")
    if SEALED_KEYS - {"key_id"} - set(tlp):
        raise ValueError("sealed TLP is missing fields")
    counter = _counter(tlp["counter"], "IDE counter")
    expected_iv = derive_iv(prefix, stream_id, counter)
    if not isinstance(tlp["iv"], str) or tlp["iv"] != expected_iv:
        raise ValueError("TLP IV does not match its counter")
    cipher = _hex_bytes(tlp["ciphertext"], "TLP ciphertext")
    iv_bytes = bytes.fromhex(expected_iv)
    stream = _keystream(key_bytes, iv_bytes, len(cipher))
    data = bytes(left ^ right for left, right in zip(cipher, stream))
    tag = _hex_bytes(tlp["tag"], "TLP tag", TAG_LEN)
    expected_tag = hmac.new(key_bytes, iv_bytes + data, hashlib.sha256).digest()[:TAG_LEN]
    if not hmac.compare_digest(tag, expected_tag):
        raise ValueError("TLP tag does not match its plaintext")
    return data.hex()


def check_counter(previous, current):
    """Check that an IDE counter advanced by exactly one."""
    _counter(previous, "previous counter", allow_zero=True)
    _counter(current, "current counter")
    if current != previous + 1:
        raise ValueError("IDE counter is not consecutive")
    return current


def _keyset():
    return {"current": None, "keys": {}}


def install_key(keyset, key_id, key):
    """Install the next key set, moving strictly forward.

    A key id may be installed only once and must exceed the current one;
    key material already installed may not be reused under a new id.
    """
    if not isinstance(keyset, dict) or set(keyset) != {"current", "keys"}:
        raise ValueError("key set has an unexpected shape")
    identifier = _counter(key_id, "key id", allow_zero=True)
    material = _hex_bytes(key, "IDE key", KEY_LEN).hex()
    current = keyset["current"]
    if current is not None and identifier <= current:
        raise ValueError("key ids must strictly increase")
    if identifier in keyset["keys"]:
        raise ValueError("key id is already installed")
    if any(installed == material for installed in keyset["keys"].values()):
        raise ValueError("key material must not be reused")
    updated = {"current": identifier, "keys": dict(keyset["keys"])}
    updated["keys"][identifier] = material
    return updated


def open_stream(spec):
    """Open an IDE stream session in the requested stage."""
    if not isinstance(spec, dict) or set(spec) != SPEC_KEYS:
        raise ValueError("IDE stream specification has an unexpected shape")
    if not isinstance(spec["keys"], (list, tuple)) or not spec["keys"]:
        raise ValueError("an IDE stream needs at least one key")
    if not isinstance(spec["tpls"], (list, tuple)) or not spec["tpls"]:
        raise ValueError("an IDE stream needs at least one TLP")
    return {
        "stage": "requested",
        "spec": copy.deepcopy(spec),
        "stream_id": None,
        "keyset": None,
        "sealed": None,
        "verified": False,
    }


def _negotiate(spec):
    stream_id = parse_stream_id(spec["stream_id"])
    _hex_bytes(spec["prefix"], "IV prefix", 8)
    previous = -1
    materials = set()
    parsed = []
    for entry in spec["keys"]:
        if not isinstance(entry, dict) or set(entry) != {"key_id", "key"}:
            raise ValueError("key entries need a key id and material")
        identifier = _counter(entry["key_id"], "key id", allow_zero=True)
        material = _hex_bytes(entry["key"], "IDE key", KEY_LEN).hex()
        if identifier <= previous:
            raise ValueError("key ids must strictly increase")
        if material in materials:
            raise ValueError("key material must be unique")
        previous = identifier
        materials.add(material)
        parsed.append({"key_id": identifier, "key": material})
    return stream_id, parsed


def advance_stream(session, stage, payload=None):
    """Return a new stream session moved exactly one stage forward.

    The input session is never mutated: on success the caller gets a fresh
    session, and when a stage fails it still sees the session it passed in.
    """
    if not isinstance(session, dict) or session.get("stage") not in STAGES:
        raise ValueError("session must be a live IDE stream")
    if not isinstance(stage, str) or stage not in STAGES:
        raise ValueError("unknown stage")
    current = STAGES.index(session["stage"])
    target = STAGES.index(stage)
    if target != current + 1:
        raise ValueError("IDE stages advance one step at a time")
    state = copy.deepcopy(session)
    spec = state["spec"]
    if stage == "negotiated":
        if payload is not None:
            raise ValueError("negotiation takes no payload")
        state["stream_id"], spec["keys"] = _negotiate(spec)
    elif stage == "keyed":
        if payload is not None:
            raise ValueError("keying takes no payload")
        keyset = _keyset()
        for entry in spec["keys"]:
            keyset = install_key(keyset, entry["key_id"], entry["key"])
        state["keyset"] = keyset
    elif stage == "sealed":
        if payload is not None:
            raise ValueError("sealing takes no payload")
        if state["keyset"] is None:
            raise ValueError("the stream must be keyed first")
        installed = dict(state["keyset"]["keys"])
        sealed = []
        previous = 0
        for entry in spec["tpls"]:
            if not isinstance(entry, dict) or set(entry) != {"counter", "payload", "key_id"}:
                raise ValueError("TLP entries need a counter, payload and key id")
            counter = check_counter(previous, entry["counter"])
            key_id = _counter(entry["key_id"], "key id", allow_zero=True)
            if key_id not in installed:
                raise ValueError("TLP uses an unknown key id")
            sealed.append(
                seal_tlp(
                    installed[key_id],
                    spec["prefix"],
                    state["stream_id"],
                    counter,
                    entry["payload"],
                )
                | {"key_id": key_id}
            )
            previous = counter
        state["sealed"] = sealed
    else:
        if payload is not None:
            raise ValueError("verification takes no payload")
        if state["sealed"] is None:
            raise ValueError("the stream must be sealed first")
        if state["keyset"] is None:
            raise ValueError("the stream must be keyed first")
        installed = dict(state["keyset"]["keys"])
        previous = 0
        payloads = []
        for tlp in state["sealed"]:
            if not isinstance(tlp, dict) or set(tlp) != SEALED_KEYS:
                raise ValueError("sealed TLP has an unexpected shape")
            if tlp["key_id"] not in installed:
                raise ValueError("TLP uses an unknown key id")
            previous = check_counter(previous, tlp["counter"])
            payloads.append(
                open_tlp(
                    installed[tlp["key_id"]],
                    spec["prefix"],
                    state["stream_id"],
                    tlp,
                )
            )
        state["payloads"] = payloads
        state["verified"] = True
    state["stage"] = stage
    return state


def verify_stream(spec):
    """Run the whole CXL IDE stream pipeline in one call."""
    session = open_stream(spec)
    session = advance_stream(session, "negotiated")
    session = advance_stream(session, "keyed")
    session = advance_stream(session, "sealed")
    session = advance_stream(session, "verified")
    return {
        "verified": True,
        "stream_id": session["stream_id"],
        "tpls": len(session["sealed"]),
        "keys": len(session["keyset"]["keys"]),
        "payloads": list(session["payloads"]),
    }