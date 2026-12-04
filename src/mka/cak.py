"""MACsec key agreement guard.

A controlled port hands every MKPDU to the guard, which walks it through six
ordered stages -- parse, ckn, icv, peers, sak, verdict.  The connectivity
association key never travels on the wire: the frame carries only its name, an
integrity check value computed from the key, the peer lists and a distributed
secure association key.  A refusal keeps the last accepted key number and
produces no digest.

The secure association key is checked against the derivation the sender should
have run: the same connectivity association key, the same key name and the key
number of this frame.  A key number that does not advance is refused, so a
replayed frame can never install an old key.
"""

from __future__ import annotations

import hashlib
import hmac

ERROR = "invalid mkpdu"

STAGES = ["parse", "ckn", "icv", "peers", "sak", "verdict"]

VERSION = 3
ICV_SIZE = 16
MAX_CKN = 32
MAX_PEERS = 8
MAX_SETS = 4

LIVE_PEERS = 1
POTENTIAL_PEERS = 2
SAK_USE = 3
DISTRIBUTED_SAK = 4

SAK_VALUE = 22
SAK_KEY = 16
SUITE_GCM_128 = 0x80


def parameters():
    """Sizes, labels and limits the guard works with."""
    return {
        "version": VERSION,
        "icv_size": ICV_SIZE,
        "max_ckn": MAX_CKN,
        "max_peers": MAX_PEERS,
        "max_sets": MAX_SETS,
        "sak_value": SAK_VALUE,
        "sak_key": SAK_KEY,
        "suite_gcm_128": SUITE_GCM_128,
        "stages": list(STAGES),
    }


def kdf(key, label, context, length):
    """Counter mode key derivation over HMAC-SHA256."""
    material = bytes(key)
    tag = bytes(label)
    salt = bytes(context)
    if not material or not tag or not salt:
        raise ValueError(ERROR)
    if not 1 <= length <= 64:
        raise ValueError(ERROR)
    out = b""
    counter = 1
    while len(out) < length:
        block = counter.to_bytes(4, "big") + tag + b"\x00" + salt
        block += length.to_bytes(2, "big")
        out += hmac.new(material, block, hashlib.sha256).digest()
        counter += 1
    return out[:length]


def derive_ckn(cak):
    """Key name derived from the connectivity association key."""
    material = bytes(cak)
    if len(material) not in (16, 32):
        raise ValueError(ERROR)
    return hashlib.sha256(material).digest()[:16]


def derive_sak(cak, ckn, key_number):
    """Secure association key for one key number."""
    if not isinstance(key_number, int) or not 1 <= key_number <= 0xFFFFFFFF:
        raise ValueError(ERROR)
    context = bytes(ckn) + key_number.to_bytes(4, "big")
    return kdf(cak, b"SAK", context, SAK_KEY)


def icv_of(cak, ckn, body):
    """Integrity check value over the frame body."""
    key = kdf(cak, b"ICV", bytes(ckn), ICV_SIZE)
    return hmac.new(key, bytes(body), hashlib.sha256).digest()[:ICV_SIZE]


def _sets(blob):
    data = bytes(blob)
    items = []
    pos = 0
    while pos < len(data):
        if pos + 2 > len(data):
            raise ValueError(ERROR)
        code = data[pos]
        size = data[pos + 1]
        pos += 2
        if pos + size > len(data):
            raise ValueError(ERROR)
        if code not in (LIVE_PEERS, POTENTIAL_PEERS, SAK_USE, DISTRIBUTED_SAK):
            raise ValueError(ERROR)
        if items and code <= items[-1]["code"]:
            raise ValueError(ERROR)
        items.append({"code": code, "value": data[pos : pos + size]})
        pos += size
    return items


def parse_mkpdu(raw):
    """Version, key name, parameter sets and integrity check value."""
    data = bytes(raw)
    if len(data) < 2 + 1 + ICV_SIZE:
        raise ValueError(ERROR)
    version = data[0]
    if version != VERSION:
        raise ValueError(ERROR)
    size = data[1]
    if size < 1 or size > MAX_CKN:
        raise ValueError(ERROR)
    if len(data) < 2 + size + ICV_SIZE:
        raise ValueError(ERROR)
    ckn = data[2 : 2 + size]
    body = data[2 + size : -ICV_SIZE]
    icv = data[-ICV_SIZE:]
    if not body:
        raise ValueError(ERROR)
    sets = _sets(body)
    if len(sets) > MAX_SETS:
        raise ValueError(ERROR)
    return {
        "version": version,
        "ckn": ckn,
        "body": body,
        "icv": icv,
        "sets": sets,
        "codes": [item["code"] for item in sets],
    }


def _first(frame, code):
    for item in frame["sets"]:
        if item["code"] == code:
            return item["value"]
    return None


def _peers(value):
    data = bytes(value)
    if not data or len(data) % 12:
        raise ValueError(ERROR)
    entries = [data[pos : pos + 12] for pos in range(0, len(data), 12)]
    if not 1 <= len(entries) <= MAX_PEERS:
        raise ValueError(ERROR)
    seen = set()
    for entry in entries:
        address = entry[:6]
        if address == b"\x00" * 6 or address == b"\xff" * 6:
            raise ValueError("bad_peer")
        if address[0] & 0x01:
            raise ValueError("bad_peer")
        if address in seen:
            raise ValueError("duplicate_peer")
        seen.add(address)
    return entries


def guard_frame(raw, config=None, state=None):
    """Verdict for one MKPDU, without the stage trace."""
    result = open_agreement(raw, config, state)
    return {
        "state": result["state"],
        "stage": result["stage"],
        "reason": result["reason"],
        "stages": result["stages"],
        "key_number": result["key_number"],
        "digest": result["digest"],
        "accepted": result["state"] == "guarded",
    }


def open_agreement(raw, config=None, state=None):
    """Every stage in order; a refusal keeps the last accepted key number."""
    stages = list(STAGES)
    limits = dict(config or {})
    cak = bytes(limits.get("cak", b"\x11" * 16))
    expected = bytes(limits.get("ckn", derive_ckn(cak)))
    suites = tuple(limits.get("suites", (SUITE_GCM_128,)))
    previous = 0
    if isinstance(state, dict):
        previous = int(state.get("key_number", 0) or 0)
    result = {
        "state": "rejected",
        "stage": "parse",
        "reason": "",
        "stages": ["parse"],
        "key_number": None,
        "suite": None,
        "digest": None,
        "state_out": {"key_number": previous},
    }
    try:
        frame = parse_mkpdu(raw)
    except ValueError:
        result["reason"] = "malformed"
        return result

    result["stage"] = "ckn"
    if len(frame["ckn"]) > MAX_CKN:
        result["stages"] = stages[:2]
        result["reason"] = "bad_ckn"
        return result
    if not hmac.compare_digest(frame["ckn"], expected):
        result["stages"] = stages[:2]
        result["reason"] = "unknown_ckn"
        return result

    result["stage"] = "icv"
    computed = icv_of(cak, frame["ckn"], frame["body"])
    if not hmac.compare_digest(computed, frame["icv"]):
        result["stages"] = stages[:3]
        result["reason"] = "bad_icv"
        return result

    result["stage"] = "peers"
    try:
        live = _first(frame, LIVE_PEERS)
        if live is None:
            result["stages"] = stages[:4]
            result["reason"] = "bad_peer_list"
            return result
        for code in (LIVE_PEERS, POTENTIAL_PEERS):
            value = _first(frame, code)
            if value is not None:
                _peers(value)
    except ValueError as exc:
        result["stages"] = stages[:4]
        result["reason"] = str(exc) if str(exc) != ERROR else "bad_peer_list"
        return result

    result["stage"] = "sak"
    value = _first(frame, DISTRIBUTED_SAK)
    if value is None or len(value) != SAK_VALUE:
        result["stages"] = stages[:5]
        result["reason"] = "missing_sak"
        return result
    key_number = int.from_bytes(value[0:4], "big")
    suite = value[4]
    given = value[5:21]
    if key_number == 0:
        result["stages"] = stages[:5]
        result["reason"] = "bad_key_number"
        return result
    if key_number <= previous:
        result["stages"] = stages[:5]
        result["reason"] = "stale_key_number"
        return result
    if suite not in suites:
        result["stages"] = stages[:5]
        result["reason"] = "bad_suite"
        return result
    if not hmac.compare_digest(derive_sak(cak, frame["ckn"], key_number), given):
        result["stages"] = stages[:5]
        result["reason"] = "sak_mismatch"
        return result

    blob = bytearray(frame["ckn"])
    blob.extend(key_number.to_bytes(4, "big"))
    blob.append(suite)
    blob.extend(given)
    result["state"] = "guarded"
    result["stage"] = "verdict"
    result["stages"] = stages
    result["key_number"] = key_number
    result["suite"] = suite
    result["state_out"] = {"key_number": key_number}
    result["digest"] = hashlib.sha256(bytes(blob)).digest()
    return result