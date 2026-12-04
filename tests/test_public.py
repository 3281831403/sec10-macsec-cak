"""Public smoke tests for the MACsec key agreement guard."""

from __future__ import annotations

import pytest

from mka import (
    DISTRIBUTED_SAK,
    ICV_SIZE,
    LIVE_PEERS,
    MAX_CKN,
    MAX_PEERS,
    STAGES,
    derive_ckn,
    derive_sak,
    guard_frame,
    icv_of,
    kdf,
    open_agreement,
    parameters,
    parse_mkpdu,
)

CAK = b"\x11" * 16
CKN = derive_ckn(CAK)
MAC = bytes.fromhex("020000000001")
OTHER = bytes.fromhex("020000000002")
CONFIG = {"cak": CAK, "ckn": CKN, "suites": (0x80,)}


def entry(mac, port=1):
    return mac + port.to_bytes(6, "big")


def mkpdu(kn=1, suite=0x80, sak=None, peers=None, version=3, ckn=CKN, cak=CAK, body=None):
    if sak is None:
        sak = derive_sak(cak, ckn, kn)
    if peers is None:
        peers = [entry(MAC)]
    if body is None:
        body = bytes([LIVE_PEERS, 12 * len(peers)]) + b"".join(peers)
        body += bytes([DISTRIBUTED_SAK, 22]) + kn.to_bytes(4, "big") + bytes([suite])
        body += sak + b"\x00"
    return bytes([version, len(ckn)]) + ckn + body + icv_of(cak, ckn, body)


def test_key_name_and_version_envelope() -> None:
    assert guard_frame(mkpdu(), CONFIG)["state"] == "guarded"
    with pytest.raises(ValueError):
        parse_mkpdu(mkpdu(version=0))
    long_ckn = b"\x33" * 40
    with pytest.raises(ValueError):
        parse_mkpdu(mkpdu(ckn=long_ckn, cak=CAK))
    assert MAX_CKN == parameters()["max_ckn"]
    stranger = b"\x44" * 16
    assert guard_frame(mkpdu(ckn=stranger, cak=CAK), CONFIG)["reason"] == "unknown_ckn"
    with pytest.raises(ValueError):
        parse_mkpdu(b"\x03\x10")


def test_integrity_check_covers_body_and_tail() -> None:
    frame = mkpdu()
    assert guard_frame(frame, CONFIG)["state"] == "guarded"
    trimmed = frame[:-1] + bytes([frame[-1] ^ 0x01])
    assert guard_frame(trimmed, CONFIG)["reason"] == "bad_icv"
    middle = frame[:-10] + bytes([frame[-10] ^ 0x01]) + frame[-9:]
    assert guard_frame(middle, CONFIG)["reason"] == "bad_icv"
    body = frame[2 + len(CKN) : -ICV_SIZE]
    assert icv_of(CAK, CKN, body) == frame[-ICV_SIZE:]
    assert len(kdf(CAK, b"SAK", CKN, 16)) == 16


def test_peer_lists_are_bounded_unique_and_unicast() -> None:
    many = [entry(bytes([0x02, 0, 0, 0, 0, index + 1])) for index in range(MAX_PEERS + 1)]
    assert guard_frame(mkpdu(peers=many), CONFIG)["reason"] == "bad_peer_list"
    duplicate = [entry(MAC), entry(MAC, port=2)]
    assert guard_frame(mkpdu(peers=duplicate), CONFIG)["reason"] == "duplicate_peer"
    group = bytes.fromhex("01005e000001")
    assert guard_frame(mkpdu(peers=[entry(group)]), CONFIG)["reason"] == "bad_peer"
    assert guard_frame(mkpdu(peers=[entry(MAC), entry(OTHER)]), CONFIG)["state"] == "guarded"


def test_secure_association_key_follows_the_key_number() -> None:
    assert derive_sak(CAK, CKN, 1) != derive_sak(CAK, CKN, 2)
    first = guard_frame(mkpdu(kn=1), CONFIG)
    assert first["key_number"] == 1
    reused = open_agreement(mkpdu(kn=1), CONFIG, {"key_number": 1})
    assert (reused["stage"], reused["reason"]) == ("sak", "stale_key_number")
    assert reused["state_out"] == {"key_number": 1}
    forward = open_agreement(mkpdu(kn=2), CONFIG, {"key_number": 1})
    assert forward["state"] == "guarded"
    assert forward["state_out"] == {"key_number": 2}
    assert forward["stages"] == STAGES


def test_cipher_suite_is_pinned_and_hashed() -> None:
    refused = guard_frame(mkpdu(suite=0x81), CONFIG)
    assert (refused["stage"], refused["reason"]) == ("sak", "bad_suite")
    loose = {"cak": CAK, "ckn": CKN, "suites": (0x80, 0x81)}
    left = open_agreement(mkpdu(suite=0x80), loose)
    right = open_agreement(mkpdu(suite=0x81), loose)
    assert left["state"] == right["state"] == "guarded"
    assert left["digest"] != right["digest"]
    assert left["stage"] == "verdict"
    assert guard_frame(mkpdu(), CONFIG)["accepted"] is True