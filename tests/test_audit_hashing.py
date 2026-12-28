"""Tests for canonical audit hashing, Contract v0.4.3 Section 13."""

import hashlib
import re

import pytest

from app.audit.hashing import (
    CONTENT_FIELDS,
    GENESIS_HASH,
    canonical_body,
    chain_hash,
)


CONTRACT_RECORD = {
    "ts": "2026-12-18T10:15:30.123456Z",
    "request_id": "3f2a9c1d4e5b6a7f8c9d0e1f2a3b4c5d",
    "username": "alice",
    "resource": "service-a",
    "action": "read",
    "verdict": "ALLOW",
    "stage": "policy",
    "reason": "granted by role permission",
    "latency_ms": 12,
}

CONTRACT_BODY = (
    '{"action":"read","latency_ms":12,"reason":"granted by role permission",'
    '"request_id":"3f2a9c1d4e5b6a7f8c9d0e1f2a3b4c5d","resource":"service-a",'
    '"stage":"policy","ts":"2026-12-18T10:15:30.123456Z","username":"alice",'
    '"verdict":"ALLOW"}'
)

PRE_AUTH_RECORD = {
    **CONTRACT_RECORD,
    "username": None,
    "resource": None,
    "action": None,
    "verdict": "DENY",
    "stage": "token",
    "reason": "missing token",
    "latency_ms": 0,
}


def test_genesis_is_64_zeros():
    assert GENESIS_HASH == "0" * 64


def test_content_fields_match_contract():
    assert CONTENT_FIELDS == (
        "ts", "request_id", "username", "resource", "action",
        "verdict", "stage", "reason", "latency_ms",
    )


def test_canonical_body_matches_contract_example():
    assert canonical_body(CONTRACT_RECORD) == CONTRACT_BODY


def test_chain_hash_matches_independent_computation():
    expected = hashlib.sha256(
        (GENESIS_HASH + CONTRACT_BODY).encode("utf-8")
    ).hexdigest()

    assert chain_hash(GENESIS_HASH, CONTRACT_RECORD) == expected


def test_hash_is_64_lowercase_hex():
    assert re.fullmatch(
        r"[0-9a-f]{64}",
        chain_hash(GENESIS_HASH, CONTRACT_RECORD),
    )


def test_insertion_order_does_not_matter():
    shuffled = dict(reversed(list(CONTRACT_RECORD.items())))

    assert canonical_body(shuffled) == CONTRACT_BODY
    assert chain_hash(GENESIS_HASH, shuffled) == chain_hash(
        GENESIS_HASH, CONTRACT_RECORD
    )


@pytest.mark.parametrize(
    "extra",
    [
        {"id": 1},
        {"prev_hash": "f" * 64},
        {"hash": "a" * 64},
        {"unexpected": "value"},
    ],
)
def test_extra_fields_never_enter_the_hash(extra):
    polluted = {**CONTRACT_RECORD, **extra}

    assert canonical_body(polluted) == CONTRACT_BODY
    assert chain_hash(GENESIS_HASH, polluted) == chain_hash(
        GENESIS_HASH, CONTRACT_RECORD
    )


@pytest.mark.parametrize("missing", CONTENT_FIELDS)
def test_missing_content_field_raises(missing):
    incomplete = {
        key: value
        for key, value in CONTRACT_RECORD.items()
        if key != missing
    }

    with pytest.raises(KeyError):
        canonical_body(incomplete)


def test_nulls_are_json_null():
    body = canonical_body(PRE_AUTH_RECORD)

    assert all(
        f'"{field}":null' in body
        for field in ("username", "resource", "action")
    )
    assert "None" not in body


def test_non_ascii_is_escaped():
    record = {**CONTRACT_RECORD, "username": "café"}
    body = canonical_body(record)

    assert r"\u00e9" in body
    assert body.isascii()


def test_prev_hash_is_part_of_the_hash():
    assert chain_hash("a" * 64, CONTRACT_RECORD) != chain_hash(
        GENESIS_HASH, CONTRACT_RECORD
    )


@pytest.mark.parametrize(
    "field,value",
    [
        ("verdict", "DENY"),
        ("stage", "context"),
        ("reason", "untrusted device"),
        ("resource", "service-b"),
        ("action", "write"),
        ("username", "bob"),
        ("latency_ms", 13),
        ("latency_ms", "12"),
        ("ts", "2026-12-18T10:15:30.123457Z"),
        ("request_id", "a" * 32),
    ],
)
def test_content_changes_produce_different_hashes(field, value):
    changed = {**CONTRACT_RECORD, field: value}

    assert chain_hash(GENESIS_HASH, changed) != chain_hash(
        GENESIS_HASH, CONTRACT_RECORD
    )


def test_two_record_chain_links():
    first = chain_hash(GENESIS_HASH, CONTRACT_RECORD)
    second = chain_hash(first, PRE_AUTH_RECORD)

    expected = hashlib.sha256(
        (first + canonical_body(PRE_AUTH_RECORD)).encode("utf-8")
    ).hexdigest()

    assert second == expected
    assert second != chain_hash(GENESIS_HASH, PRE_AUTH_RECORD)