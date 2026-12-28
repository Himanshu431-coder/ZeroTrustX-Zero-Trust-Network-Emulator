"""Canonical audit-record hashing shared by the writer and verifier.

Contract v0.4.3, Section 13.
"""

import hashlib
import json


GENESIS_HASH = "0" * 64

# The nine content fields. id, prev_hash and hash are excluded.
CONTENT_FIELDS = (
    "ts",
    "request_id",
    "username",
    "resource",
    "action",
    "verdict",
    "stage",
    "reason",
    "latency_ms",
)


def canonical_body(record_fields: dict) -> str:
    """Return the canonical JSON representation of an audit record."""
    body = {
        name: record_fields[name]
        for name in CONTENT_FIELDS
    }

    return json.dumps(
        body,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    )


def chain_hash(prev_hash: str, record_fields: dict) -> str:
    """Return SHA-256 of the previous hash and canonical audit record."""
    payload = prev_hash + canonical_body(record_fields)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()