
"""Tests for PEP request metadata and record builders.

Contract v0.4.3, Sections 5, 11 and 13.
"""

import json
import re
import time
import uuid
from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo

import pytest

from app.api import context
from app.api.context import (
    build_audit_record,
    build_trusted_input,
    current_hour,
    elapsed_ms,
    new_request_id,
)
from app.security.errors import InvalidToken


IST = ZoneInfo("Asia/Kolkata")
UTC = timezone.utc

REQUEST_ID = "3f2a9c1d4e5b6a7f8c9d0e1f2a3b4c5d"
TOKEN_LIKE = "eyJhbGciOiJSUzI1NiJ9.payload.signature"

CONTRACT_FIELDS = {
    "ts",
    "request_id",
    "username",
    "resource",
    "action",
    "verdict",
    "stage",
    "reason",
    "latency_ms",
}


def claims(**extra):
    """Build a basic claims dictionary for context tests."""
    base = {
        "preferred_username": "alice",
        "sub": "alice-id",
    }
    base.update(extra)
    return base


def record(**overrides):
    """Build an audit record using predictable test values."""
    fields = {
        "request_id": REQUEST_ID,
        "username": "alice",
        "resource": "service-a",
        "action": "read",
        "verdict": "ALLOW",
        "stage": "policy",
        "reason": "granted by role permission",
        "latency_ms": 12,
        "now": datetime(
            2026, 12, 18, 10, 15, 30, 123456, tzinfo=UTC
        ),
    }
    fields.update(overrides)

    return build_audit_record(**fields)


# Request ID tests


def test_request_id_is_32_lowercase_hex():
    value = new_request_id()

    assert re.fullmatch(r"[0-9a-f]{32}", value)


def test_request_id_is_uuid4():
    assert uuid.UUID(new_request_id()).version == 4


def test_request_ids_are_unique():
    values = [new_request_id() for _ in range(1000)]

    assert len(set(values)) == 1000


# IST hour tests


@pytest.mark.parametrize(
    "utc_iso,expected_hour",
    [
        ("2026-12-18T00:00:00+00:00", 5),
        ("2026-12-18T02:30:00+00:00", 8),
        ("2026-12-18T10:15:30+00:00", 15),
        ("2026-12-18T14:29:59+00:00", 19),
        ("2026-12-18T14:30:00+00:00", 20),
        ("2026-12-18T18:30:00+00:00", 0),
        ("2026-12-18T20:00:00+00:00", 1),
    ],
)
def test_hour_uses_asia_kolkata(utc_iso, expected_hour):
    assert current_hour(datetime.fromisoformat(utc_iso)) == expected_hour


def test_hour_converts_non_utc_aware_input():
    other = datetime(
        2026,
        12,
        18,
        19,
        45,
        30,
        tzinfo=timezone(timedelta(hours=9)),
    )

    assert current_hour(other) == 16


def test_hour_rolls_over_to_next_day():
    moment = datetime(2026, 12, 18, 18, 30, tzinfo=UTC)

    assert moment.astimezone(IST).day == 19
    assert current_hour(moment) == 0


def test_hour_rejects_naive_datetime():
    with pytest.raises(ValueError):
        current_hour(datetime(2026, 12, 18, 10, 15, 30))


def test_hour_default_is_valid_hour():
    value = current_hour()

    assert isinstance(value, int)
    assert 0 <= value <= 23


# Monotonic latency tests


@pytest.mark.parametrize(
    "started,now,expected",
    [
        (0.0, 0.0125, 12),
        (10.0, 10.0, 0),
        (10.0, 10.0009, 0),
        (10.0, 10.0019, 1),
        (5.0, 5.5, 500),
        (10.0, 9.9, 0),
    ],
)
def test_elapsed_ms(started, now, expected):
    assert elapsed_ms(started, now) == expected


def test_elapsed_ms_returns_int():
    assert isinstance(elapsed_ms(0.0, 0.0125), int)


def test_elapsed_ms_reads_monotonic_clock(monkeypatch):
    monkeypatch.setattr(context.time, "monotonic", lambda: 20.0)

    assert elapsed_ms(19.5) == 500


def test_elapsed_ms_ignores_wall_clock(monkeypatch):
    def explode():
        raise AssertionError("wall clock must not be used")

    monkeypatch.setattr(context.time, "time", explode)

    assert elapsed_ms(1.0, 1.25) == 250


def test_elapsed_ms_default_is_non_negative():
    assert elapsed_ms(time.monotonic()) >= 0


# Trusted policy input tests


def test_trusted_input_exact_shape():
    built = build_trusted_input(
        claims(
            realm_access={"roles": ["service_a_user"]},
            device_trusted=True,
        ),
        resource="service-a",
        action="read",
        hour=10,
    )

    assert built == {
        "subject": {
            "user": "alice",
            "roles": ["service_a_user"],
        },
        "resource": "service-a",
        "action": "read",
        "context": {
            "device_trusted": True,
            "hour": 10,
        },
    }


def test_trusted_input_has_no_request_id():
    built = build_trusted_input(
        claims(),
        resource="service-a",
        action="read",
        hour=10,
    )

    assert set(built) == {"subject", "resource", "action", "context"}
    assert set(built["subject"]) == {"user", "roles"}
    assert set(built["context"]) == {"device_trusted", "hour"}


def test_roles_passed_as_verified_not_filtered():
    built = build_trusted_input(
        claims(
            realm_access={
                "roles": ["service_a_user", "offline_access"],
            }
        ),
        resource="service-a",
        action="read",
        hour=10,
    )

    assert built["subject"]["roles"] == [
        "service_a_user",
        "offline_access",
    ]


@pytest.mark.parametrize(
    "realm_access",
    [None, {}, {"roles": []}],
)
def test_absent_roles_yield_empty_list(realm_access):
    payload = (
        claims()
        if realm_access is None
        else claims(realm_access=realm_access)
    )

    built = build_trusted_input(
        payload,
        resource="service-a",
        action="read",
        hour=10,
    )

    assert built["subject"]["roles"] == []


@pytest.mark.parametrize(
    "realm_access",
    [
        "text",
        42,
        ["list"],
        {"roles": None},
        {"roles": "x"},
        {"roles": [1]},
    ],
)
def test_malformed_roles_raise_invalid_token(realm_access):
    with pytest.raises(InvalidToken):
        build_trusted_input(
            claims(realm_access=realm_access),
            resource="service-a",
            action="read",
            hour=10,
        )


@pytest.mark.parametrize(
    "value",
    [None, False, "true", 1, 0, [], {}],
)
def test_device_trusted_false_for_non_boolean(value):
    built = build_trusted_input(
        claims(device_trusted=value),
        resource="service-a",
        action="read",
        hour=10,
    )

    assert built["context"]["device_trusted"] is False


def test_device_trusted_absent_is_false():
    built = build_trusted_input(
        claims(),
        resource="service-a",
        action="read",
        hour=10,
    )

    assert built["context"]["device_trusted"] is False


def test_device_trusted_true_only_for_boolean_true():
    built = build_trusted_input(
        claims(device_trusted=True),
        resource="service-a",
        action="read",
        hour=10,
    )

    assert built["context"]["device_trusted"] is True


@pytest.mark.parametrize("hour", [0, 8, 19, 20, 23])
def test_hour_passed_through(hour):
    built = build_trusted_input(
        claims(),
        resource="service-b",
        action="write",
        hour=hour,
    )

    assert built["context"]["hour"] == hour
    assert built["resource"] == "service-b"
    assert built["action"] == "write"


@pytest.mark.parametrize(
    "username",
    [None, "", 42],
)
def test_bad_username_raises_invalid_token(username):
    with pytest.raises(InvalidToken):
        build_trusted_input(
            claims(preferred_username=username),
            resource="service-a",
            action="read",
            hour=10,
        )


def test_missing_username_raises_invalid_token():
    with pytest.raises(InvalidToken):
        build_trusted_input(
            {"sub": "x"},
            resource="service-a",
            action="read",
            hour=10,
        )


def test_trusted_input_excludes_sensitive_request_data():
    payload = claims(
        realm_access={"roles": ["service_a_user"]},
        device_trusted=True,
        raw_token=TOKEN_LIKE,
        client_ip="10.0.0.5",
        cookie="ztx_session=abc",
        authorization=f"Bearer {TOKEN_LIKE}",
        query_string="user=admin",
    )

    built = build_trusted_input(
        payload,
        resource="service-a",
        action="read",
        hour=10,
    )
    rendered = json.dumps(built)

    assert TOKEN_LIKE not in rendered
    assert "10.0.0.5" not in rendered
    assert "ztx_session" not in rendered
    assert "user=admin" not in rendered


# Audit record tests


def test_audit_record_has_exactly_nine_contract_fields():
    assert set(record()) == CONTRACT_FIELDS


def test_audit_record_excludes_writer_columns():
    built = record()

    assert "id" not in built
    assert "prev_hash" not in built
    assert "hash" not in built


def test_audit_record_values_and_types():
    built = record()

    assert built["ts"] == "2026-12-18T10:15:30.123456Z"
    assert built["request_id"] == REQUEST_ID
    assert built["username"] == "alice"
    assert built["resource"] == "service-a"
    assert built["action"] == "read"
    assert built["verdict"] == "ALLOW"
    assert built["stage"] == "policy"
    assert built["reason"] == "granted by role permission"
    assert built["latency_ms"] == 12
    assert isinstance(built["latency_ms"], int)


def test_audit_record_matches_contract_canonical_body():
    expected = (
        '{"action":"read","latency_ms":12,"reason":"granted by role permission",'
        '"request_id":"3f2a9c1d4e5b6a7f8c9d0e1f2a3b4c5d","resource":"service-a",'
        '"stage":"policy","ts":"2026-12-18T10:15:30.123456Z","username":"alice",'
        '"verdict":"ALLOW"}'
    )

    assert json.dumps(
        record(),
        sort_keys=True,
        separators=(",", ":"),
    ) == expected


def test_ts_format_is_microsecond_utc():
    assert re.fullmatch(
        r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z",
        record()["ts"],
    )


def test_ts_converts_non_utc_aware_input():
    moment = datetime(
        2026,
        12,
        18,
        15,
        45,
        30,
        123456,
        tzinfo=IST,
    )

    assert record(now=moment)["ts"] == "2026-12-18T10:15:30.123456Z"


def test_ts_rejects_naive_datetime():
    with pytest.raises(ValueError):
        record(
            now=datetime(2026, 12, 18, 10, 15, 30, 123456)
        )


def test_ts_default_is_utc():
    built = build_audit_record(
        request_id=REQUEST_ID,
        username=None,
        resource=None,
        action=None,
        verdict="DENY",
        stage="token",
        reason="missing token",
        latency_ms=0,
    )

    assert re.fullmatch(
        r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z",
        built["ts"],
    )


@pytest.mark.parametrize(
    "overrides",
    [
        {"username": None},
        {"resource": None, "action": None},
        {
            "username": None,
            "resource": None,
            "action": None,
        },
    ],
)
def test_nulls_are_preserved_as_none(overrides):
    built = record(**overrides)

    for field, value in overrides.items():
        assert built[field] is None

    assert set(built) == CONTRACT_FIELDS


def test_pre_auth_denial_record():
    built = record(
        username=None,
        resource=None,
        action=None,
        verdict="DENY",
        stage="token",
        reason="missing token",
        latency_ms=0,
    )

    assert (
        built["username"],
        built["resource"],
        built["action"],
    ) == (None, None, None)

    assert (
        built["verdict"],
        built["stage"],
        built["reason"],
    ) == (
        "DENY",
        "token",
        "missing token",
    )


def test_fail_closed_record_uses_unavailable_stage():
    built = record(
        verdict="DENY",
        stage="unavailable",
        reason="policy engine unavailable",
    )

    assert built["verdict"] == "DENY"
    assert built["stage"] == "unavailable"


def test_audit_record_carries_no_token_material():
    rendered = json.dumps(record())

    assert TOKEN_LIKE not in rendered
    assert "Bearer" not in rendered
