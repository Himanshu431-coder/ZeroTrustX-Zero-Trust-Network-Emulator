"""Integration tests for mapping and PEP audit components."""

import asyncio
import json
from unittest.mock import Mock

import pytest

from app.api import audit_gate
from app.api.context import (
    build_audit_record,
    build_trusted_input,
    new_request_id,
)
from app.api.forwarding import UPSTREAMS
from app.api.responses import deny_response
from app.audit.errors import (
    CONFIRMED_ROLLBACK,
    INDETERMINATE,
    AuditWriteError,
)
from app.audit.validation import validate_record
from app.mapping import map_request


UNKNOWN_MAPPING = "unknown resource or method"

CLAIMS = {
    "preferred_username": "alice",
    "realm_access": {"roles": ["service_a_user"]},
    "device_trusted": True,
}


def make_record(service, method):
    resource, action = map_request(service, method)

    return build_audit_record(
        request_id=new_request_id(),
        username=CLAIMS["preferred_username"],
        resource=resource,
        action=action,
        verdict="DENY",
        stage="policy",
        reason=UNKNOWN_MAPPING,
        latency_ms=10,
    )


@pytest.mark.parametrize(
    "service,method,resource,action",
    [
        ("a", "GET", "service-a", "read"),
        ("a", "POST", "service-a", "write"),
        ("b", "HEAD", "service-b", "read"),
        ("b", "DELETE", "service-b", "write"),
    ],
)
def test_mapping_integrates_with_trusted_input(
    service, method, resource, action
):
    mapped_resource, mapped_action = map_request(service, method)

    trusted_input = build_trusted_input(
        CLAIMS,
        resource=mapped_resource,
        action=mapped_action,
        hour=10,
    )

    assert trusted_input == {
        "subject": {
            "user": "alice",
            "roles": ["service_a_user"],
        },
        "resource": resource,
        "action": action,
        "context": {
            "device_trusted": True,
            "hour": 10,
        },
    }


@pytest.mark.parametrize(
    "service,expected_url",
    [
        ("a", "http://service-a:8000"),
        ("b", "http://service-b:8000"),
    ],
)
def test_mapping_matches_upstream_allowlist(service, expected_url):
    resource, _ = map_request(service, "GET")

    assert UPSTREAMS[resource] == expected_url


@pytest.mark.parametrize(
    "service,method,resource,action",
    [
        ("x", "GET", None, "read"),
        ("x", "POST", None, "write"),
        ("a", "TRACE", "service-a", None),
        ("b", "OPTIONS", "service-b", None),
        ("x", "CONNECT", None, None),
    ],
)
def test_unknown_mapping_produces_valid_audit_record(
    service, method, resource, action
):
    record = make_record(service, method)

    validate_record(record)

    assert record["resource"] == resource
    assert record["action"] == action
    assert record["username"] == "alice"
    assert record["verdict"] == "DENY"
    assert record["stage"] == "policy"
    assert record["reason"] == UNKNOWN_MAPPING


@pytest.mark.parametrize(
    "service,method",
    [
        ("x", "GET"),
        ("a", "TRACE"),
        ("x", "CONNECT"),
    ],
)
def test_mapping_denial_passes_audit_gate(
    monkeypatch, service, method
):
    record = make_record(service, method)
    validate_record(record)

    writer = Mock(return_value=1)
    fallback = Mock()

    monkeypatch.setattr(audit_gate, "write_audit", writer)
    monkeypatch.setattr(audit_gate, "log_audit_fallback", fallback)

    gate = asyncio.run(audit_gate.record_terminal_audit(record))

    assert gate.succeeded is True
    assert gate.response is None

    writer.assert_called_once_with(record)
    fallback.assert_not_called()

    response = deny_response(
        status=403,
        reason=UNKNOWN_MAPPING,
        request_id=record["request_id"],
    )

    assert response.status_code == 403
    assert response.headers["X-Request-ID"] == record["request_id"]

    assert json.loads(response.body) == {
        "verdict": "DENY",
        "reason": UNKNOWN_MAPPING,
        "request_id": record["request_id"],
    }


@pytest.mark.parametrize(
    "outcome",
    [CONFIRMED_ROLLBACK, INDETERMINATE],
)
def test_mapping_denial_audit_failure_returns_503(
    monkeypatch, outcome
):
    record = make_record("x", "GET")
    validate_record(record)

    writer = Mock(
        side_effect=AuditWriteError(outcome, "DatabaseError")
    )
    fallback = Mock()

    monkeypatch.setattr(audit_gate, "write_audit", writer)
    monkeypatch.setattr(audit_gate, "log_audit_fallback", fallback)

    gate = asyncio.run(audit_gate.record_terminal_audit(record))

    assert gate.succeeded is False
    assert gate.response is not None
    assert gate.response.status_code == 503

    writer.assert_called_once_with(record)

    fallback.assert_called_once_with(
        request_id=record["request_id"],
        verdict="DENY",
        stage="policy",
        reason=UNKNOWN_MAPPING,
        failure_class="DatabaseError",
        write_outcome=outcome,
    )

    assert json.loads(gate.response.body) == {
        "verdict": "DENY",
        "reason": "audit storage unavailable",
        "request_id": record["request_id"],
    }

    assert gate.response.headers["X-Request-ID"] == record["request_id"]