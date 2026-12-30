"""Tests for resource and action mapping."""

import pytest

from app.mapping import map_request

UNKNOWN_SERVICES = [
    "x",
    "c",
    "",
    "   ",
    "\t",
    " a",
    "a ",
    "A",
    "B",
    "aa",
    "ab",
    "service-a",
    "/a",
    "a/records",
    "/a/records",
    "a?x=1",
    "a%2Frecords",
    "%61",
]

UNKNOWN_METHODS = [
    "OPTIONS",
    "TRACE",
    "CONNECT",
    "get",
    "Get",
    "post",
    "",
    "   ",
    "\t",
    " GET",
    "GET ",
    "READ",
    "write",
    "GETX",
]


@pytest.mark.parametrize("service,resource", [("a", "service-a"), ("b", "service-b")])
@pytest.mark.parametrize(
    "method,action",
    [
        ("GET", "read"),
        ("HEAD", "read"),
        ("POST", "write"),
        ("PUT", "write"),
        ("PATCH", "write"),
        ("DELETE", "write"),
    ],
)
def test_every_valid_combination(service, resource, method, action):
    assert map_request(service, method) == (resource, action)


@pytest.mark.parametrize("service", UNKNOWN_SERVICES)
def test_unknown_service_keeps_the_known_action(service):
    assert map_request(service, "GET") == (None, "read")


@pytest.mark.parametrize("method", UNKNOWN_METHODS)
def test_unknown_method_keeps_the_known_resource(method):
    assert map_request("a", method) == ("service-a", None)


@pytest.mark.parametrize(
    "service,method",
    [
        ("x", "TRACE"),
        ("", ""),
        ("   ", "   "),
        ("A", "get"),
        ("/a/records", "OPTIONS"),
        ("a%2Frecords", "CONNECT"),
    ],
)
def test_both_values_unknown(service, method):
    assert map_request(service, method) == (None, None)


def test_repeated_calls_are_deterministic():
    for _ in range(3):
        assert map_request("a", "GET") == ("service-a", "read")
        assert map_request("b", "DELETE") == ("service-b", "write")
        assert map_request("x", "GET") == (None, "read")
        assert map_request("a", "TRACE") == ("service-a", None)
        assert map_request("x", "TRACE") == (None, None)