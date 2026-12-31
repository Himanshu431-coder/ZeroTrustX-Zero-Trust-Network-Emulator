"""Tests for PEP reverse-proxy header filtering."""

import pytest

from app.api.proxy_headers import (
    sanitize_request_headers,
    sanitize_response_headers,
    upstream_host_header,
)


def test_request_removes_hop_by_hop_fields():
    headers = [
        (b"Connection", b"keep-alive"),
        (b"Keep-Alive", b"timeout=5"),
        (b"Proxy-Authenticate", b"Basic"),
        (b"Proxy-Authorization", b"Basic x"),
        (b"TE", b"trailers"),
        (b"Trailer", b"Expires"),
        (b"Transfer-Encoding", b"chunked"),
        (b"Upgrade", b"websocket"),
        (b"Proxy-Connection", b"keep-alive"),
        (b"Accept", b"application/json"),
    ]

    assert sanitize_request_headers(headers) == [
        (b"Accept", b"application/json")
    ]


def test_request_field_names_are_case_insensitive():
    headers = [
        (b"AUTHORIZATION", b"Bearer x"),
        (b"X-USER", b"alice"),
        (b"ACCEPT", b"*/*"),
    ]

    assert sanitize_request_headers(headers) == [(b"ACCEPT", b"*/*")]


def test_request_removes_fields_named_in_connection():
    headers = [
        (b"Connection", b"X-Hop-One, X-Hop-Two"),
        (b"X-Hop-One", b"1"),
        (b"X-Hop-Two", b"2"),
        (b"X-Safe", b"3"),
    ]

    assert sanitize_request_headers(headers) == [(b"X-Safe", b"3")]


def test_request_scans_repeated_connection_fields():
    headers = [
        (b"Connection", b"X-Hop-One"),
        (b"Connection", b"X-Hop-Two"),
        (b"X-Hop-One", b"1"),
        (b"X-Hop-Two", b"2"),
        (b"Accept", b"*/*"),
    ]

    assert sanitize_request_headers(headers) == [(b"Accept", b"*/*")]


def test_connection_tokens_are_case_insensitive_and_trimmed():
    headers = [
        (b"connection", b"  X-HOP ,  KEEP-ALIVE  "),
        (b"X-Hop", b"1"),
        (b"X-Safe", b"2"),
    ]

    assert sanitize_request_headers(headers) == [(b"X-Safe", b"2")]


def test_connection_can_mark_end_to_end_field_hop_by_hop():
    headers = [
        (b"Connection", b"Content-Type"),
        (b"Content-Type", b"application/json"),
        (b"Accept", b"*/*"),
    ]

    assert sanitize_request_headers(headers) == [(b"Accept", b"*/*")]


@pytest.mark.parametrize(
    "name",
    [
        b"X-User",
        b"X-Roles",
        b"X-Device-Id",
        b"X-Forwarded-For",
        b"X-Forwarded-Host",
        b"Forwarded",
        b"Authorization",
        b"Cookie",
        b"Host",
    ],
)
def test_request_removes_identity_credential_and_host(name):
    headers = [
        (name, b"secret"),
        (b"Accept", b"*/*"),
    ]

    assert sanitize_request_headers(headers) == [(b"Accept", b"*/*")]


def test_request_preserves_end_to_end_fields_and_order():
    headers = [
        (b"Content-Type", b"application/json"),
        (b"X-Trace", b"abc"),
        (b"Accept", b"text/plain"),
    ]

    assert sanitize_request_headers(headers) == headers

def test_request_preserves_repeated_ordinary_headers_and_order():
    headers = [
        (b"Accept", b"text/plain"),
        (b"X-Trace", b"one"),
        (b"Accept", b"application/json"),
        (b"X-Trace", b"two"),
    ]

    assert sanitize_request_headers(headers) == headers


@pytest.mark.parametrize(
    "name",
    [b"X-DEVICE-ID", b"X-FORWARDED-FOR"],
)
def test_request_removes_uppercase_device_and_forwarded_prefixes(name):
    headers = [
        (name, b"secret"),
        (b"Accept", b"*/*"),
    ]

    assert sanitize_request_headers(headers) == [(b"Accept", b"*/*")]


def test_request_preserves_non_ascii_value_octets():
    headers = [
        (b"X-Note", b"caf\xe9"),
        (b"Accept", b"*/*"),
    ]

    assert sanitize_request_headers(headers) == headers


def test_request_empty_input():
    assert sanitize_request_headers([]) == []


def test_request_does_not_mutate_input():
    headers = [
        (b"Connection", b"X-Hop"),
        (b"X-Hop", b"1"),
        (b"Accept", b"*/*"),
    ]
    original = list(headers)

    sanitize_request_headers(headers)

    assert headers == original


def test_accepts_generator_input():
    headers = [
        (b"Authorization", b"Bearer x"),
        (b"Accept", b"*/*"),
    ]
    generated = (pair for pair in headers)

    assert sanitize_request_headers(generated) == [(b"Accept", b"*/*")]


def test_response_preserves_repeated_set_cookie():
    headers = [
        (b"Set-Cookie", b"a=1; Path=/"),
        (b"Set-Cookie", b"b=2; Path=/"),
        (b"Content-Type", b"application/json"),
    ]

    assert sanitize_response_headers(headers) == headers


def test_response_preserves_repeated_end_to_end_fields():
    headers = [
        (b"X-Trace", b"one"),
        (b"X-Trace", b"two"),
        (b"Cache-Control", b"no-store"),
    ]

    assert sanitize_response_headers(headers) == headers


def test_response_removes_hop_by_hop_and_connection_named():
    headers = [
        (b"Connection", b"X-Upstream-Hop"),
        (b"Connection", b"X-Second-Hop"),
        (b"X-Upstream-Hop", b"1"),
        (b"X-Second-Hop", b"2"),
        (b"Transfer-Encoding", b"chunked"),
        (b"Set-Cookie", b"a=1"),
        (b"Content-Type", b"text/html"),
    ]

    assert sanitize_response_headers(headers) == [
        (b"Set-Cookie", b"a=1"),
        (b"Content-Type", b"text/html"),
    ]


def test_response_removes_hop_by_hop_case_insensitive_and_proxy_connection():
    headers = [
        (b"TRANSFER-ENCODING", b"chunked"),
        (b"PROXY-CONNECTION", b"keep-alive"),
        (b"Keep-Alive", b"timeout=5"),
        (b"Content-Type", b"text/plain"),
    ]

    assert sanitize_response_headers(headers) == [
        (b"Content-Type", b"text/plain")
    ]


def test_response_removes_trailer_announcement_header():
    headers = [
        (b"Trailer", b"Expires"),
        (b"Transfer-Encoding", b"chunked"),
        (b"Content-Type", b"text/plain"),
    ]

    assert sanitize_response_headers(headers) == [
        (b"Content-Type", b"text/plain")
    ]


def test_response_keeps_request_id_for_forwarding_layer():
    headers = [
        (b"X-Request-ID", b"upstream-value"),
        (b"Content-Type", b"text/plain"),
    ]

    assert sanitize_response_headers(headers) == headers


def test_response_empty_input():
    assert sanitize_response_headers([]) == []


@pytest.mark.parametrize(
    "url,expected",
    [
        ("http://service-a:8000", "service-a:8000"),
        ("http://service-b:8000", "service-b:8000"),
        ("http://service-a", "service-a"),
        ("http://[::1]:8000", "[::1]:8000"),
        ("http://[2001:db8::1]", "[2001:db8::1]"),
    ],
)
def test_upstream_host_header(url, expected):
    assert upstream_host_header(url) == expected


@pytest.mark.parametrize(
    "url",
    [
        "http://user:pass@service-a:8000",
        "http://user@service-a:8000",
        "/relative/path",
        "http://service-a:notaport",
        "http://[::1",
    ],
)
def test_upstream_host_header_rejects_unsafe_or_invalid(url):
    with pytest.raises(ValueError):
        upstream_host_header(url)


def test_upstream_host_header_rejects_out_of_range_port():
    with pytest.raises(ValueError):
        upstream_host_header("http://service-a:65536")


def test_request_removes_duplicate_and_mixed_case_request_ids():
    headers = [
        (b"Accept", b"application/json"),
        (b"X-Request-ID", b"client-id-1"),
        (b"x-request-id", b"client-id-2"),
        (b"X-REQUEST-ID", b"client-id-3"),
        (b"x-ReQuEsT-Id", b"client-id-4"),
        (b"X-Trace", b"first"),
        (b"X-Trace", b"second"),
        (b"Content-Type", b"application/json"),
    ]

    assert sanitize_request_headers(headers) == [
        (b"Accept", b"application/json"),
        (b"X-Trace", b"first"),
        (b"X-Trace", b"second"),
        (b"Content-Type", b"application/json"),
    ]