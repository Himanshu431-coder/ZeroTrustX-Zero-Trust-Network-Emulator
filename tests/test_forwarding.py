"""Tests for PEP upstream forwarding."""

import asyncio
import gzip
import traceback
import uuid

import httpx
import pytest

from app.api.forwarding import (
    TIMEOUT_SECONDS,
    UPSTREAMS,
    UpstreamConnectionError,
    UpstreamError,
    UpstreamTimeoutError,
    forward_request,
)


REQUEST_ID = "3f2a9c1d4e5b6a7f8c9d0e1f2a3b4c5d"
OTHER_ID = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
TOKEN_LIKE = "eyJhbGciOiJSUzI1NiJ9.payload.signature"

DEFAULTS = {
    "service": "service-a",
    "path": "/records",
    "query": "",
    "method": "GET",
    "headers": [(b"accept", b"application/json")],
    "body": b"",
    "request_id": REQUEST_ID,
}


class TrackingStream(httpx.AsyncByteStream):
    """Test stream that tracks closing and supports controlled failures."""

    def __init__(self, chunks, *, read_error=None, close_error=False):
        self.chunks = chunks
        self.read_error = read_error
        self.close_error = close_error
        self.closed = False
        self.close_calls = 0

    async def __aiter__(self):
        for chunk in self.chunks:
            yield chunk

        if self.read_error is not None:
            raise self.read_error

    async def aclose(self):
        self.close_calls += 1
        self.closed = True

        if self.close_error:
            raise RuntimeError("close failed")


def recorder(response=None, error=None):
    """Create a mock handler and record every request it receives."""
    calls = []

    def handler(request):
        calls.append(request)

        if error is not None:
            raise error

        return response

    return handler, calls


def forward(handler, *, client_kwargs=None, **overrides):
    """Run one forwarding operation using an in-memory HTTPX transport."""
    kwargs = {**DEFAULTS, **overrides}

    async def scenario():
        transport = httpx.MockTransport(handler)

        async with httpx.AsyncClient(
            transport=transport,
            **(client_kwargs or {}),
        ) as client:
            return await forward_request(client, **kwargs)

    return asyncio.run(scenario())


def values(obj, name):
    """Return all values for a header, preserving repeated fields."""
    if isinstance(name, str):
        name = name.encode("ascii")

    return [
        value
        for key, value in obj.headers.raw
        if key.lower() == name.lower()
    ]


# Allowlist and input validation

def test_upstreams_is_immutable():
    with pytest.raises(TypeError):
        UPSTREAMS["service-c"] = "http://evil:8000"

    with pytest.raises(TypeError):
        del UPSTREAMS["service-a"]


@pytest.mark.parametrize("service,base", tuple(UPSTREAMS.items()))
def test_known_services_use_fixed_urls(service, base):
    handler, calls = recorder(httpx.Response(200, content=b"ok"))

    forward(handler, service=service)

    assert str(calls[0].url) == base + "/records"
    assert calls[0].headers["host"] == base.split("//")[1]


@pytest.mark.parametrize(
    "service",
    [
        "service-c",
        "",
        "http://service-a:8000",
        "http://evil.example",
        None,
        42,
        ["service-a"],
    ],
)
def test_unknown_services_rejected_without_request(service):
    handler, calls = recorder(httpx.Response(200))

    with pytest.raises(ValueError):
        forward(handler, service=service)

    assert calls == []


@pytest.mark.parametrize(
    "path",
    [
        "records",
        "",
        "@evil.example/x",
        None,
        7,
        "/path?q=1",
        "/path#frag",
        "/path\x00null",
        "/path\ninjection",
    ],
)
def test_invalid_paths_rejected_without_request(path):
    handler, calls = recorder(httpx.Response(200))

    with pytest.raises(ValueError):
        forward(handler, path=path)

    assert calls == []


@pytest.mark.parametrize(
    "query",
    [
        "?q=1",
        "q=1#frag",
        123,
        None,
        "q=\x00",
        "q=\n",
    ],
)
def test_invalid_queries_rejected_without_request(query):
    handler, calls = recorder(httpx.Response(200))

    with pytest.raises(ValueError):
        forward(handler, query=query)

    assert calls == []


@pytest.mark.parametrize(
    "request_id",
    [
        "",
        "z" * 32,
        "A" * 32,
        REQUEST_ID[:-1],
        REQUEST_ID + "a",
        REQUEST_ID + "\n",
        None,
        123,
    ],
)
def test_invalid_request_ids_rejected_without_request(request_id):
    handler, calls = recorder(httpx.Response(200))

    with pytest.raises(ValueError):
        forward(handler, request_id=request_id)

    assert calls == []


@pytest.mark.parametrize(
    "request_id",
    [
        "0" * 32,
        "f" * 32,
        "0123456789abcdef0123456789abcdef",
    ],
)
def test_valid_request_ids_are_accepted(request_id):
    handler, _ = recorder(httpx.Response(200))

    response = forward(handler, request_id=request_id)

    assert values(response, "x-request-id") == [request_id.encode("ascii")]


def test_generated_uuid4_request_id_is_accepted():
    request_id = uuid.uuid4().hex
    handler, _ = recorder(httpx.Response(200))

    response = forward(handler, request_id=request_id)

    assert values(response, "x-request-id") == [request_id.encode("ascii")]


# Request path, query, method and body

def test_rewritten_path_and_query_are_forwarded():
    handler, calls = recorder(httpx.Response(200))

    forward(handler, path="/records/42", query="a=1&b=two")

    assert calls[0].url.path == "/records/42"
    assert calls[0].url.query == b"a=1&b=two"


def test_empty_query_is_not_added():
    handler, calls = recorder(httpx.Response(200))

    forward(handler, query="")

    assert calls[0].url.query == b""


def test_percent_encoded_query_is_preserved():
    handler, calls = recorder(httpx.Response(200))

    forward(handler, query="q=hello%20world&x=%2F")

    assert calls[0].url.query == b"q=hello%20world&x=%2F"


@pytest.mark.parametrize(
    "method",
    ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"],
)
def test_http_method_is_preserved(method):
    handler, calls = recorder(httpx.Response(200))

    forward(handler, method=method)

    assert calls[0].method == method


def test_request_body_is_preserved():
    body = b'{"name":"alice"}'
    handler, calls = recorder(httpx.Response(200))

    forward(handler, method="POST", body=body)

    assert calls[0].content == body


# Request header handling

def test_host_comes_from_fixed_upstream():
    handler, calls = recorder(httpx.Response(200))

    forward(handler, headers=[(b"host", b"evil.example")])

    assert calls[0].headers["host"] == "service-a:8000"
    assert values(calls[0], "host") == [b"service-a:8000"]


@pytest.mark.parametrize(
    "name",
    [
        b"authorization",
        b"cookie",
        b"x-user",
        b"x-roles",
        b"x-device-id",
        b"x-forwarded-for",
        b"x-forwarded-host",
        b"forwarded",
    ],
)
def test_sensitive_request_headers_are_removed(name):
    handler, calls = recorder(httpx.Response(200))

    forward(
        handler,
        headers=[(name, b"client-supplied"), (b"accept", b"*/*")],
    )

    assert values(calls[0], name) == []
    assert calls[0].headers["accept"] == "*/*"


@pytest.mark.parametrize(
    "name",
    [
        b"connection",
        b"keep-alive",
        b"proxy-authenticate",
        b"proxy-authorization",
        b"te",
        b"trailer",
        b"transfer-encoding",
        b"upgrade",
        b"proxy-connection",
    ],
)
def test_hop_by_hop_request_headers_are_removed(name):
    handler, calls = recorder(httpx.Response(200))

    forward(handler, headers=[(name, b"x"), (b"accept", b"*/*")])

    assert values(calls[0], name) == []


@pytest.mark.parametrize(
    "connection_headers",
    [
        [(b"connection", b"X-Hop-One, X-Hop-Two")],
        [
            (b"connection", b"X-Hop-One"),
            (b"connection", b"X-Hop-Two"),
        ],
    ],
)
def test_connection_nominated_headers_are_removed(connection_headers):
    handler, calls = recorder(httpx.Response(200))

    forward(
        handler,
        headers=connection_headers + [
            (b"x-hop-one", b"1"),
            (b"x-hop-two", b"2"),
            (b"x-keep", b"kept"),
        ],
    )

    assert values(calls[0], "connection") == []
    assert values(calls[0], "x-hop-one") == []
    assert values(calls[0], "x-hop-two") == []
    assert calls[0].headers["x-keep"] == "kept"


def test_normal_and_repeated_request_headers_are_preserved():
    handler, calls = recorder(httpx.Response(200))

    forward(
        handler,
        headers=[
            (b"accept", b"application/json"),
            (b"content-type", b"application/json"),
            (b"x-trace", b"one"),
            (b"x-trace", b"two"),
        ],
    )

    assert calls[0].headers["content-type"] == "application/json"
    assert values(calls[0], "x-trace") == [b"one", b"two"]


def test_client_default_headers_and_query_params_are_excluded():
    handler, calls = recorder(httpx.Response(200))

    client_headers = {
        "Authorization": "Basic dXNlcjpwYXNz",
        "Cookie": "session=abc",
        "Host": "evil.example",
        "X-User": "mallory",
        "X-Forwarded-For": "1.2.3.4",
    }

    forward(
        handler,
        query="explicit=1",
        client_kwargs={
            "headers": client_headers,
            "params": {"default": "2"},
        },
    )

    request = calls[0]

    for name in (
        "authorization",
        "cookie",
        "x-user",
        "x-forwarded-for",
    ):
        assert values(request, name) == []

    assert request.headers["host"] == "service-a:8000"
    assert request.url.query == b"explicit=1"


@pytest.mark.parametrize(
    "headers",
    [
        [(b"content-length", b"999")],
        [(b"content-length", b"5"), (b"content-type", b"text/plain")],
    ],
)
def test_content_length_is_calculated_from_outgoing_body(headers):
    handler, calls = recorder(httpx.Response(200))
    body = b"12345"

    forward(handler, method="POST", body=body, headers=headers)

    assert values(calls[0], "content-length") == [b"5"]
    assert calls[0].content == body


# Timeout and redirect handling

def test_request_timeout_is_two_seconds():
    handler, calls = recorder(httpx.Response(200))

    forward(handler)

    timeout = calls[0].extensions["timeout"]

    assert TIMEOUT_SECONDS == 2.0
    assert timeout == {
        "connect": 2.0,
        "read": 2.0,
        "write": 2.0,
        "pool": 2.0,
    }


def test_request_timeout_overrides_client_timeout():
    handler, calls = recorder(httpx.Response(200))

    forward(handler, client_kwargs={"timeout": 30.0})

    assert set(calls[0].extensions["timeout"].values()) == {2.0}


def test_redirects_are_not_followed():
    handler, calls = recorder(
        httpx.Response(302, headers={"location": "http://evil.example/"}),
    )

    response = forward(
        handler,
        client_kwargs={"follow_redirects": True},
    )

    assert len(calls) == 1
    assert response.status_code == 302
    assert values(response, "location") == [b"http://evil.example/"]


# Response passthrough and header handling

@pytest.mark.parametrize(
    "status",
    [200, 201, 400, 404, 409, 500, 503],
)
def test_upstream_status_and_body_are_preserved(status):
    handler, _ = recorder(
        httpx.Response(status, content=b"upstream-body"),
    )

    response = forward(handler)

    assert response.status_code == status
    assert response.body == b"upstream-body"


def test_204_response_is_preserved():
    handler, _ = recorder(httpx.Response(204))

    response = forward(handler)

    assert response.status_code == 204
    assert response.body == b""


def test_end_to_end_response_headers_are_preserved():
    handler, _ = recorder(
        httpx.Response(
            200,
            headers={
                "content-type": "application/json",
                "cache-control": "no-store",
            },
            content=b"x",
        ),
    )

    response = forward(handler)

    assert values(response, "content-type") == [b"application/json"]
    assert values(response, "cache-control") == [b"no-store"]


def test_raw_content_encoding_and_body_are_preserved():
    encoded = gzip.compress(b"hello world")
    handler, _ = recorder(
        httpx.Response(
            200,
            headers={
                "Content-Encoding": "gzip",
                "Content-Type": "text/plain",
            },
            content=encoded,
        ),
    )

    response = forward(handler)

    assert response.body == encoded
    assert values(response, "content-encoding") == [b"gzip"]
    assert values(response, "content-type") == [b"text/plain"]


@pytest.mark.parametrize(
    "name",
    [
        b"connection",
        b"keep-alive",
        b"proxy-authenticate",
        b"proxy-authorization",
        b"te",
        b"trailer",
        b"transfer-encoding",
        b"upgrade",
        b"proxy-connection",
    ],
)
def test_hop_by_hop_response_headers_are_removed(name):
    handler, _ = recorder(
        httpx.Response(200, headers=[(name, b"x")], content=b"ok"),
    )

    response = forward(handler)

    assert values(response, name) == []


@pytest.mark.parametrize(
    "connection_headers,removed_headers",
    [
        (
            [(b"connection", b"X-Hop-A")],
            [b"x-hop-a"],
        ),
        (
            [
                (b"connection", b"X-Hop-A"),
                (b"connection", b"X-Hop-B"),
            ],
            [b"x-hop-a", b"x-hop-b"],
        ),
    ],
)
def test_connection_nominated_response_headers_are_removed(
    connection_headers, removed_headers
):
    handler, _ = recorder(
        httpx.Response(
            200,
            headers=connection_headers + [
                (b"x-hop-a", b"a"),
                (b"x-hop-b", b"b"),
                (b"x-keep", b"kept"),
            ],
            content=b"ok",
        ),
    )

    response = forward(handler)

    assert values(response, "connection") == []

    for name in removed_headers:
        assert values(response, name) == []

    assert values(response, "x-keep") == [b"kept"]

    if b"x-hop-b" not in removed_headers:
        assert values(response, "x-hop-b") == [b"b"]

def test_repeated_set_cookie_headers_are_preserved():
    handler, _ = recorder(
        httpx.Response(
            200,
            headers=[
                (b"set-cookie", b"a=1; Path=/"),
                (b"set-cookie", b"b=2; Path=/"),
            ],
            content=b"ok",
        ),
    )

    response = forward(handler)

    assert values(response, "set-cookie") == [
        b"a=1; Path=/",
        b"b=2; Path=/",
    ]


def test_content_length_is_preserved():
    handler, _ = recorder(httpx.Response(200, content=b"12345"))

    response = forward(handler)

    assert values(response, "content-length") == [b"5"]


@pytest.mark.parametrize("upstream_count", [0, 1, 2])
def test_pep_request_id_is_the_only_response_request_id(upstream_count):
    headers = [
        (b"x-request-id", f"upstream-{index}".encode("ascii"))
        for index in range(upstream_count)
    ]
    handler, _ = recorder(
        httpx.Response(200, headers=headers, content=b"ok"),
    )

    response = forward(handler, request_id=OTHER_ID)

    assert values(response, "x-request-id") == [OTHER_ID.encode("ascii")]


# Transport failures and retry behavior

@pytest.mark.parametrize(
    "error",
    [
        httpx.ConnectTimeout("connect timed out"),
        httpx.ReadTimeout("read timed out"),
        httpx.WriteTimeout("write timed out"),
        httpx.PoolTimeout("pool timed out"),
    ],
)
def test_timeout_errors_map_to_504(error):
    handler, calls = recorder(error=error)

    with pytest.raises(UpstreamTimeoutError) as excinfo:
        forward(handler)

    assert excinfo.value.status == 504
    assert excinfo.value.reason == "upstream timeout"
    assert len(calls) == 1


@pytest.mark.parametrize(
    "error",
    [
        httpx.ConnectError("connection refused"),
        httpx.ReadError("read failed"),
        httpx.WriteError("write failed"),
        httpx.RemoteProtocolError("bad protocol"),
        httpx.LocalProtocolError("local protocol"),
        httpx.DecodingError("decode failed"),
        httpx.TooManyRedirects("too many redirects"),
    ],
)
def test_other_http_errors_map_to_502(error):
    handler, calls = recorder(error=error)

    with pytest.raises(UpstreamConnectionError) as excinfo:
        forward(handler)

    assert excinfo.value.status == 502
    assert excinfo.value.reason == "upstream connection error"
    assert len(calls) == 1


def test_upstream_errors_share_their_base_class():
    assert issubclass(UpstreamTimeoutError, UpstreamError)
    assert issubclass(UpstreamConnectionError, UpstreamError)


def test_upstream_application_error_does_not_trigger_retry():
    handler, calls = recorder(
        httpx.Response(503, content=b"upstream unavailable"),
    )

    response = forward(handler)

    assert response.status_code == 503
    assert len(calls) == 1


@pytest.mark.parametrize(
    "error,expected_type",
    [
        (
            httpx.ReadTimeout(f"timed out {TOKEN_LIKE}"),
            UpstreamTimeoutError,
        ),
        (
            httpx.ConnectError(f"refused {TOKEN_LIKE} secret"),
            UpstreamConnectionError,
        ),
    ],
)
def test_transport_errors_do_not_expose_sensitive_details(error, expected_type):
    handler, _ = recorder(error=error)

    with pytest.raises(expected_type) as excinfo:
        forward(handler)

    exc = excinfo.value
    rendered = "".join(
        traceback.format_exception(type(exc), exc, exc.__traceback__)
    )

    assert TOKEN_LIKE not in rendered
    assert "secret" not in rendered
    assert str(exc) == exc.reason
    assert exc.__cause__ is None
    assert exc.__suppress_context__ is True


# Upstream response cleanup

def test_response_stream_closes_after_success():
    stream = TrackingStream([b"hello"])

    def handler(request):
        return httpx.Response(
            200,
            headers={"content-type": "text/plain"},
            stream=stream,
        )

    response = forward(handler)

    assert response.body == b"hello"
    assert stream.closed
    assert stream.close_calls >= 1


def test_response_stream_closes_after_read_timeout():
    stream = TrackingStream(
        [b"part"],
        read_error=httpx.ReadTimeout("read timed out"),
    )

    def handler(request):
        return httpx.Response(200, stream=stream)

    with pytest.raises(UpstreamTimeoutError):
        forward(handler)

    assert stream.closed
    assert stream.close_calls >= 1


def test_close_failure_after_success_becomes_502():
    stream = TrackingStream([b"hello"], close_error=True)

    def handler(request):
        return httpx.Response(200, stream=stream)

    with pytest.raises(UpstreamConnectionError):
        forward(handler)

    assert stream.close_calls >= 1


def test_close_failure_does_not_mask_timeout():
    stream = TrackingStream(
        [b"part"],
        read_error=httpx.ReadTimeout("read timed out"),
        close_error=True,
    )

    def handler(request):
        return httpx.Response(200, stream=stream)

    with pytest.raises(UpstreamTimeoutError):
        forward(handler)

    assert stream.close_calls >= 1