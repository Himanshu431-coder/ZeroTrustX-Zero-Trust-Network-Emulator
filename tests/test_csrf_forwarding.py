"""Verify that browser CSRF tokens never reach upstream services."""

import asyncio

import httpx
import pytest

from app.api.forwarding import forward_request
from app.api.proxy_headers import sanitize_request_headers


@pytest.fixture(params=[
    (b"X-CSRF-Token",),
    (b"x-csrf-token", b"x-csrf-token"),
    (b"X-CSRF-Token", b"x-csrf-token", b"X-CsRf-ToKeN"),
], ids=["single", "duplicate", "mixed-case"])
def headers(request):
    return [
        (b"Accept", b"application/json"),
        *((name, f"synthetic-{i}".encode()) for i, name in enumerate(request.param)),
        (b"Content-Type", b"application/json"),
    ]


def test_sanitizer_strips_csrf(headers):
    assert sanitize_request_headers(headers) == [
        (b"Accept", b"application/json"),
        (b"Content-Type", b"application/json"),
    ]


def test_forwarding_strips_csrf(headers):
    calls = []
    body = b'{"message":"ZeroTrustX test"}'

    def handler(request):
        calls.append(request)
        return httpx.Response(200, stream=httpx.ByteStream(b"ok"))

    async def run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            return await forward_request(
                client,
                service="service-a",
                path="/records",
                query="",
                method="POST",
                headers=headers,
                body=body,
                request_id="a" * 32,
            )

    response = asyncio.run(run())

    assert response.status_code == 200
    [upstream] = calls

    assert upstream.headers.get_list("x-csrf-token") == []
    assert upstream.headers["content-type"] == "application/json"
    assert upstream.content == body