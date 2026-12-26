"""Upstream forwarding for allowed protected requests.

Contract v0.4.3, Sections 9, 9.1 and 10.
"""

import re
from collections.abc import Iterable
from types import MappingProxyType

import httpx
from fastapi.responses import Response

from app.api.proxy_headers import (
    sanitize_request_headers,
    sanitize_response_headers,
    upstream_host_header,
)


UPSTREAMS = MappingProxyType({
    "service-a": "http://service-a:8000",
    "service-b": "http://service-b:8000",
})

TIMEOUT_SECONDS = 2.0

_REQUEST_ID_RE = re.compile(r"[0-9a-f]{32}")
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1F\x7F]")


class UpstreamError(Exception):
    """Base exception for upstream transport failures."""

    status: int
    reason: str

    def __init__(self) -> None:
        super().__init__(self.reason)


class UpstreamConnectionError(UpstreamError):
    status = 502
    reason = "upstream connection error"


class UpstreamTimeoutError(UpstreamError):
    status = 504
    reason = "upstream timeout"


def _validate_path(path: str) -> None:
    if not isinstance(path, str) or not path.startswith("/"):
        raise ValueError("path must be a string starting with '/'")

    if "?" in path or "#" in path or _CONTROL_CHARS_RE.search(path):
        raise ValueError("invalid upstream path")


def _validate_query(query: str) -> None:
    if not isinstance(query, str):
        raise ValueError("query must be a string")

    if query.startswith("?") or "#" in query or _CONTROL_CHARS_RE.search(query):
        raise ValueError("invalid query string")


async def forward_request(
    http: httpx.AsyncClient,
    *,
    service: str,
    path: str,
    query: str,
    method: str,
    headers: Iterable[tuple[bytes, bytes]],
    body: bytes,
    request_id: str,
) -> Response:
    """Forward one permitted request and return the upstream response."""
    if not isinstance(service, str) or service not in UPSTREAMS:
        raise ValueError("unknown upstream service identifier")

    _validate_path(path)
    _validate_query(query)

    if not isinstance(request_id, str) or not _REQUEST_ID_RE.fullmatch(request_id):
        raise ValueError("request_id must be 32 lowercase hex characters")

    base = UPSTREAMS[service]
    url = base + path

    if query:
        url = f"{url}?{query}"

    host = (b"host", upstream_host_header(base).encode("ascii"))

    outgoing = sanitize_request_headers(headers)
    outgoing = [
        (name, value)
        for name, value in outgoing
        if name.lower() != b"content-length"
    ]
    outgoing.append(host)

    try:
        request = httpx.Request(
            method,
            url,
            headers=outgoing,
            content=body,
        )
    except httpx.InvalidURL:
        raise ValueError("invalid upstream URL constructed") from None

    request.extensions["timeout"] = httpx.Timeout(TIMEOUT_SECONDS).as_dict()

    final_headers = sanitize_request_headers(request.headers.raw)
    final_headers.append(host)
    request.headers = httpx.Headers(final_headers)

    upstream = None
    primary_error = False

    try:
        upstream = await http.send(
            request,
            stream=True,
            auth=None,
            follow_redirects=False,
        )

        raw_body = b"".join(
            [chunk async for chunk in upstream.stream]
        )

    except httpx.TimeoutException:
        primary_error = True
        raise UpstreamTimeoutError() from None

    except httpx.HTTPError:
        primary_error = True
        raise UpstreamConnectionError() from None

    except BaseException:
        primary_error = True
        raise

    finally:
        if upstream is not None:
            try:
                await upstream.aclose()
            except Exception:
                if not primary_error:
                    raise UpstreamConnectionError() from None

    response = Response(
        content=raw_body,
        status_code=upstream.status_code,
    )

    response_headers = sanitize_response_headers(upstream.headers.raw)

    response_headers = [
        (name, value)
        for name, value in response_headers
        if name.lower() != b"x-request-id"
    ]

    response_headers.append(
        (b"x-request-id", request_id.encode("ascii"))
    )

    has_content_length = any(
        name.lower() == b"content-length"
        for name, _ in response_headers
    )

    if not has_content_length:
        response_headers.extend(
            (name, value)
            for name, value in response.raw_headers
            if name.lower() == b"content-length"
        )

    response.raw_headers = response_headers

    return response