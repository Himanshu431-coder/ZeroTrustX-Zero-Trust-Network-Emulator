"""Header filtering for the ZeroTrustX PEP."""

from collections.abc import Iterable
from urllib.parse import urlsplit


HOP_BY_HOP_HEADERS = frozenset({
    b"connection",
    b"keep-alive",
    b"proxy-authenticate",
    b"proxy-authorization",
    b"te",
    b"trailer",
    b"transfer-encoding",
    b"upgrade",
    b"proxy-connection",
})

REQUEST_REMOVED_HEADERS = frozenset({
    b"x-user",
    b"x-roles",
    b"x-request-id",
    b"forwarded",
    b"authorization",
    b"cookie",
    b"host",
    b"x-csrf-token",
})

REQUEST_REMOVED_PREFIXES = (b"x-device-", b"x-forwarded-")


def _connection_targets(
    headers: list[tuple[bytes, bytes]],
) -> set[bytes]:
    """Find additional hop-by-hop headers named by Connection."""
    targets: set[bytes] = set()

    for name, value in headers:
        if name.lower() == b"connection":
            for token in value.split(b","):
                token = token.strip(b" \t").lower()
                if token:
                    targets.add(token)

    return targets


def sanitize_request_headers(
    headers: Iterable[tuple[bytes, bytes]],
) -> list[tuple[bytes, bytes]]:
    """Remove untrusted and hop-by-hop request headers."""
    pairs = list(headers)

    removed = (
        HOP_BY_HOP_HEADERS
        | REQUEST_REMOVED_HEADERS
        | _connection_targets(pairs)
    )

    kept: list[tuple[bytes, bytes]] = []

    for name, value in pairs:
        lowered = name.lower()

        if lowered in removed or lowered.startswith(REQUEST_REMOVED_PREFIXES):
            continue

        kept.append((name, value))

    return kept


def sanitize_response_headers(
    headers: Iterable[tuple[bytes, bytes]],
) -> list[tuple[bytes, bytes]]:
    """Remove hop-by-hop headers from an upstream response."""
    pairs = list(headers)
    removed = HOP_BY_HOP_HEADERS | _connection_targets(pairs)

    kept: list[tuple[bytes, bytes]] = []

    for name, value in pairs:
        if name.lower() not in removed:
            kept.append((name, value))

    return kept


def upstream_host_header(upstream_base_url: str) -> str:
    """Build the Host value from a trusted upstream URL."""
    parts = urlsplit(upstream_base_url)

    if parts.username is not None or parts.password is not None:
        raise ValueError("upstream URL must not contain userinfo")

    host = parts.hostname

    if not host:
        raise ValueError("upstream URL has no host")

    # IPv6 addresses need brackets in the Host header.
    if ":" in host:
        host = f"[{host}]"

    port = parts.port

    if port is not None:
        return f"{host}:{port}"

    return host