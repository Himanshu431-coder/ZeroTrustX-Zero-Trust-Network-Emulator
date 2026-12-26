
"""Keycloak token introspection for the ZeroTrustX PEP."""

import httpx

from app.security.errors import IdentityUnavailable, SessionNotActive


TIMEOUT_SECONDS = 2.0


async def check_active(
    http: httpx.AsyncClient,
    *,
    introspection_url: str,
    client_id: str,
    client_secret: str,
    token: str,
) -> None:
    """Check whether Keycloak reports the session as active."""
    try:
        response = await http.post(
            introspection_url,
            data={"token": token},
            auth=(client_id, client_secret),
            timeout=TIMEOUT_SECONDS,
        )
    except (httpx.HTTPError, httpx.InvalidURL):
        raise IdentityUnavailable() from None

    if response.status_code != 200:
        raise IdentityUnavailable()

    try:
        body = response.json()
    except ValueError:
        raise IdentityUnavailable() from None

    if not isinstance(body, dict):
        raise IdentityUnavailable()

    active = body.get("active")

    if active is True:
        return None

    if active is False:
        raise SessionNotActive()

    raise IdentityUnavailable()
