"""Asynchronous OPA HTTP client."""

import httpx


class PolicyTransportError(Exception):
    """The OPA request could not be completed."""

    def __init__(self) -> None:
        super().__init__("policy engine unavailable")


async def query_opa(
    http: httpx.AsyncClient,
    *,
    decision_url: str,
    trusted_input: dict,
    timeout_seconds: float,
) -> httpx.Response:
    """Send trusted input once and leave response validation to app.pa."""
    try:
        # A standalone request avoids inheriting client headers, cookies and params.
        request = httpx.Request("POST", decision_url, json={"input": trusted_input})
        request.extensions["timeout"] = httpx.Timeout(timeout_seconds).as_dict()
        return await http.send(request, auth=None, follow_redirects=False)
    except (httpx.RequestError, httpx.InvalidURL):
        raise PolicyTransportError() from None